//! Kết nối tới DLP server: mTLS bằng khóa thiết bị, ghi danh, gia hạn, gửi log, heartbeat.

mod tls;

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use dlp_core::{
    chain::{self, Stream},
    spool::Batch,
};
use hyper_util::rt::TokioIo;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tonic::{
    Code, Status,
    transport::{Channel, Endpoint},
};

pub mod pb {
    tonic::include_proto!("dlp.v1");
}

/// Khóa ECDSA P-256 của máy. Bản thật nằm trong TPM nên chỉ ký được, không đọc ra được.
pub trait DeviceKey: Send + Sync + std::fmt::Debug {
    fn spki_der(&self) -> &[u8];
    /// Ký một digest SHA-256, trả chữ ký DER.
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Server {
    /// `host:port` để mở TCP.
    pub addr: String,
    /// Tên trong chứng chỉ server.
    pub name: String,
    /// SPKI SHA-256 (hex) của CA trung gian: bản đang dùng và bản dự phòng.
    pub ca_pins: Vec<String>,
}

/// Những gì nhận được khi ghi danh. Không chứa khóa riêng của máy.
#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub device_id: String,
    pub certificate_chain: Vec<Vec<u8>>,
    pub signing_keys: BTreeMap<String, Vec<u8>>,
    pub recovery_key: Vec<u8>,
    /// Pin CA nhận từ server, thay cho pin lúc cài đặt.
    #[serde(default)]
    pub ca_pins: Vec<String>,
    /// Pin của CA đang cấp chứng chỉ thiết bị; rỗng là chưa biết.
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub trust_version: u64,
}

const TRUST_SIGNED_AS: &[u8] = b"dlp-trust-v1\n";

#[derive(Deserialize)]
struct Trust {
    schema: String,
    version: u64,
    ca_pins: Vec<String>,
    issuer: String,
    signing_keys: BTreeMap<String, String>,
}

impl Identity {
    /// Hồ sơ mới sau khi nhận một bộ khóa tin cậy, vốn phải do một khóa đang tin ký và mới hơn bản đang giữ.
    pub fn trusting(&self, e: &pb::SignedEnvelope) -> Result<Identity> {
        let key = self.signing_keys.get(&e.key_id).with_context(|| format!("không biết khóa ký {}", e.key_id))?;
        ensure!(chain::verify_ed25519(key, &[TRUST_SIGNED_AS, &e.payload].concat(), &e.signature), "chữ ký bộ khóa tin cậy sai");
        let t: Trust = serde_json::from_slice(&e.payload)?;
        ensure!(t.schema == "dlp.trust.v1", "schema {}", t.schema);
        ensure!(t.version > self.trust_version, "bản {} không mới hơn bản {}", t.version, self.trust_version);
        ensure!(t.ca_pins.contains(&t.issuer) && !t.signing_keys.is_empty(), "bộ khóa tin cậy thiếu pin hoặc khóa");
        ensure!(t.ca_pins.iter().all(|p| hex::decode(p).is_ok_and(|b| b.len() == 32)), "pin CA sai độ dài");
        let signing_keys = t.signing_keys.into_iter().map(|(id, k)| Ok((id, hex::decode(k)?))).collect::<Result<BTreeMap<_, _>>>()?;
        ensure!(signing_keys.values().all(|k| k.len() == 32), "khóa ký sai độ dài");
        Ok(Identity { signing_keys, ca_pins: t.ca_pins, issuer: t.issuer, trust_version: t.version, ..self.clone() })
    }

    pub fn shared(self) -> Arc<RwLock<Identity>> {
        Arc::new(RwLock::new(self))
    }

    /// Chứng chỉ thiết bị còn do CA cũ cấp.
    pub fn reissue_due(&self) -> bool {
        let ca = self.certificate_chain.get(1).and_then(|c| x509_parser::parse_x509_certificate(c).ok());
        !self.issuer.is_empty() && ca.is_none_or(|(_, c)| hex::encode(chain::sha256(&[c.public_key().raw])) != self.issuer)
    }
}

pub struct Machine {
    pub serial_number: String,
    pub info: pb::MachineInfo,
    pub os_version: String,
    pub agent_version: String,
    pub capabilities: Vec<String>,
}

#[derive(Clone)]
pub struct Link {
    channel: Channel,
    key: Arc<dyn DeviceKey>,
    device_id: String,
    /// Địa chỉ của máy này trên đường tới server, biết được sau khi nối.
    local_ip: LocalIp,
}

type LocalIp = Arc<Mutex<Option<IpAddr>>>;

/// Những địa chỉ đã nối được tới server. Khi máy bị cô lập thì không có DNS, chỉ còn đi thẳng bằng IP.
#[derive(Clone, Debug, Default)]
pub struct Routes(Arc<Mutex<Vec<SocketAddr>>>);

const MAX_ROUTES: usize = 4;
const CONNECT_LIMIT: Duration = Duration::from_secs(4);

impl Routes {
    pub fn new(known: Vec<SocketAddr>) -> Routes {
        Routes(Arc::new(Mutex::new(known)))
    }

    /// Mới dùng nhất đứng đầu.
    pub fn known(&self) -> Vec<SocketAddr> {
        self.0.lock().unwrap().clone()
    }

    fn used(&self, a: SocketAddr) {
        let mut all = self.0.lock().unwrap();
        all.retain(|x| *x != a);
        all.insert(0, a);
        all.truncate(MAX_ROUTES);
    }
}

async fn dial(addr: &str, routes: &Routes) -> std::io::Result<TcpStream> {
    let by_name = tokio::time::timeout(CONNECT_LIMIT, TcpStream::connect(addr)).await.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
    let first = match by_name {
        Ok(t) => return Ok(t),
        Err(e) => e,
    };
    for a in routes.known() {
        if let Ok(Ok(t)) = tokio::time::timeout(CONNECT_LIMIT, TcpStream::connect(a)).await {
            return Ok(t);
        }
    }
    Err(first)
}

#[derive(Debug)]
pub enum UploadError {
    /// Server chờ một seq khác; `None` nếu server không nói rõ.
    OutOfOrder { expected: Option<u64> },
    /// Server đã giữ nội dung khác cho cùng seq. Thử lại không giúp được gì.
    Forked,
    Throttled(Duration),
    Other(Status),
}

fn channel(server: &Server, identity: Option<(&Identity, Arc<dyn DeviceKey>)>, local_ip: LocalIp, routes: Routes) -> Result<Channel> {
    let connector = tls::connector(server, identity)?;
    let addr: Arc<str> = server.addr.as_str().into();
    let endpoint = Endpoint::from_shared(format!("http://{}", server.name))?
        .connect_timeout(Duration::from_secs(25))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10));
    let name = rustls::pki_types::ServerName::try_from(server.name.clone())?;
    Ok(endpoint.connect_with_connector_lazy(tower::service_fn(move |_| {
        let (connector, addr, name, local_ip, routes) = (connector.clone(), addr.clone(), name.clone(), local_ip.clone(), routes.clone());
        async move {
            let tcp = dial(&addr, &routes).await?;
            tcp.set_nodelay(true)?;
            *local_ip.lock().unwrap() = Some(tcp.local_addr()?.ip());
            let peer = tcp.peer_addr()?;
            let tls = connector.connect(name, tcp).await?;
            // Chỉ nhớ địa chỉ sau khi TLS đã chứng minh đó đúng là server.
            routes.used(peer);
            Ok::<_, std::io::Error>(TokioIo::new(tls))
        }
    })))
}

/// Trả thêm `active`: false nghĩa là máy đang chờ admin duyệt.
pub async fn enroll(server: &Server, token: &str, key: &dyn DeviceKey, m: Machine) -> Result<(Identity, bool)> {
    let mut client = pb::enrollment_client::EnrollmentClient::new(channel(server, None, LocalIp::default(), Routes::default())?);
    let res = client
        .enroll(pb::EnrollRequest {
            token: token.into(),
            csr_der: tls::csr(key)?,
            serial_number: m.serial_number,
            hostname: m.info.hostname.clone(),
            os_platform: "windows".into(),
            os_version: m.os_version,
            agent_version: m.agent_version,
            capabilities: m.capabilities,
            machine: Some(m.info),
        })
        .await?
        .into_inner();
    ensure!(!res.certificate_chain_der.is_empty() && res.recovery_key.len() == 32, "server trả hồ sơ ghi danh không đủ");
    let identity = Identity {
        device_id: res.device_id,
        certificate_chain: res.certificate_chain_der,
        signing_keys: res.signing_keys.into_iter().collect(),
        recovery_key: res.recovery_key,
        ca_pins: res.ca_spki_pins.iter().map(hex::encode).collect(),
        issuer: String::new(),
        trust_version: res.trust_version,
    };
    Ok((identity, res.active))
}

impl Link {
    pub fn new(server: &Server, identity: &Identity, key: Arc<dyn DeviceKey>, routes: Routes) -> Result<Link> {
        let local_ip = LocalIp::default();
        let pinned = Server { ca_pins: if identity.ca_pins.is_empty() { server.ca_pins.clone() } else { identity.ca_pins.clone() }, ..server.clone() };
        Ok(Link { channel: channel(&pinned, Some((identity, key.clone())), local_ip.clone(), routes)?, key, device_id: identity.device_id.clone(), local_ip })
    }

    /// Gửi một batch, trả seq cuối server đã COMMIT.
    pub async fn upload(&self, batch: &Batch) -> Result<u64, UploadError> {
        let request = self.sign(batch).map_err(|e| UploadError::Other(Status::internal(format!("{e:#}"))))?;
        let mut request = tonic::Request::new(request);
        request.set_timeout(Duration::from_secs(60));
        let mut client = pb::audit_client::AuditClient::new(self.channel.clone()).max_encoding_message_size(16 << 20);
        match client.upload_batch(request).await {
            Ok(r) => Ok(r.into_inner().acked_through_seq),
            Err(s) => Err(classify(s)),
        }
    }

    fn sign(&self, b: &Batch) -> Result<pb::AuditBatch> {
        let (first, last) = (b.entries.first().context("batch rỗng")?, b.entries.last().context("batch rỗng")?);
        let message = chain::batch_message(&self.device_id, b.stream, first.seq, last.seq, &last.event_hash);
        Ok(pb::AuditBatch {
            batch_id: uuid::Uuid::now_v7().to_string(),
            device_id: self.device_id.clone(),
            stream: match b.stream {
                Stream::Security => pb::AuditStream::Security,
                Stream::Web => pb::AuditStream::Web,
            } as i32,
            first_seq: first.seq,
            last_seq: last.seq,
            prev_hash: b.prev_hash.to_vec(),
            head_hash: last.event_hash.to_vec(),
            signature: self.key.sign_digest(&chain::sha256(&[&message]))?,
            key_id: chain::device_key_id(self.key.spki_der()),
            events: b
                .entries
                .iter()
                .map(|e| pb::AuditEvent {
                    seq: e.seq,
                    tombstone: e.payload.is_none(),
                    payload_sha256: if e.payload.is_none() { e.payload_hash.to_vec() } else { Vec::new() },
                    payload: e.payload.clone().unwrap_or_default(),
                    event_hash: e.event_hash.to_vec(),
                })
                .collect(),
        })
    }

    /// Gia hạn bằng chính khóa cũ; trả chuỗi chứng chỉ mới.
    pub async fn renew(&self) -> Result<Vec<Vec<u8>>> {
        let mut client = pb::enrollment_client::EnrollmentClient::new(self.channel.clone());
        Ok(client.renew_certificate(pb::RenewRequest { csr_der: tls::csr(&*self.key)? }).await?.into_inner().certificate_chain_der)
    }

    /// Báo máy là loại nào và ai đang dùng; máy đang chờ duyệt cũng gửi được.
    pub async fn report_machine(&self, info: pb::MachineInfo) -> Result<()> {
        let mut request = tonic::Request::new(info);
        request.set_timeout(Duration::from_secs(30));
        pb::enrollment_client::EnrollmentClient::new(self.channel.clone()).report_machine(request).await?;
        Ok(())
    }

    /// Server còn nhận máy này không. `false` là máy đã nghỉ hoặc bị thu hồi; mất mạng hay lỗi khác thì trả lỗi.
    pub async fn accepted(&self, info: pb::MachineInfo) -> Result<bool> {
        match self.report_machine(info).await {
            Ok(()) => Ok(true),
            Err(e) if e.downcast_ref::<Status>().is_some_and(|s| s.code() == Code::PermissionDenied) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Gói policy và bộ khóa tin cậy mới hơn những bản này.
    pub async fn policy(&self, current_version: u64, current_trust_version: u64) -> Result<pb::GetBundleResponse> {
        let mut client = pb::policy_client::PolicyClient::new(self.channel.clone());
        Ok(client.get_bundle(pb::GetBundleRequest { current_version, current_trust_version }).await?.into_inner())
    }

    pub async fn check_update(&self, current_version: &str) -> Result<Option<pb::SignedEnvelope>> {
        let mut client = pb::update_client::UpdateClient::new(self.channel.clone());
        Ok(client.check(pb::CheckUpdateRequest { current_version: current_version.into() }).await?.into_inner().manifest)
    }

    pub async fn download(&self, version: &str, mut each: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut client = pb::update_client::UpdateClient::new(self.channel.clone());
        let mut parts = client.download(pb::DownloadRequest { version: version.into() }).await?.into_inner();
        while let Some(p) = parts.message().await? {
            each(&p.data)?;
        }
        Ok(())
    }

    /// Giữ stream heartbeat tới khi đứt kết nối hoặc `beats` đóng. `on_control` nhận yêu cầu của server.
    pub async fn telemetry(&self, beats: tokio::sync::mpsc::Receiver<pb::Heartbeat>, mut on_control: impl FnMut(pb::telemetry_control::Msg)) -> Result<()> {
        use tokio_stream::{StreamExt, wrappers::ReceiverStream};
        let local_ip = self.local_ip.clone();
        let outbound = ReceiverStream::new(beats).map(move |mut h| {
            h.internal_ip = local_ip.lock().unwrap().map(|ip| ip.to_string()).unwrap_or_default();
            pb::AgentTelemetry { heartbeat: Some(h) }
        });
        let mut inbound = pb::telemetry_client::TelemetryClient::new(self.channel.clone()).stream(outbound).await?.into_inner();
        while let Some(m) = inbound.message().await? {
            if let Some(m) = m.msg {
                on_control(m);
            }
        }
        Ok(())
    }

    /// Mở kênh lệnh. Tin đầu tiên trong `replies` phải là hello.
    pub async fn commands(&self, replies: tokio::sync::mpsc::Receiver<pb::AgentCommandMsg>) -> Result<tonic::Streaming<pb::ServerCommandMsg>> {
        let mut client = pb::command_client::CommandClient::new(self.channel.clone());
        Ok(client.connect(tokio_stream::wrappers::ReceiverStream::new(replies)).await?.into_inner())
    }
}

/// `not_after` của chứng chỉ thiết bị, dạng giây Unix.
pub fn certificate_expiry(chain: &[Vec<u8>]) -> Result<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(chain.first().context("thiếu chứng chỉ")?)?;
    Ok(cert.validity().not_after.timestamp())
}

/// `google.rpc.Status` và `RetryInfo`, chỉ những trường cần đọc.
#[derive(Clone, PartialEq, Message)]
struct RpcStatus {
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

#[derive(Clone, PartialEq, Message)]
struct RetryInfo {
    #[prost(message, optional, tag = "1")]
    retry_delay: Option<prost_types::Duration>,
}

fn classify(s: Status) -> UploadError {
    let details = RpcStatus::decode(s.details()).unwrap_or_default().details;
    let find = |name: &str| details.iter().find(|a| a.type_url.ends_with(name)).map(|a| a.value.as_slice());
    match s.code() {
        Code::Aborted if find("dlp.v1.ChainState").is_some() => UploadError::Forked,
        Code::OutOfRange => UploadError::OutOfOrder {
            expected: find("dlp.v1.ChainState").and_then(|b| pb::ChainState::decode(b).ok()).map(|c| c.expected_seq),
        },
        Code::ResourceExhausted => {
            let delay = find("google.rpc.RetryInfo").and_then(|b| RetryInfo::decode(b).ok()).and_then(|r| r.retry_delay);
            UploadError::Throttled(delay.and_then(|d| Duration::try_from(d).ok()).unwrap_or(Duration::from_secs(5)))
        }
        _ => UploadError::Other(s),
    }
}
