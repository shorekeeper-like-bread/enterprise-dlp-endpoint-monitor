use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use dlp_core::chain;
use rcgen::PublicKeyData;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureAlgorithm, SignatureScheme,
    client::{
        ResolvesClientCert, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, ServerName, UnixTime},
    sign::{CertifiedKey, Signer, SigningKey},
};
use tokio_rustls::TlsConnector;

use crate::{DeviceKey, Identity, Server};

pub fn connector(server: &Server, identity: Option<(&Identity, Arc<dyn DeviceKey>)>) -> Result<TlsConnector> {
    // aws-lc-rs có trao đổi khóa hậu lượng tử nhưng cần thêm CMake và NASM để biên dịch; xem DECISIONS.
    #[expect(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let pins = server
        .ca_pins
        .iter()
        .map(|p| hex::decode(p)?.try_into().ok().context("pin CA phải dài 32 byte"))
        .collect::<Result<Vec<chain::Hash>>>()?;
    ensure!(!pins.is_empty(), "thiếu pin CA của server");
    let verifier = PinnedCa { pins, provider: provider.clone() };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        Some((id, key)) => {
            let chain = id.certificate_chain.iter().cloned().map(CertificateDer::from).collect();
            builder.with_client_cert_resolver(Arc::new(DeviceCert(Arc::new(CertifiedKey::new(chain, Arc::new(TlsKey(key)))))))
        }
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Chỉ tin CA trung gian có SPKI nằm trong danh sách pin, bỏ qua kho CA của Windows: nhân viên
/// hoặc phần mềm khác thêm root CA vào máy cũng không chen được vào giữa.
#[derive(Debug)]
struct PinnedCa {
    pins: Vec<chain::Hash>,
    provider: Arc<CryptoProvider>,
}

impl PinnedCa {
    fn inner(&self, intermediates: &[CertificateDer<'_>]) -> Result<Arc<WebPkiServerVerifier>, Error> {
        let mut roots = RootCertStore::empty();
        for c in intermediates {
            let spki = x509_parser::parse_x509_certificate(c).map(|(_, x)| chain::sha256(&[x.public_key().raw]));
            if spki.is_ok_and(|h| self.pins.contains(&h)) {
                roots.add(c.clone().into_owned())?;
            }
        }
        if roots.is_empty() {
            return Err(Error::General("CA của server không khớp pin".into()));
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone()).build().map_err(|e| Error::General(e.to_string()))
    }
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner(intermediates)?.verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("chỉ dùng TLS 1.3".into()))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Luôn gửi chứng chỉ, kể cả khi đã hết hạn, để server là bên quyết định.
#[derive(Debug)]
struct DeviceCert(Arc<CertifiedKey>);

impl ResolvesClientCert for DeviceCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug)]
struct TlsKey(Arc<dyn DeviceKey>);

impl SigningKey for TlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256).then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for TlsKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign_digest(&chain::sha256(&[message])).map_err(|e| Error::General(format!("{e:#}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct CsrKey<'a> {
    key: &'a dyn DeviceKey,
    /// Điểm không nén, 65 byte cuối của SPKI P-256.
    point: &'a [u8],
}

impl PublicKeyData for CsrKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for CsrKey<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key.sign_digest(&chain::sha256(&[message])).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

pub fn csr(key: &dyn DeviceKey) -> Result<Vec<u8>> {
    let spki = key.spki_der();
    let point = spki.len().checked_sub(65).map(|at| &spki[at..]).context("SPKI không phải P-256")?;
    Ok(rcgen::CertificateParams::default().serialize_request(&CsrKey { key, point })?.der().to_vec())
}
