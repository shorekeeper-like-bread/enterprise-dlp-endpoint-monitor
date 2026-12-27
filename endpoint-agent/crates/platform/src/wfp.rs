//! Cô lập mạng bằng Windows Filtering Platform. Bộ lọc nằm lại qua khởi động và khi agent chết;
//! chỉ `release` mới gỡ. Mọi thay đổi nằm trong một transaction nên không bao giờ có trạng thái nửa vời.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use windows::{
    Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*, System::Rpc::RPC_C_AUTHN_WINNT},
    core::{GUID, HSTRING, PCWSTR, PWSTR},
};

const PROVIDER: GUID = GUID::from_u128(0x6b1f0d52_7a3e_4c0b_9f6d_0d1a5c7e21d0);
const SUBLAYER: GUID = GUID::from_u128(0x6b1f0d52_7a3e_4c0b_9f6d_0d1a5c7e21d1);
const NOT_FOUND: [u32; 3] = [0x8032_0003, 0x8032_0005, 0x8032_0007];
const ALREADY_EXISTS: u32 = 0x8032_0009;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
/// Router và neighbor discovery; thiếu chúng thì IPv6 không tìm được cả gateway.
const NDP_TYPES: std::ops::RangeInclusive<u16> = 133..=137;

const CONNECT: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
const ACCEPT: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

pub fn parse_cidr(s: &str) -> Result<Cidr> {
    let (addr, prefix) = s.trim().split_once('/').with_context(|| format!("{s}: thiếu /độ dài"))?;
    let (addr, prefix): (IpAddr, u8) = (addr.parse().with_context(|| s.to_owned())?, prefix.parse().with_context(|| s.to_owned())?);
    ensure!(prefix > 0 && prefix <= if addr.is_ipv4() { 32 } else { 128 }, "{s}: độ dài không hợp lệ");
    Ok(Cidr { addr, prefix })
}

#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// Chương trình duy nhất được nối tới server.
    pub agent: PathBuf,
    pub servers: Vec<SocketAddr>,
    /// Rỗng nghĩa là cô lập hoàn toàn.
    pub internal: Vec<Cidr>,
}

struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn check(code: u32, what: &str) -> Result<()> {
    ensure!(code == 0, "{what}: lỗi WFP 0x{code:08x}");
    Ok(())
}

fn open() -> Result<Engine> {
    let mut h = HANDLE::default();
    check(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut h) }, "mở WFP (cần quyền admin và dịch vụ Base Filtering Engine)")?;
    Ok(Engine(h))
}

fn transaction(e: &Engine, f: impl FnOnce() -> Result<usize>) -> Result<usize> {
    check(unsafe { FwpmTransactionBegin0(e.0, 0) }, "mở transaction")?;
    match f() {
        Ok(n) => check(unsafe { FwpmTransactionCommit0(e.0) }, "ghi transaction").map(|()| n),
        Err(err) => {
            unsafe { FwpmTransactionAbort0(e.0) };
            Err(err)
        }
    }
}

/// Khóa của mọi bộ lọc do ta tạo.
fn ours(e: &Engine) -> Result<Vec<GUID>> {
    let mut out = Vec::new();
    // Phải liệt kê từng lớp, và xin rõ thì bộ lọc boot-time mới hiện ra.
    for layer in CONNECT.into_iter().chain(ACCEPT) {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut h = HANDLE::default();
        check(unsafe { FwpmFilterCreateEnumHandle0(e.0, Some(&template), &mut h) }, "liệt kê bộ lọc")?;
        let r = (|| -> Result<()> {
            loop {
                let (mut entries, mut n) = (std::ptr::null_mut(), 0);
                check(unsafe { FwpmFilterEnum0(e.0, h, 256, &mut entries, &mut n) }, "đọc bộ lọc")?;
                // SAFETY: WFP trả mảng n con trỏ hợp lệ, sống tới FwpmFreeMemory0.
                unsafe {
                    if n > 0 {
                        out.extend(std::slice::from_raw_parts(entries, n as usize).iter().map(|f| (**f).filterKey));
                    }
                    FwpmFreeMemory0((&raw mut entries).cast());
                }
                if n < 256 {
                    return Ok(());
                }
            }
        })();
        unsafe { FwpmFilterDestroyEnumHandle0(e.0, h) };
        r?;
    }
    out.sort_by_key(GUID::to_u128);
    out.dedup();
    Ok(out)
}

fn delete(code: u32, what: &str) -> Result<()> {
    if NOT_FOUND.contains(&code) { Ok(()) } else { check(code, what) }
}

fn clear(e: &Engine) -> Result<usize> {
    let all = ours(e)?;
    for k in &all {
        delete(unsafe { FwpmFilterDeleteByKey0(e.0, k) }, "gỡ bộ lọc")?;
    }
    Ok(all.len())
}

/// Gỡ sạch, trả số bộ lọc đã gỡ.
pub fn release() -> Result<usize> {
    let e = open()?;
    transaction(&e, || {
        let n = clear(&e)?;
        delete(unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER) }, "gỡ sublayer")?;
        delete(unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) }, "gỡ provider")?;
        Ok(n)
    })
}

pub fn count() -> Result<usize> {
    Ok(ours(&open()?)?.len())
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn of(path: &Path) -> Result<AppId> {
        let mut p = std::ptr::null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut p) }, &format!("nhận diện {}", path.display()))?;
        Ok(AppId(p))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

enum When<'a> {
    Loopback,
    App(&'a AppId),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    Remote(Cidr),
}

struct Filter<'a> {
    layer: GUID,
    name: &'a str,
    permit: bool,
    when: Vec<When<'a>>,
}

fn host(ip: IpAddr) -> Cidr {
    Cidr { addr: ip, prefix: if ip.is_ipv4() { 32 } else { 128 } }
}

fn plan<'a>(rules: &Rules, agent: &'a AppId, svchost: &'a AppId) -> Vec<Filter<'a>> {
    use When::*;
    let mut out = Vec::new();
    for v6 in [0, 1] {
        let of_family = |ip: &IpAddr| ip.is_ipv6() == (v6 == 1);
        for s in rules.servers.iter().filter(|s| of_family(&s.ip())) {
            out.push(Filter { layer: CONNECT[v6], name: "DLP: agent tới server", permit: true, when: vec![App(agent), Protocol(TCP), Remote(host(s.ip())), RemotePort(s.port())] });
        }
        let (client, server) = [(68, 67), (546, 547)][v6];
        for layer in [CONNECT[v6], ACCEPT[v6]] {
            out.push(Filter { layer, name: "DLP: loopback", permit: true, when: vec![Loopback] });
            out.push(Filter { layer, name: "DLP: DHCP", permit: true, when: vec![App(svchost), Protocol(UDP), LocalPort(client), RemotePort(server)] });
            for c in rules.internal.iter().filter(|c| of_family(&c.addr)) {
                out.push(Filter { layer, name: "DLP: mạng nội bộ", permit: true, when: vec![Remote(*c)] });
            }
            if v6 == 1 {
                // Ở các lớp ALE, loại ICMP nằm trong trường cổng nội bộ.
                out.extend(NDP_TYPES.map(|t| Filter { layer, name: "DLP: neighbor discovery", permit: true, when: vec![Protocol(ICMPV6), LocalPort(t)] }));
            }
            out.push(Filter { layer, name: "DLP: chặn còn lại", permit: false, when: Vec::new() });
        }
    }
    out
}

fn add(e: &Engine, f: &Filter, flags: FWPM_FILTER_FLAGS) -> Result<()> {
    // Các giá trị mà điều kiện trỏ tới; phải sống tới khi gọi xong.
    let mut v4 = Vec::with_capacity(f.when.len());
    let mut v6 = Vec::with_capacity(f.when.len());
    let mut conditions = Vec::with_capacity(f.when.len());
    for w in &f.when {
        let mut c = FWPM_FILTER_CONDITION0 { matchType: FWP_MATCH_EQUAL, ..Default::default() };
        let v = &mut c.conditionValue;
        match w {
            When::Loopback => {
                c.fieldKey = FWPM_CONDITION_FLAGS;
                c.matchType = FWP_MATCH_FLAGS_ALL_SET;
                v.r#type = FWP_UINT32;
                v.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            }
            When::App(a) => {
                c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                v.r#type = FWP_BYTE_BLOB_TYPE;
                v.Anonymous.byteBlob = a.0;
            }
            When::Protocol(p) => {
                c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                v.r#type = FWP_UINT8;
                v.Anonymous.uint8 = *p;
            }
            When::LocalPort(p) | When::RemotePort(p) => {
                c.fieldKey = if matches!(w, When::LocalPort(_)) { FWPM_CONDITION_IP_LOCAL_PORT } else { FWPM_CONDITION_IP_REMOTE_PORT };
                v.r#type = FWP_UINT16;
                v.Anonymous.uint16 = *p;
            }
            When::Remote(Cidr { addr: IpAddr::V4(a), prefix }) => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                v4.push(FWP_V4_ADDR_AND_MASK { addr: (*a).into(), mask: u32::MAX << (32 - u32::from(*prefix)) });
                v.r#type = FWP_V4_ADDR_MASK;
                v.Anonymous.v4AddrMask = v4.last_mut().unwrap();
            }
            When::Remote(Cidr { addr: IpAddr::V6(a), prefix }) => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                v6.push(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: *prefix });
                v.r#type = FWP_V6_ADDR_MASK;
                v.Anonymous.v6AddrMask = v6.last_mut().unwrap();
            }
        }
        conditions.push(c);
    }
    let mut provider = PROVIDER;
    let mut name: Vec<u16> = f.name.encode_utf16().chain([0]).collect();
    let mut filter = FWPM_FILTER0 {
        filterKey: GUID::from_u128(uuid::Uuid::new_v4().as_u128()),
        displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
        // Quyết định của ta là cuối cùng, bộ lọc ở sublayer khác không lật lại được.
        flags: if f.permit { flags } else { flags | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT },
        providerKey: &mut provider,
        layerKey: f.layer,
        subLayerKey: SUBLAYER,
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        ..Default::default()
    };
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = if f.permit { 15 } else { 0 };
    filter.action.r#type = if f.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    check(unsafe { FwpmFilterAdd0(e.0, &filter, None, None) }, &format!("thêm bộ lọc “{}”", f.name))
}

/// Thay toàn bộ bộ lọc cũ bằng bộ mới, trả số bộ lọc đã đặt.
pub fn isolate(rules: &Rules) -> Result<usize> {
    let e = open()?;
    let agent = AppId::of(&rules.agent)?;
    let svchost = AppId::of(Path::new(r"C:\Windows\System32\svchost.exe"))?;
    let filters = plan(rules, &agent, &svchost);
    transaction(&e, || {
        clear(&e)?;
        let mut name: Vec<u16> = "DLP\0".encode_utf16().collect();
        let display = FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() };
        let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: display, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
        let exists = |code: u32, what: &str| if code == ALREADY_EXISTS { Ok(()) } else { check(code, what) };
        exists(unsafe { FwpmProviderAdd0(e.0, &provider, None) }, "tạo provider")?;
        let mut key = PROVIDER;
        let sublayer = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: display, flags: FWPM_SUBLAYER_FLAG_PERSISTENT, providerKey: &mut key, weight: u16::MAX, ..Default::default() };
        exists(unsafe { FwpmSubLayerAdd0(e.0, &sublayer, None) }, "tạo sublayer")?;
        // Hai cờ không đặt chung được: một bộ cho lúc máy đang khởi động, một bộ cho sau đó.
        for flags in [FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT] {
            for f in &filters {
                add(&e, f, flags)?;
            }
        }
        Ok(filters.len() * 2)
    })
}

/// Thử nối ra địa chỉ dành cho tài liệu (RFC 5737, RFC 3849). Bị WFP chặn thì hệ thống trả lời ngay là không có
/// quyền, nên không gói tin nào rời máy. Trả `false` nếu máy không có đường mạng nào để thử.
pub fn blocked() -> Result<bool> {
    const DENIED: i32 = 10013;
    const UNREACHABLE: [i32; 2] = [10051, 10065];
    let mut proven = false;
    for ip in [IpAddr::from([192, 0, 2, 1]), Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()] {
        match std::net::TcpStream::connect_timeout(&SocketAddr::new(ip, 443), Duration::from_millis(700)) {
            Err(e) if e.raw_os_error() == Some(DENIED) => proven = true,
            Err(e) if e.raw_os_error().is_some_and(|c| UNREACHABLE.contains(&c)) => {}
            Err(e) => bail!("kết nối tới {ip} không bị chặn ngay ({e})"),
            Ok(_) => bail!("kết nối tới {ip} thành công"),
        }
    }
    Ok(proven)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs() {
        assert_eq!(parse_cidr("10.0.0.0/8").unwrap(), Cidr { addr: "10.0.0.0".parse().unwrap(), prefix: 8 });
        for bad in ["10.0.0.0", "10.0.0.0/33", "0.0.0.0/0", "fd00::/129", "x/8"] {
            assert!(parse_cidr(bad).is_err(), "{bad}");
        }
    }

    // Lập kế hoạch thì không đụng tới máy; thêm bộ lọc thật chỉ thử trong máy ảo.
    #[test]
    fn hard_isolation_leaves_only_what_the_spec_allows() {
        let (a, b) = (AppId(std::ptr::null_mut()), AppId(std::ptr::null_mut()));
        let rules = Rules { agent: PathBuf::new(), servers: vec!["10.0.0.5:8443".parse().unwrap()], internal: Vec::new() };
        let f = plan(&rules, &a, &b);
        for layer in CONNECT.into_iter().chain(ACCEPT) {
            assert_eq!(f.iter().filter(|f| f.layer == layer && !f.permit && f.when.is_empty()).count(), 1, "lớp nào cũng phải có bộ chặn cuối");
        }
        assert_eq!(f.iter().filter(|f| f.when.iter().any(|w| matches!(w, When::Remote(_)))).count(), 1);
        assert!(f.iter().filter(|f| f.permit).all(|f| !f.when.is_empty()));
        assert!(!f.iter().any(|f| f.when.iter().any(|w| matches!(w, When::RemotePort(53)))), "không được mở DNS");
        std::mem::forget((a, b));
    }
}
