//! Đóng gói agent thành MSI: `dlp-installer <thư mục chứa exe> <file.msi> --company Tên --extension-id ID…`
//!
//! Mọi thứ là bảng chuẩn của Windows Installer, nên cài, gỡ và rollback do Windows lo. Custom action duy
//! nhất hỏi agent xem token gỡ có đúng không. Cấu hình máy đi qua property lúc cài:
//!
//! `msiexec /i dlp.msi /qn SERVER_ADDR=ip:8443 SERVER_NAME=ten CA_PINS=hex,hex RELEASE_KEY=hex ENROLL_TOKEN=...`
//! `msiexec /x dlp.msi /qn UNINSTALL_TOKEN=...`

use std::{
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use msi::{Category, CodePage, Column, Insert, Package, PackageType, Value};
use uuid::Uuid;

/// Không bao giờ đổi: Windows dựa vào nó để biết bản mới thay bản cũ.
const UPGRADE_CODE: Uuid = Uuid::from_u128(0x0e6d7b52_3f0a_4c67_9d9b_5a1c2be74d10);
const EXES: [&str; 6] = ["dlp-agentd.exe", "dlp-guard.exe", "dlp-session.exe", "dlp-lockui.exe", "dlp-rescue.exe", "dlp-browser-host.exe"];
const HOST_MANIFEST: &str = "dlp-browser-host.json";
const HOST: &str = "vn.congty.dlp";
/// Chỉ SYSTEM và Administrators.
const ADMIN_ONLY_KEY: &str = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";
const ADMIN_ONLY_DIR: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const BIT64: i32 = 256;
const PERMANENT: i32 = 16;
const REGISTRY_KEY_PATH: i32 = 4;

struct Options {
    bin: PathBuf,
    out: PathBuf,
    company: String,
    extension_ids: Vec<String>,
    version: String,
}

fn options(args: impl IntoIterator<Item = String>) -> Result<Options> {
    let mut it = args.into_iter();
    let (bin, out) = (it.next().context("thiếu thư mục chứa exe")?.into(), it.next().context("thiếu tên file .msi")?.into());
    let mut o = Options { bin, out, company: "CongTy".into(), extension_ids: Vec::new(), version: env!("CARGO_PKG_VERSION").into() };
    while let Some(a) = it.next() {
        let v = it.next().with_context(|| format!("{a} thiếu giá trị"))?;
        match a.as_str() {
            "--company" => o.company = v,
            "--version" => {
                ensure!(v.split('.').count() == 3 && v.split('.').all(|n| n.parse::<u16>().is_ok()), "phiên bản sai: {v}");
                o.version = v;
            }
            "--extension-id" => {
                ensure!(v.len() == 32 && v.bytes().all(|b| (b'a'..=b'p').contains(&b)), "ID extension sai: {v}");
                o.extension_ids.push(v);
            }
            _ => bail!("không hiểu {a}"),
        }
    }
    ensure!(!o.company.is_empty() && !o.company.contains(['\\', '/', ':', '|', '*', '?', '"', '<', '>']), "tên công ty phải dùng được làm tên thư mục");
    Ok(o)
}

type Db = Package<Cursor<Vec<u8>>>;

fn table(db: &mut Db, name: &str, columns: Vec<Column>, rows: Vec<Vec<Value>>) -> Result<()> {
    db.create_table(name, columns).with_context(|| format!("tạo bảng {name}"))?;
    if !rows.is_empty() {
        db.insert_rows(Insert::into(name).rows(rows)).with_context(|| format!("ghi bảng {name}"))?;
    }
    Ok(())
}

fn s(v: impl Into<String>) -> Value {
    Value::Str(v.into())
}

fn guid(u: Uuid) -> Value {
    s(u.braced().to_string().to_uppercase())
}

fn id(name: &str) -> Column {
    Column::build(name).primary_key().id_string(72)
}

fn text(name: &str) -> Column {
    Column::build(name).nullable().formatted_string(255)
}

fn build(o: &Options) -> Result<Vec<u8>> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for e in EXES {
        let p = o.bin.join(e);
        files.push((e.into(), fs::read(&p).with_context(|| format!("đọc {}", p.display()))?));
    }
    let origins = o.extension_ids.iter().map(|i| format!("\"chrome-extension://{i}/\"")).collect::<Vec<_>>().join(", ");
    let manifest = format!("{{\n  \"name\": \"{HOST}\",\n  \"description\": \"DLP\",\n  \"path\": \"dlp-browser-host.exe\",\n  \"type\": \"stdio\",\n  \"allowed_origins\": [{origins}]\n}}\n");
    files.push((HOST_MANIFEST.into(), manifest.into_bytes()));

    let mut db = Package::create(PackageType::Installer, Cursor::new(Vec::new()))?;
    let info = db.summary_info_mut();
    // Windows Installer đọc mọi chuỗi ở đây ra rỗng nếu bảng mã là UTF-8, rồi báo 1620 "không mở được gói".
    info.set_codepage(CodePage::Windows1252);
    info.set_title("DLP Agent");
    info.set_author(o.company.clone());
    info.set_subject("DLP Agent");
    info.set_arch("x64");
    info.set_languages(&[1033.into()]);
    info.set_uuid(Uuid::new_v4());
    info.set_page_count(500); // cần Windows Installer 5.0 cho MsiLockPermissionsEx
    info.set_word_count(2); // file nằm trong cab nén, tên dài
    info.set_creation_time_to_now();
    info.set_creating_application("dlp-installer");

    // Component giữ GUID cố định giữa các phiên bản.
    let component = |name: &str| guid(Uuid::new_v5(&UPGRADE_CODE, name.as_bytes()));
    let file_id = |name: &str| name.replace('-', "_");
    let version = o.version.as_str();

    let properties = [
        ("ProductName", "DLP Agent".to_owned()),
        ("ProductVersion", version.into()),
        ("ProductLanguage", "1033".into()),
        ("Manufacturer", o.company.clone()),
        ("ProductCode", Uuid::new_v4().braced().to_string().to_uppercase()),
        ("UpgradeCode", UPGRADE_CODE.braced().to_string().to_uppercase()),
        ("ALLUSERS", "1".into()),
        ("ARPNOMODIFY", "1".into()),
        ("MSIRESTARTMANAGERCONTROL", "Disable".into()),
        // Khóa thật còn cần file ALLOW_ENFORCEMENT do IT đặt.
        ("ENFORCEMENT", "dry_run".into()),
        // Token không được xuất hiện trong log cài đặt.
        ("MsiHiddenProperties", "ENROLL_TOKEN;UNINSTALL_TOKEN".into()),
        ("SecureCustomProperties", "BROWSER_EXTENSION;CA_PINS;ENFORCEMENT;ENROLL_TOKEN;OLDVERSIONFOUND;NEWERVERSIONFOUND;RELEASE_KEY;SERVER_ADDR;SERVER_NAME;UNINSTALL_TOKEN".into()),
    ];
    table(&mut db, "Property", vec![id("Property"), Column::build("Value").text_string(0)], properties.into_iter().map(|(k, v)| vec![s(k), s(v)]).collect())?;

    let dirs = [
        ("TARGETDIR", Value::Null, "SourceDir".to_owned()),
        ("ProgramFiles64Folder", s("TARGETDIR"), ".".into()),
        ("COMPANYDIR", s("ProgramFiles64Folder"), format!("COMPANY|{}", o.company)),
        ("INSTALLDIR", s("COMPANYDIR"), "DLP".into()),
        ("CommonAppDataFolder", s("TARGETDIR"), ".".into()),
        ("DATADIR", s("CommonAppDataFolder"), "DLP".into()),
    ];
    table(
        &mut db,
        "Directory",
        vec![id("Directory"), Column::build("Directory_Parent").nullable().id_string(72), Column::build("DefaultDir").category(Category::DefaultDir).string(255)],
        dirs.into_iter().map(|(a, b, c)| vec![s(a), b, s(c)]).collect(),
    )?;

    let mut components: Vec<Vec<Value>> = files
        .iter()
        .map(|(n, _)| vec![s(file_id(n)), component(n), s("INSTALLDIR"), Value::Int(BIT64), Value::Null, s(file_id(n))])
        .collect();
    components.push(vec![s("Data"), component("data"), s("DATADIR"), Value::Int(BIT64 | PERMANENT), Value::Null, Value::Null]);
    // Giữ lại khi nâng cấp mà không truyền lại property.
    components.push(vec![s("Config"), component("config"), s("INSTALLDIR"), Value::Int(BIT64 | PERMANENT | REGISTRY_KEY_PATH), s("SERVER_ADDR"), s("cfg_addr")]);
    components.push(vec![s("Token"), component("token"), s("INSTALLDIR"), Value::Int(BIT64 | PERMANENT | REGISTRY_KEY_PATH), s("ENROLL_TOKEN"), s("cfg_token")]);
    components.push(vec![s("NativeHost"), component("native-host"), s("INSTALLDIR"), Value::Int(BIT64 | REGISTRY_KEY_PATH), Value::Null, s("host_chrome")]);
    components.push(vec![s("BrowserPolicy"), component("browser-policy"), s("INSTALLDIR"), Value::Int(BIT64 | REGISTRY_KEY_PATH), s("BROWSER_EXTENSION"), s("pol_chrome_force")]);
    // Luôn cài: máy chưa có extension thì DNS của Windows là nguồn nhật ký web duy nhất, mà Chrome và Edge mặc định tự phân giải tên miền.
    components.push(vec![s("BrowserDns"), component("browser-dns"), s("INSTALLDIR"), Value::Int(BIT64 | REGISTRY_KEY_PATH), Value::Null, s("pol_chrome_dns")]);
    let component_ids: Vec<Value> = components.iter().map(|c| c[0].clone()).collect();
    table(
        &mut db,
        "Component",
        vec![
            id("Component"),
            Column::build("ComponentId").nullable().category(Category::Guid).string(38),
            Column::build("Directory_").id_string(72),
            Column::build("Attributes").int16(),
            Column::build("Condition").nullable().category(Category::Condition).string(255),
            Column::build("KeyPath").nullable().id_string(72),
        ],
        components,
    )?;
    table(
        &mut db,
        "Feature",
        vec![
            Column::build("Feature").primary_key().id_string(38),
            Column::build("Feature_Parent").nullable().id_string(38),
            text("Title"),
            text("Description"),
            Column::build("Display").nullable().int16(),
            Column::build("Level").int16(),
            Column::build("Directory_").nullable().id_string(72),
            Column::build("Attributes").int16(),
        ],
        vec![vec![s("Agent"), Value::Null, s("DLP Agent"), Value::Null, Value::Int(1), Value::Int(1), s("INSTALLDIR"), Value::Int(0)]],
    )?;
    table(
        &mut db,
        "FeatureComponents",
        vec![Column::build("Feature_").primary_key().id_string(38), Column::build("Component_").primary_key().id_string(72)],
        component_ids.into_iter().map(|c| vec![s("Agent"), c]).collect(),
    )?;

    // Bảng Media đòi thứ tự file trong cab trùng `Sequence`.
    table(
        &mut db,
        "File",
        vec![
            id("File"),
            Column::build("Component_").id_string(72),
            Column::build("FileName").category(Category::Filename).string(255),
            Column::build("FileSize").int32(),
            Column::build("Version").nullable().category(Category::Version).string(72),
            Column::build("Language").nullable().category(Category::Language).string(20),
            Column::build("Attributes").nullable().int16(),
            Column::build("Sequence").int16(),
        ],
        files
            .iter()
            .enumerate()
            .map(|(i, (n, b))| {
                let ext = Path::new(n).extension().unwrap_or_default().to_string_lossy().to_uppercase();
                let short = &ext[..ext.len().min(3)];
                vec![s(file_id(n)), s(file_id(n)), s(format!("DLP{i}.{short}|{n}")), Value::Int(b.len() as i32), Value::Null, Value::Null, Value::Int(512), Value::Int(i as i32 + 1)]
            })
            .collect(),
    )?;
    table(
        &mut db,
        "Media",
        vec![
            Column::build("DiskId").primary_key().int16(),
            Column::build("LastSequence").int16(),
            Column::build("DiskPrompt").nullable().text_string(64),
            Column::build("Cabinet").nullable().category(Category::Cabinet).string(255),
            Column::build("VolumeLabel").nullable().text_string(32),
            Column::build("Source").nullable().category(Category::Property).string(72),
        ],
        vec![vec![Value::Int(1), Value::Int(files.len() as i32), Value::Null, s("#dlp.cab"), Value::Null, Value::Null]],
    )?;

    let service = |name: &str, title: &str, about: &str| {
        vec![
            s(file_id(name)), s(name), s(title), Value::Int(16), Value::Int(2), Value::Int(1 | 32768), Value::Null, Value::Null, Value::Null, Value::Null, Value::Null, s(file_id(&format!("{name}.exe"))), s(about),
        ]
    };
    table(
        &mut db,
        "ServiceInstall",
        vec![
            id("ServiceInstall"),
            Column::build("Name").formatted_string(255),
            text("DisplayName"),
            Column::build("ServiceType").int32(),
            Column::build("StartType").int32(),
            Column::build("ErrorControl").int32(),
            text("LoadOrderGroup"),
            text("Dependencies"),
            text("StartName"),
            text("Password"),
            text("Arguments"),
            Column::build("Component_").id_string(72),
            text("Description"),
        ],
        vec![
            service("dlp-agentd", "DLP Agent", "Giám sát bảo mật trên máy do công ty cấp"),
            service("dlp-guard", "DLP Guard", "Giữ cho DLP Agent luôn chạy"),
        ],
    )?;
    // 1 chạy khi cài, 2 dừng khi cài, 32 dừng khi gỡ, 128 xóa khi gỡ.
    let control = |n: &str| vec![s(file_id(n)), s(n), Value::Int(1 | 2 | 32 | 128), Value::Null, Value::Int(1), s(file_id(&format!("{n}.exe")))];
    table(
        &mut db,
        "ServiceControl",
        vec![id("ServiceControl"), Column::build("Name").formatted_string(255), Column::build("Event").int16(), text("Arguments"), Column::build("Wait").nullable().int16(), Column::build("Component_").id_string(72)],
        vec![control("dlp-guard"), control("dlp-agentd")],
    )?;

    const HKLM: i32 = 2;
    let config = r"SOFTWARE\DLP";
    let (chrome, edge) = (r"SOFTWARE\Policies\Google\Chrome", r"SOFTWARE\Policies\Microsoft\Edge");
    let forced = |b: &str| format!(r"{b}\ExtensionInstallForcelist");
    let mut registry = vec![
        ("cfg_addr", config.to_owned(), "server_addr", "[SERVER_ADDR]", "Config"),
        ("cfg_name", config.to_owned(), "server_name", "[SERVER_NAME]", "Config"),
        ("cfg_pins", config.to_owned(), "ca_pins", "[CA_PINS]", "Config"),
        ("cfg_release", config.to_owned(), "release_key", "[RELEASE_KEY]", "Config"),
        ("cfg_extension", config.to_owned(), "browser_extension", "[BROWSER_EXTENSION]", "Config"),
        ("cfg_enforcement", config.to_owned(), "enforcement", "[ENFORCEMENT]", "Config"),
        ("cfg_token", config.to_owned(), "enroll_token", "[ENROLL_TOKEN]", "Token"),
        ("host_chrome", format!(r"SOFTWARE\Google\Chrome\NativeMessagingHosts\{HOST}"), "", "[INSTALLDIR]dlp-browser-host.json", "NativeHost"),
        ("host_edge", format!(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{HOST}"), "", "[INSTALLDIR]dlp-browser-host.json", "NativeHost"),
        ("pol_chrome_force", forced(chrome), "8801", "[BROWSER_EXTENSION]", "BrowserPolicy"),
        ("pol_edge_force", forced(edge), "8801", "[BROWSER_EXTENSION]", "BrowserPolicy"),
        ("pol_chrome_private", chrome.to_owned(), "IncognitoModeAvailability", "#1", "BrowserPolicy"),
        ("pol_edge_private", edge.to_owned(), "InPrivateModeAvailability", "#1", "BrowserPolicy"),
    ];
    for (rows, browser) in [(["pol_chrome_doh", "pol_chrome_dns", "pol_chrome_prerender"], chrome), (["pol_edge_doh", "pol_edge_dns", "pol_edge_prerender"], edge)] {
        registry.push((rows[0], browser.to_owned(), "DnsOverHttpsMode", "off", "BrowserDns"));
        registry.push((rows[1], browser.to_owned(), "BuiltInDnsClientEnabled", "#0", "BrowserDns"));
        // Trang tải trước không ai xem nhưng vẫn sinh lượt DNS.
        registry.push((rows[2], browser.to_owned(), "NetworkPredictionOptions", "#2", "BrowserDns"));
    }
    table(
        &mut db,
        "Registry",
        vec![
            id("Registry"),
            Column::build("Root").int16(),
            Column::build("Key").category(Category::RegPath).string(255),
            text("Name"),
            Column::build("Value").nullable().formatted_string(0),
            Column::build("Component_").id_string(72),
        ],
        registry.into_iter().map(|(i, k, n, v, c)| vec![s(i), Value::Int(HKLM), s(k), if n.is_empty() { Value::Null } else { s(n) }, s(v), s(c)]).collect(),
    )?;
    table(&mut db, "CreateFolder", vec![Column::build("Directory_").primary_key().id_string(72), Column::build("Component_").primary_key().id_string(72)], vec![vec![s("DATADIR"), s("Data")]])?;
    let lock = |i: &str, object: &str, table: &str, sddl: &str| vec![s(i), s(object), s(table), s(sddl), Value::Null];
    table(
        &mut db,
        "MsiLockPermissionsEx",
        vec![id("MsiLockPermissionsEx"), Column::build("LockObject").id_string(72), Column::build("Table").id_string(32), Column::build("SDDLText").category(Category::FormattedSddlText).string(0), Column::build("Condition").nullable().category(Category::Condition).string(255)],
        vec![
            lock("lock_data", "DATADIR", "CreateFolder", ADMIN_ONLY_DIR),
            lock("lock_config", "cfg_addr", "Registry", ADMIN_ONLY_KEY),
            lock("lock_token", "cfg_token", "Registry", ADMIN_ONLY_KEY),
        ],
    )?;

    // 256: chỉ tìm, không gỡ; 1: chuyển trạng thái feature.
    table(
        &mut db,
        "Upgrade",
        vec![
            Column::build("UpgradeCode").primary_key().category(Category::Guid).string(38),
            Column::build("VersionMin").primary_key().nullable().text_string(20),
            Column::build("VersionMax").primary_key().nullable().text_string(20),
            Column::build("Language").primary_key().nullable().category(Category::Language).string(255),
            Column::build("Attributes").primary_key().int32(),
            Column::build("Remove").nullable().formatted_string(255),
            Column::build("ActionProperty").category(Category::UpperCase).string(72),
        ],
        vec![
            vec![guid(UPGRADE_CODE), s("0.0.0"), s(version), Value::Null, Value::Int(256), Value::Null, s("OLDVERSIONFOUND")],
            vec![guid(UPGRADE_CODE), s(version), Value::Null, Value::Null, Value::Int(2), Value::Null, s("NEWERVERSIONFOUND")],
        ],
    )?;
    table(
        &mut db,
        "LaunchCondition",
        vec![Column::build("Condition").primary_key().category(Category::Condition).string(255), Column::build("Description").formatted_string(255)],
        vec![
            vec![s("VersionNT64 >= 603"), s("Cần Windows 10 hoặc 11 bản 64 bit.")],
            vec![s("NOT NEWERVERSIONFOUND"), s("Máy đã có bản mới hơn.")],
            vec![s("Installed OR OLDVERSIONFOUND OR (SERVER_ADDR AND SERVER_NAME AND CA_PINS)"), s("Thiếu SERVER_ADDR, SERVER_NAME hoặc CA_PINS.")],
        ],
    )?;

    // 18: chạy exe đã cài; 1024 + 2048: chạy trong lúc cài đặt bằng SYSTEM; 8192: giấu dòng lệnh khỏi log.
    table(
        &mut db,
        "CustomAction",
        vec![
            id("Action"),
            Column::build("Type").int16(),
            Column::build("Source").nullable().category(Category::CustomSource).string(72),
            Column::build("Target").nullable().formatted_string(255),
            Column::build("ExtendedType").nullable().int32(),
        ],
        vec![vec![s("CheckUninstall"), Value::Int(18 | 1024 | 2048 | 8192), s(file_id("dlp-agentd.exe")), s("uninstall-check \"[UNINSTALL_TOKEN]\""), Value::Null]],
    )?;

    // Nâng cấp cũng gỡ bản cũ, nhưng đó là bản cài đã được ký.
    let when = |a: &str| if a == "CheckUninstall" { s("REMOVE=\"ALL\" AND NOT UPGRADINGPRODUCTCODE") } else { Value::Null };
    let sequence = |name: &str, db: &mut Db, actions: &[(&str, i32)]| {
        table(
            db,
            name,
            vec![Column::build("Action").primary_key().id_string(72), Column::build("Condition").nullable().category(Category::Condition).string(255), Column::build("Sequence").nullable().int16()],
            actions.iter().map(|(a, n)| vec![s(*a), when(a), Value::Int(*n)]).collect(),
        )
    };
    sequence(
        "InstallExecuteSequence",
        &mut db,
        &[
            ("FindRelatedProducts", 25),
            ("LaunchConditions", 100),
            ("ValidateProductID", 700),
            ("CostInitialize", 800),
            ("FileCost", 900),
            ("CostFinalize", 1000),
            ("InstallValidate", 1400),
            ("InstallInitialize", 1500),
            ("RemoveExistingProducts", 1501),
            ("CheckUninstall", 1510),
            ("ProcessComponents", 1600),
            ("UnpublishFeatures", 1800),
            ("StopServices", 1900),
            ("DeleteServices", 2000),
            ("RemoveRegistryValues", 2600),
            ("RemoveFiles", 3500),
            ("RemoveFolders", 3600),
            ("CreateFolders", 3700),
            ("InstallFiles", 4000),
            ("WriteRegistryValues", 5000),
            ("InstallServices", 5800),
            ("StartServices", 5900),
            ("RegisterUser", 6000),
            ("RegisterProduct", 6100),
            ("PublishFeatures", 6300),
            ("PublishProduct", 6400),
            ("InstallFinalize", 6600),
        ],
    )?;
    sequence("InstallUISequence", &mut db, &[("FindRelatedProducts", 25), ("LaunchConditions", 100), ("CostInitialize", 800), ("FileCost", 900), ("CostFinalize", 1000), ("ExecuteAction", 1300)])?;

    let mut cab = cab::CabinetBuilder::new();
    let folder = cab.add_folder(cab::CompressionType::MsZip);
    for (n, _) in &files {
        folder.add_file(file_id(n));
    }
    let mut writer = cab.build(Cursor::new(Vec::new()))?;
    let mut contents = files.iter();
    while let Some(mut f) = writer.next_file()? {
        f.write_all(&contents.next().context("cab lệch danh sách file")?.1)?;
    }
    db.write_stream("dlp.cab")?.write_all(&writer.finish()?.into_inner())?;
    db.flush()?;
    Ok(db.into_inner()?.into_inner())
}

fn main() -> Result<()> {
    let o = options(std::env::args().skip(1))?;
    let bytes = build(&o)?;
    fs::write(&o.out, &bytes)?;
    println!("{} ({} KB)", o.out.display(), bytes.len() / 1024);
    if o.extension_ids.is_empty() {
        println!("Chưa có --extension-id: trình duyệt sẽ không nối được với agent.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> (tempfile::TempDir, Options) {
        let dir = tempfile::tempdir().unwrap();
        for e in EXES {
            fs::write(dir.path().join(e), format!("MZ {e}").repeat(1000)).unwrap();
        }
        let o = options([dir.path().to_str().unwrap(), dir.path().join("a.msi").to_str().unwrap(), "--extension-id", &"a".repeat(32)].map(String::from)).unwrap();
        (dir, o)
    }

    #[test]
    fn package_is_complete_and_hides_token() {
        let (_d, o) = package();
        let mut db = Package::open(Cursor::new(build(&o).unwrap())).unwrap();
        let rows = |db: &mut Package<_>, t: &str| db.select_rows(msi::Select::table(t)).unwrap().map(|r| (0..r.len()).map(|i| r[i].to_string()).collect::<Vec<_>>().join("|")).collect::<Vec<_>>();
        assert!(rows(&mut db, "Property").iter().any(|r| r.contains("MsiHiddenProperties") && r.contains("ENROLL_TOKEN")));
        assert_eq!(rows(&mut db, "File").len(), EXES.len() + 1);
        assert_eq!(rows(&mut db, "ServiceInstall").len(), 2);
        assert!(rows(&mut db, "InstallExecuteSequence").iter().any(|r| r.contains("CheckUninstall") && r.contains("REMOVE=")), "gỡ phải hỏi token");
        let dns = rows(&mut db, "Component").into_iter().find(|r| r.contains("BrowserDns")).unwrap();
        assert!(!dns.contains("BROWSER_EXTENSION"), "chưa có extension vẫn phải ghi được host qua DNS: {dns}");
        assert_eq!(rows(&mut db, "Registry").iter().filter(|r| r.contains("BuiltInDnsClientEnabled") && r.contains("BrowserDns")).count(), 2);
        assert_eq!(rows(&mut db, "Component").len(), rows(&mut db, "FeatureComponents").len());
        let cab = cab::Cabinet::new({
            use std::io::Read;
            let mut b = Vec::new();
            db.read_stream("dlp.cab").unwrap().read_to_end(&mut b).unwrap();
            Cursor::new(b)
        })
        .unwrap();
        let names: Vec<_> = cab.folder_entries().flat_map(|f| f.file_entries()).map(|f| f.name().to_owned()).collect();
        assert_eq!(names, ["dlp_agentd.exe", "dlp_guard.exe", "dlp_session.exe", "dlp_lockui.exe", "dlp_rescue.exe", "dlp_browser_host.exe", "dlp_browser_host.json"]);
    }

    /// Để chính Windows Installer mở gói và tính toán cài đặt, không cài gì lên máy.
    #[test]
    fn windows_installer_accepts_the_database() {
        let (_d, o) = package();
        fs::write(&o.out, build(&o).unwrap()).unwrap();
        let script = format!(
            "$i = New-Object -ComObject WindowsInstaller.Installer; $db = $i.OpenDatabase('{}', 0); $v = $db.OpenView('SELECT `Name` FROM `ServiceInstall`'); $v.Execute(); while ($r = $v.Fetch()) {{ $r.StringData(1) }}; $db.SummaryInformation(0).Property(7); $v.Close(); $r = $v = $db = $null; [GC]::Collect(); [GC]::WaitForPendingFinalizers(); $i.OpenPackage('{0}', 1).ProductProperty('Manufacturer')",
            o.out.display()
        );
        let out = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["dlp-agentd", "dlp-guard", "x64;1033", "CongTy"], "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn rejects_bad_arguments() {
        let run = |a: &[&str]| options(a.iter().map(|s| s.to_string())).is_err();
        assert!(run(&["a"]) && run(&["a", "b", "--extension-id", "ABC"]) && run(&["a", "b", "--company", "x\\y"]) && run(&["a", "b", "--version", "1.2"]) && !run(&["a", "b", "--version", "1.2.3"]));
    }
}
