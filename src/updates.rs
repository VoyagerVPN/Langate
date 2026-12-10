fn version(s: &str) -> Option<[u16; 3]> {
    let mut parts = s.split('.');
    let mut out = [0; 3];
    for n in &mut out {
        let part = parts.next()?;
        *n = part.parse().ok()?;
        if n.to_string() != part {
            return None;
        }
    }
    parts.next().is_none().then_some(out)
}
pub fn newer_stable(current: &str, tag: &str) -> bool {
    version(current)
        .zip(tag.strip_prefix('v').and_then(version))
        .is_some_and(|(a, b)| b > a)
}

use base64::{Engine, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const REPO: &str = "VoyagerVPN/Langate";
const LEGACY_REPO: &str = "VoyagerVPN/Uplink";
const MAX_PACKAGE: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_RELEASE_NOTES: usize = 32 * 1024;
const SETUP: &str = "Langate-Setup.exe";
include!(concat!(env!("OUT_DIR"), "/release_history.rs"));

fn versioned_notes<'a>(
    notes: impl IntoIterator<Item = (&'a str, &'a str)>,
    include: impl Fn([u16; 3]) -> bool,
) -> String {
    let mut sections: Vec<_> = notes.into_iter()
        .filter_map(|(tag, notes)| Some((version(tag)?, tag, notes)))
        .filter(|(number, _, _)| include(*number))
        .collect();
    sections.sort_unstable_by_key(|(number, _, _)| Reverse(*number));
    sections.into_iter()
        .map(|(_, tag, notes)| format!("# {tag}\n{notes}"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub fn installed_notes(current: &str) -> String {
    let Some(current) = version(current) else { return String::new() };
    versioned_notes(RELEASE_NOTES.iter().copied(), |number| number <= current)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid Langate update")
}
#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    product: String,
    pub version: String,
    size: u64,
    sha256: String,
    client_sha256: String,
    pub notes: String,
    #[serde(default)]
    history: BTreeMap<String, String>,
    #[serde(default)]
    pub server_revision: Option<u16>,
}

impl Release {
    pub fn notes_since(&self, current: &str) -> String {
        let Some(current) = version(current) else { return format!("# {}\n{}", self.version, self.notes) };
        versioned_notes(
            std::iter::once((self.version.as_str(), self.notes.as_str()))
                .chain(self.history.iter().map(|(version, notes)| (version.as_str(), notes.as_str()))),
            |number| number > current,
        )
    }
}

#[derive(Deserialize)]
struct Envelope {
    payload: String,
    signature: String,
}

fn verified(bytes: &[u8], public: &[u8], current: &str, tag: &str) -> io::Result<Release> {
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let payload = STANDARD.decode(envelope.payload).map_err(|_| invalid())?;
    let signature = STANDARD.decode(envelope.signature).map_err(|_| invalid())?;
    VerifyingKey::from_sec1_bytes(public)
        .map_err(|_| invalid())?
        .verify(
            &payload,
            &Signature::from_slice(&signature).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
    let release: Release = serde_json::from_slice(&payload).map_err(|_| invalid())?;
    let digest = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    if !matches!(release.product.as_str(), REPO | LEGACY_REPO)
        || !newer_stable(current, tag)
        || tag.strip_prefix('v') != Some(&release.version)
        || !(1..=MAX_PACKAGE).contains(&release.size)
        || !digest(&release.sha256)
        || !digest(&release.client_sha256)
        || release.server_revision == Some(0)
        || release.notes.len() > MAX_RELEASE_NOTES
        || release.history.iter().any(|(previous, notes)| {
            !newer_stable(previous, tag) || notes.len() > MAX_RELEASE_NOTES
        })
    {
        return Err(invalid());
    }
    Ok(release)
}

fn fetch(url: &str, limit: u64, mut write: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
    let system = std::env::var_os("SystemRoot")
        .ok_or_else(|| io::Error::other("Windows directory unavailable"))?;
    let mut child = Command::new(PathBuf::from(system).join("System32/curl.exe"))
        .args([
            "-q",
            "--silent",
            "--fail",
            "--location",
            "--max-redirs",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "180",
            "--user-agent",
            concat!("Langate/", env!("CARGO_PKG_VERSION")),
            "--write-out",
            "%{stderr}%{http_code}",
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x08000000)
        .spawn()?;
    let mut stdout = child.stdout.take().unwrap();
    let result = (|| {
        let mut buf = [0; 32768];
        let mut total = 0;
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > limit {
                return Err(invalid());
            }
            write(&buf[..n])?;
        }
        Ok(())
    })();
    drop(stdout);
    if result.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    result?;
    if output.status.success() {
        Ok(())
    } else if output.stderr == b"404" {
        Err(io::ErrorKind::NotFound.into())
    } else {
        Err(io::Error::other("Release service unavailable"))
    }
}
fn small(url: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fetch(url, limit, |chunk| data.write_all(chunk))?;
    Ok(data)
}
fn asset(tag: &str, name: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{name}")
}
pub fn latest(current: &str) -> io::Result<Option<Release>> {
    #[derive(Deserialize)]
    struct GithubRelease {
        tag_name: String,
        draft: bool,
        prerelease: bool,
    }
    let data = match small(
        "https://api.github.com/repos/VoyagerVPN/Langate/releases/latest",
        512 * 1024,
    ) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let gh: GithubRelease = serde_json::from_slice(&data).map_err(|_| invalid())?;
    if gh.draft || gh.prerelease || !newer_stable(current, &gh.tag_name) {
        return Ok(None);
    }
    let key = STANDARD
        .decode(include_str!("../release/public-key.txt").trim())
        .map_err(|_| invalid())?;
    let signed = small(&asset(&gh.tag_name, "langate-release.json"), MAX_MANIFEST)?;
    verified(&signed, &key, current, &gh.tag_name).map(Some)
}
fn hash(mut file: &File) -> io::Result<String> {
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}
fn locked(path: &Path, expected: &str) -> io::Result<File> {
    let f = File::options().read(true).share_mode(1).open(path)?;
    if hash(&f)? != expected {
        return Err(invalid());
    }
    Ok(f)
}
pub struct Package {
    path: tempfile::TempPath,
}
pub fn clean_staging(dir: &Path) {
    if let Ok(files) = fs::read_dir(dir) {
        for item in files.flatten() {
            let name = item.file_name();
            let name = name.to_string_lossy();
            if (name.starts_with("langate-update-") || name.starts_with("uplink-update-"))
                && name.ends_with(".exe")
                && item.file_type().is_ok_and(|t| t.is_file())
            {
                let _ = fs::remove_file(item.path());
            }
        }
    }
}
impl Release {
    pub fn download(
        &self,
        directory: &Path,
        mut progress: impl FnMut(u8),
        verifying: impl FnOnce(),
    ) -> io::Result<Package> {
        fs::create_dir_all(directory)?;
        let mut f = tempfile::Builder::new()
            .prefix("langate-update-")
            .suffix(".exe")
            .tempfile_in(directory)?;
        let mut received = 0;
        let mut previous = 0;
        fetch(
            &asset(&format!("v{}", self.version), SETUP),
            self.size,
            |chunk| {
                f.write_all(chunk)?;
                received += chunk.len() as u64;
                let percent = (100 * received / self.size) as u8;
                if previous != percent {
                    progress(percent);
                    previous = percent;
                }
                Ok(())
            },
        )?;
        if received != self.size {
            return Err(invalid());
        }
        f.as_file().sync_all()?;
        let path = f.into_temp_path();
        verifying();
        locked(&path, &self.sha256)?;
        Ok(Package { path })
    }

    pub fn install(&self, package: &Package, profile: &Path) -> Result<(), Failure> {
        let path: &Path = package.path.as_ref();
        let record = |stage, fields: std::fmt::Arguments<'_>| {
            crate::settings::diagnostics::update(
                profile,
                format_args!(
                    "version={} target={} stage={stage} {fields}",
                    env!("CARGO_PKG_VERSION"),
                    self.version
                ),
            );
        };
        let mut stage = InstallStage::VerifyInstaller;
        let mut installer_exit = None;
        record(stage.label(), format_args!("result=started"));
        let result: io::Result<()> = (|| {
            let _verified = locked(path, &self.sha256)?;
            stage = InstallStage::RunInstaller;
            record(stage.label(), format_args!("result=started"));
            let status = Command::new(path)
                .args(["/S", "/UPLINKUPDATE"])
                .creation_flags(0x08000000)
                .status()?;
            installer_exit = status.code();
            if !status.success() {
                return Err(io::Error::other("Langate Setup failed"));
            }
            stage = InstallStage::LocateClient;
            let exe = installed_client("Langate")?;
            stage = InstallStage::VerifyClient;
            let _client = locked(&exe, &self.client_sha256)?;
            stage = InstallStage::LaunchClient;
            let client = Command::new(exe)
                .arg("--after-update")
                .arg(std::process::id().to_string())
                .spawn()?;
            unsafe { windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(client.id()) };
            Ok(())
        })();
        let exit = installer_exit.map_or_else(String::new, |code| format!(" installer_exit={code}"));
        if let Err(error) = &result {
            let kind = error.kind();
            let win32 = error
                .raw_os_error()
                .map_or_else(String::new, |code| format!(" win32={code}"));
            record(stage.label(), format_args!("result=failed kind={kind:?}{win32}{exit}"));
        } else {
            record(stage.label(), format_args!("result=ok{exit}"));
        }
        result.map_err(|error| install_failure(stage, installer_exit, &error))
    }
}

#[derive(Clone, Copy)]
enum InstallStage {
    VerifyInstaller,
    RunInstaller,
    LocateClient,
    VerifyClient,
    LaunchClient,
}

impl InstallStage {
    fn label(self) -> &'static str {
        match self {
            Self::VerifyInstaller => "verify_installer",
            Self::RunInstaller => "run_installer",
            Self::LocateClient => "locate_installed_client",
            Self::VerifyClient => "verify_installed_client",
            Self::LaunchClient => "launch_installed_client",
        }
    }
}

fn install_failure(stage: InstallStage, exit: Option<i32>, error: &io::Error) -> Failure {
    match stage {
        InstallStage::VerifyInstaller => Failure::Package,
        InstallStage::LocateClient | InstallStage::VerifyClient => Failure::ClientFiles,
        InstallStage::LaunchClient => Failure::ClientStart,
        InstallStage::RunInstaller => match exit.or_else(|| error.raw_os_error()) {
            Some(5 | 740 | 1223) => Failure::Permission,
            Some(23) if exit.is_some() => Failure::Busy,
            Some(1 | 22) if exit.is_some() => Failure::InstallFiles,
            _ => Failure::Installer,
        },
    }
}
pub fn installed_client(product: &str) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::{Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*}, core::w};
    let valid_qa = |prefix: &str| {
        product
            .strip_prefix(prefix)
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    };
    let is_legacy = product == "Uplink" || valid_qa("Uplink-QA-");
    if product != "Langate" && !valid_qa("Langate-QA-") && !is_legacy {
        return Err(invalid());
    }
    let mut path = vec![0u16; 32768];
    let mut size = 0;
    let mut read = |hive, key: String| {
        let key: Vec<_> = key.encode_utf16().chain(Some(0)).collect();
        size = (path.len() * 2) as u32;
        unsafe {
            RegGetValueW(hive, key.as_ptr(), w!("InstallLocation"),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, std::ptr::null_mut(),
                path.as_mut_ptr().cast(), &mut size)
        }
    };
    let mut status = read(HKEY_CURRENT_USER, format!(r"Software\{product}\Installer"));
    if status == ERROR_FILE_NOT_FOUND {
        status = read(HKEY_LOCAL_MACHINE, format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{product}"));
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    path.truncate((size as usize / 2).saturating_sub(1));
    let dir = PathBuf::from(std::ffi::OsString::from_wide(&path));
    if !dir.is_absolute() {
        return Err(invalid());
    }
    let bin = if is_legacy { "uplink.exe" } else { "langate.exe" };
    Ok(dir.join(bin))
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub phase: Phase,
    pub target: String,
    pub notes: String,
    pub percent: u8,
    #[serde(default)]
    pub failure: Option<Failure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_server_revision: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Check,
    Release,
    Download,
    Storage,
    Package,
    Permission,
    Busy,
    InstallFiles,
    Installer,
    ClientFiles,
    ClientStart,
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Idle,
    Checking,
    Current,
    Found,
    Loading,
    Verifying,
    Ready,
    Restarting,
    Updated,
    Offline,
    Invalid,
    InstallFailed,
}
impl Status {
    pub fn after_restart(mut self, current: &str, updated: bool) -> Self {
        if !updated {
            let pending = newer_stable(current, &format!("v{}", self.target));
            if self.phase.failed() && (self.target.is_empty() || pending) {
                return self;
            }
            if pending {
                self.phase = Phase::Idle;
                self.percent = 0;
                return self;
            }
        }
        Self {
            phase: if updated { Phase::Updated } else { Phase::Idle },
            ..Self::default()
        }
    }

    pub fn load(profile: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&fs::read(
            profile.with_file_name("updates.json"),
        )?)?)
    }
    pub fn save(&self, profile: &Path) -> io::Result<()> {
        let dir = profile.parent().ok_or_else(invalid)?;
        fs::create_dir_all(dir)?;
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut f, self)?;
        f.persist(profile.with_file_name("updates.json"))?;
        crate::changed::notify_update()
    }
}

impl Phase {
    pub fn failed(self) -> bool {
        matches!(self, Self::Offline | Self::Invalid | Self::InstallFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use serde_json::json;

    #[test]
    fn update_failures_survive_restart_with_the_right_recovery() {
        let legacy: Status = serde_json::from_value(json!({
            "phase":"installfailed", "target":"0.3.1", "notes":"", "percent":100
        })).unwrap();
        let pending = legacy.after_restart("0.3.0", false);
        assert_eq!(pending.phase, Phase::InstallFailed);
        assert_eq!(pending.failure, None);
        assert_eq!(pending.clone().after_restart("0.3.1", false).phase, Phase::Idle);
        assert_eq!(pending.after_restart("0.3.1", true).phase, Phase::Updated);

        assert_eq!(install_failure(InstallStage::RunInstaller, Some(1223), &io::Error::other("cancel")),
            Failure::Permission);
        assert_eq!(install_failure(InstallStage::RunInstaller, Some(23), &io::Error::other("busy")),
            Failure::Busy);
        assert_eq!(install_failure(InstallStage::RunInstaller, Some(22), &io::Error::other("files")),
            Failure::InstallFiles);
        assert_eq!(install_failure(InstallStage::LaunchClient, Some(0), &io::Error::other("launch")),
            Failure::ClientStart);
    }

    #[test]
    fn signed_release_binds_notes_package_and_version_to_the_publisher() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        let create = |release: serde_json::Value| {
            let payload = serde_json::to_vec(&release).unwrap();
            let sig: Signature = key.sign(&payload);
            json!({"payload":STANDARD.encode(payload),"signature":STANDARD.encode(sig.to_bytes())})
        };
        let release = json!({"product":REPO,"version":"0.1.1","size":100,"sha256":"1".repeat(64),"client_sha256":"2".repeat(64),"notes":"## Improvements\n- Faster network discovery."});
        let signed = create(release.clone());
        let read = |envelope: &serde_json::Value, tag: &str| {
            verified(
                &serde_json::to_vec(envelope).unwrap(),
                public.as_bytes(),
                "0.1.0",
                tag,
            )
        };
        let legacy = read(&signed, "v0.1.1").unwrap();
        assert_eq!(legacy.size, 100);
        assert_eq!(legacy.server_revision, None);
        assert_eq!(legacy.notes_since("0.1.0"), "# 0.1.1\n## Improvements\n- Faster network discovery.");
        assert!(read(&signed, "v9.0.0").is_err());
        let mut with_history = release.clone();
        with_history["version"] = json!("0.1.10");
        with_history["notes"] = json!("- Latest");
        with_history["history"] = json!({
            "0.1.1": "- Older",
            "0.1.2": "- Already installed",
            "0.1.3": "- First missed release",
            "0.1.9": "- Next missed release",
        });
        let r = read(&create(with_history.clone()), "v0.1.10").unwrap();
        assert_eq!(r.notes_since("0.1.2"),
            "# 0.1.10\n- Latest\n\n# 0.1.9\n- Next missed release\n\n# 0.1.3\n- First missed release");
        let mut tampered = create(with_history.clone());
        with_history["history"]["0.1.3"] = json!("- Tampered notes");
        tampered["payload"] = json!(STANDARD.encode(serde_json::to_vec(&with_history).unwrap()));
        assert!(read(&tampered, "v0.1.10").is_err());
        let mut with_server = release.clone();
        with_server["server_revision"] = json!(7);
        let with_server = read(&create(with_server), "v0.1.1").unwrap();
        let pending = Status {
            phase: Phase::Ready,
            target: with_server.version,
            target_server_revision: with_server.server_revision,
            ..Status::default()
        };
        assert_eq!(pending.clone().after_restart("0.1.0", false).target_server_revision, Some(7));
        assert_eq!(pending.after_restart("0.1.1", true).target_server_revision, None);
        let mut invalid_server = release.clone();
        invalid_server["server_revision"] = json!(0);
        assert!(read(&create(invalid_server), "v0.1.1").is_err());
        for field in ["notes", "sha256", "version", "product"] {
            let mut changed = release.clone();
            changed[field] = json!("changed");
            let mut altered = signed.clone();
            altered["payload"] = json!(STANDARD.encode(serde_json::to_vec(&changed).unwrap()));
            assert!(read(&altered, "v0.1.1").is_err());
        }
        let mut wrong = release;
        wrong["product"] = json!("another app");
        assert!(read(&create(wrong), "v0.1.1").is_err());
    }

    #[test]
    fn modified_installer_cannot_pass_the_final_launch_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETUP);
        fs::write(&path, b"installer").unwrap();
        let expected = format!("{:x}", Sha256::digest(b"installer"));
        let guard = locked(&path, &expected).unwrap();
        assert!(fs::write(&path, b"rewritten").is_err());
        drop(guard);
        fs::write(&path, b"rewritten").unwrap();
        assert!(locked(&path, &expected).is_err());
    }

    #[test]
    fn an_installer_that_cannot_start_records_the_windows_error() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("prefs.json");
        let payload = b"not a Windows executable";
        let mut file = tempfile::Builder::new()
            .suffix(".exe")
            .tempfile_in(dir.path())
            .unwrap();
        file.write_all(payload).unwrap();
        let package = Package {
            path: file.into_temp_path(),
        };
        let release = Release {
            product: REPO.to_owned(),
            version: "0.3.0".to_owned(),
            size: payload.len() as u64,
            sha256: format!("{:x}", Sha256::digest(payload)),
            client_sha256: "0".repeat(64),
            notes: String::new(),
            history: BTreeMap::new(),
            server_revision: None,
        };

        assert_eq!(release.install(&package, &profile), Err(Failure::Installer));
        let log = fs::read_to_string(dir.path().join("update.log")).unwrap();
        assert!(log.contains("target=0.3.0 stage=run_installer result=failed"));
        assert!(log.contains("win32=193") || log.contains("win32=216"));
        assert!(!log.contains(&dir.path().display().to_string()));
    }

    #[test]
    #[ignore = "requires the signed local release candidate"]
    fn publisher_manifest_matches_built_windows_package() {
        let key = STANDARD
            .decode(include_str!("../release/public-key.txt").trim())
            .unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let bytes = fs::read(root.join(".cache/packages/langate-release.json")).unwrap();
        let r = verified(
            &bytes,
            &key,
            "0.0.0",
            concat!("v", env!("CARGO_PKG_VERSION")),
        )
        .unwrap();
        let pkg = locked(&root.join(".cache/packages").join(SETUP), &r.sha256).unwrap();
        assert_eq!(pkg.metadata().unwrap().len(), r.size);
        locked(
            &root.join(".cache/target/perf/langate.exe"),
            &r.client_sha256,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join(format!("release/notes/v{}.md", r.version)))
                .unwrap()
                .trim(),
            r.notes
        );

        let legacy_bytes = fs::read(root.join(".cache/packages/uplink-release.json")).unwrap();
        let legacy = verified(
            &legacy_bytes,
            &key,
            "0.0.0",
            concat!("v", env!("CARGO_PKG_VERSION")),
        )
        .unwrap();
        assert_eq!(legacy.product, LEGACY_REPO);
        assert_eq!(legacy.sha256, r.sha256);
        assert_eq!(legacy.size, r.size);
        assert_eq!(legacy.client_sha256, r.client_sha256);
        assert_eq!(legacy.notes, r.notes);
        let legacy_pkg = locked(&root.join(".cache/packages/Uplink-Setup.exe"), &legacy.sha256).unwrap();
        assert_eq!(legacy_pkg.metadata().unwrap().len(), legacy.size);
    }
}
