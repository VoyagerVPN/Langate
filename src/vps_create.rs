use crate::{invite, settings, vps::Target};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Creation {
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub identity: String,
    pub fingerprint: String,
    pub trust_on_first_use: bool,
    pub public_host: String,
    pub proxy_bind: String,
    pub udp_port: Option<u16>,
    pub stun_port: Option<u16>,
}

#[derive(Deserialize)]
struct ReleaseTarget {
    url: String,
    sha256: String,
}

#[derive(Deserialize)]
struct ReleaseManifest {
    x86_64: ReleaseTarget,
    aarch64: ReleaseTarget,
}

fn release_target(arch: &str) -> io::Result<ReleaseTarget> {
    let manifest: ReleaseManifest =
        serde_json::from_str(include_str!("../server/releases.json"))
            .map_err(|_| io::Error::other("Invalid bundled server release manifest"))?;
    match arch {
        "x86_64" => Ok(manifest.x86_64),
        "aarch64" => Ok(manifest.aarch64),
        _ => Err(invalid("Expected Linux on x86_64 or aarch64")),
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

pub fn field_error(field: &str, value: &str) -> &'static str {
    match field {
        "name"
            if value.trim().is_empty()
                || value.trim().chars().count() > 64
                || value.chars().any(char::is_control) =>
        {
            "Enter a network name (1 to 64 characters)."
        }
        "ip" if value.parse::<Ipv4Addr>().is_err() => "Enter an IPv4 address.",
        "port" if !value.trim().parse::<u16>().is_ok_and(|n| n > 0) => {
            "Enter a port from 1 to 65535."
        }
        "stun_port"
            if !value.trim().is_empty()
                && !value.trim().parse::<u16>().is_ok_and(|n| n > 0) =>
        {
            "Enter a port from 1 to 65535."
        }
        "user" if Target::parse(&["127.0.0.1", "22", value]).is_err() => "Enter the SSH login.",
        "proxy_host" if !invite::valid_host(value) => "Enter the HTTPS proxy hostname.",
        "proxy_bind"
            if !value
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| ip.is_private() || ip.is_loopback()) =>
        {
            "Enter the private IPv4 address of the VPS."
        }
        "fingerprint"
            if !value
                .trim()
                .strip_prefix("SHA256:")
                .and_then(|v| STANDARD_NO_PAD.decode(v).ok())
                .is_some_and(|v| v.len() == 32) =>
        {
            "Enter the SHA256 fingerprint from your hosting provider."
        }
        _ => "",
    }
}

impl Creation {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_access()?;
        let name_error = field_error("name", &self.name);
        if !name_error.is_empty() {
            return Err(invalid(name_error));
        }
        let main_udp = self.udp_port.unwrap_or(9993);
        if !self.public_host.is_empty() && !invite::valid_host(&self.public_host)
            || self.public_host.is_empty() != self.proxy_bind.is_empty()
            || self.udp_port == Some(0)
            || self.stun_port == Some(0)
            || self.stun_port.is_some_and(|sp| sp == main_udp)
            || !self.proxy_bind.is_empty() && self.proxy_bind.parse::<Ipv4Addr>().is_err()
        {
            return Err(invalid("Invalid public endpoint configuration."));
        }
        Ok(())
    }

    fn validate_access(&self) -> io::Result<()> {
        for (field, value) in [
            ("ip", self.ip.as_str()),
            ("user", &self.user),
            ("port", &self.port.to_string()),
            ("fingerprint", &self.fingerprint),
        ] {
            if field == "fingerprint" && value.is_empty() && self.trust_on_first_use {
                continue;
            }
            let error = field_error(field, value);
            if !error.is_empty() {
                return Err(invalid(error));
            }
        }
        if self.identity.is_empty() == self.password.is_empty() {
            return Err(invalid("Enter a VPS password or choose an SSH key."));
        }
        if !self.identity.is_empty() && !Path::new(&self.identity).is_file() {
            return Err(invalid("SSH file not found"));
        }
        Ok(())
    }

    fn host(&self) -> &str {
        if self.public_host.is_empty() {
            &self.ip
        } else {
            &self.public_host
        }
    }
}

fn openssh(name: &str) -> io::Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("Windows directory unavailable"))?,
    )
    .join("System32/OpenSSH")
    .join(name))
}

fn known_hosts_option(pin: &Path) -> io::Result<String> {
    let pin = pin.to_string_lossy().replace('\\', "/");
    if pin.contains(['"', '%', '$', '\n', '\r']) {
        return Err(invalid("Invalid SSH file path"));
    }
    Ok(format!("UserKnownHostsFile=\"{pin}\""))
}

fn pinned_keys(config: &Creation, prefs: &Path) -> io::Result<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let pin = directory.path().join("known_hosts");
    // Этот обмен получает только открытый ключ. Пароль и ключ пользователя передаются
    // отдельному SSH-процессу после проверки сохранённого отпечатка.
    Command::new(openssh("ssh.exe")?)
        .args([
            "-F", "none", "-T", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
            "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no", "-o", "HashKnownHosts=no",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=7", "-o", "ConnectionAttempts=1",
            "-o", &known_hosts_option(&pin)?, "-p", &config.port.to_string(), "-l", &config.user, &config.ip, "exit",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000)
        .status()?;
    let keys = std::fs::read_to_string(&pin).map_err(|_| {
        io::Error::other("Could not obtain the VPS SSH key. Check the address and SSH port.")
    })?;
    for line in keys.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(_), Some("ssh-ed25519"), Some(key), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        {
            if let Ok(raw) = STANDARD.decode(key) {
                let fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(raw)));
                if !config.fingerprint.is_empty() && fingerprint != config.fingerprint.trim() {
                    return Err(io::Error::other(
                        "Could not verify the VPS Ed25519 fingerprint.",
                    ));
                }
                settings::remember_vps(
                    prefs,
                    &format!("{}:{}", config.ip, config.port),
                    &fingerprint,
                )?;
                let host = if config.port == 22 {
                    config.ip.clone()
                } else {
                    format!("[{}]:{}", config.ip, config.port)
                };
                std::fs::write(
                    directory.path().join("known_hosts"),
                    format!("{host} ssh-ed25519 {key}\n"),
                )?;
                return Ok((directory, fingerprint));
            }
        }
    }
    Err(io::Error::other(
        "Could not verify the VPS Ed25519 fingerprint.",
    ))
}

fn connection(c: &Creation, pin: &Path) -> io::Result<Child> {
    let mut cmd = Command::new(openssh("ssh.exe")?);
    cmd.creation_flags(0x08000000).args([
        "-F", "none", "-T",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "GlobalKnownHostsFile=none",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ConnectTimeout=7",
        "-o", "ConnectionAttempts=1",
        "-o", "NumberOfPasswordPrompts=1",
        "-o", "ServerAliveInterval=25",
        "-o", "ServerAliveCountMax=2",
    ]);
    cmd.arg("-o").arg(known_hosts_option(pin)?);
    if c.identity.is_empty() {
        cmd.args([
            "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no",
        ])
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", "langate")
        .env(
            "SSH_ASKPASS",
            std::env::current_exe()?.with_file_name("langate.exe"),
        )
        .env("LANGATE_SSH_ASKPASS", &c.password);
    } else {
        cmd.args(["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i"])
            .arg(&c.identity);
    }
    // Передаём только статический POSIX-скрипт без параметров пользователя и без зависимости от Python.
    let script = include_str!("../server/bootstrap.sh").replace("\r\n", "\n");
    let encoded = STANDARD.encode(script);
    let prefix = if c.user == "root" { "" } else { "sudo -n " };
    let remote = format!(
        "{prefix}sh -c 't=$(mktemp /run/langate-boot.XXXXXX 2>/dev/null || mktemp /tmp/langate-boot.XXXXXX) && trap \"rm -f \\\"$t\\\"\" EXIT && printf \"%s\" \"{encoded}\" | base64 -d > \"$t\" && sh \"$t\"'"
    );
    cmd.args(["-p", &c.port.to_string(), "-l", &c.user, &c.ip, &remote])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn read_reply(reader: &mut impl BufRead) -> io::Result<Value> {
    let mut line = String::new();
    reader.by_ref().take(4096).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::Error::other(
            "The SSH setup session ended. Check the login, key and administrator access.",
        ));
    }
    Ok(serde_json::from_str(&line)?)
}

fn reply(reader: &mut impl BufRead) -> io::Result<Value> {
    let value = read_reply(reader)?;
    if let Some(msg) = value["error"].as_str() {
        return Err(io::Error::other(msg.to_owned()));
    }
    Ok(value)
}

fn authenticated(
    c: &Creation,
    path: &Path,
) -> io::Result<(
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
    mpsc::Sender<()>,
    String,
    String,
)> {
    let (keys, fingerprint) = pinned_keys(c, path)?;
    let mut process = connection(c, &keys.path().join("known_hosts"))?;
    let input = process.stdin.take().unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    let (lifetime, end) = mpsc::channel::<()>();
    thread::spawn(move || {
        // Файл закреплённого ключа нужен до завершения SSH-аутентификации.
        let _keys = keys;
        let _ = end.recv_timeout(Duration::from_secs(1200));
        let _ = process.kill();
        let _ = process.wait();
    });
    let auth = reply(&mut output)?;
    if auth["stage"] != "authenticated" {
        return Err(io::Error::other("Unexpected SSH response."));
    }
    let arch = auth["arch"].as_str().unwrap_or("x86_64").to_owned();
    Ok((input, output, lifetime, fingerprint, arch))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn download_server_binary(url: &str, expected_sha: &str) -> io::Result<Vec<u8>> {
    let mut easy = curl::easy::Easy::new();
    easy.url(url).map_err(io::Error::other)?;
    easy.follow_location(true).map_err(io::Error::other)?;
    easy.connect_timeout(Duration::from_secs(15))
        .map_err(io::Error::other)?;
    easy.timeout(Duration::from_secs(180))
        .map_err(io::Error::other)?;
    easy.fail_on_error(true).map_err(io::Error::other)?;
    let mut buf = Vec::new();
    {
        let mut transfer = easy.transfer();
        transfer
            .write_function(|data| {
                buf.extend_from_slice(data);
                Ok(data.len())
            })
            .map_err(io::Error::other)?;
        transfer.perform().map_err(|_| {
            io::Error::other("Could not download the server binary from GitHub Releases.")
        })?;
    }
    if !expected_sha.is_empty() && sha256_hex(&buf) != expected_sha {
        return Err(io::Error::other("Server binary checksum mismatch."));
    }
    Ok(buf)
}

fn locate_or_fetch_server_binary(
    prefs_path: &Path,
    arch: &str,
    target: &ReleaseTarget,
) -> io::Result<Vec<u8>> {
    let expected = target.sha256.trim();
    let matches_expected = |bytes: &[u8]| expected.is_empty() || sha256_hex(bytes) == expected;

    // 1. Explicit env override (used for local builds & E2E tests).
    if let Some(override_path) = std::env::var_os("LANGATE_SERVER_BINARY") {
        let bytes = std::fs::read(&override_path)?;
        if !matches_expected(&bytes) {
            return Err(io::Error::other("Server binary checksum mismatch."));
        }
        return Ok(bytes);
    }

    let filename = format!("langate-server-linux-{arch}");
    let cache_dir = prefs_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("server-cache");
    let cached_path = cache_dir.join(&filename);

    // 2. Check cached binary in profile dir or bundled next to executable.
    let mut candidates = vec![cached_path.clone()];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&filename));
            candidates.push(dir.join("server").join(&filename));
        }
    }
    for candidate in candidates {
        if let Ok(bytes) = std::fs::read(&candidate) {
            if !bytes.is_empty() && matches_expected(&bytes) {
                return Ok(bytes);
            }
        }
    }

    // 3. Download on this Windows PC and cache for future VPS installs/upgrades.
    if target.url.is_empty() {
        return Err(io::Error::other("Server binary is not available for upload."));
    }
    let bytes = download_server_binary(&target.url, expected)?;
    let _ = std::fs::create_dir_all(&cache_dir);
    let _ = std::fs::write(&cached_path, &bytes);
    Ok(bytes)
}

fn upload_binary_over_ssh(
    c: &Creation,
    input: &mut impl Write,
    raw_binary: &[u8],
) -> io::Result<()> {
    let raw_sha = sha256_hex(raw_binary);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(raw_binary)?;
    let compressed = gz.finish()?;
    let b64 = STANDARD.encode(compressed);

    let slow_link = !c.public_host.is_empty() || c.port != 22;
    let line_width = if slow_link { 4096 } else { 8192 };
    let chunks: Vec<&[u8]> = b64.as_bytes().chunks(line_width).collect();
    writeln!(input, "{} {}", chunks.len(), raw_sha)?;
    input.flush()?;

    for (idx, chunk) in chunks.iter().enumerate() {
        input.write_all(chunk)?;
        input.write_all(b"\n")?;
        if slow_link && idx % 3 == 2 {
            input.flush()?;
            thread::sleep(Duration::from_millis(250));
        }
    }
    input.flush()
}

fn dispatch_bootstrap(
    c: &Creation,
    prefs_path: &Path,
    arch: &str,
    operation: &str,
    request: Value,
    input: &mut impl Write,
    output: &mut impl BufRead,
) -> io::Result<Value> {
    let target = release_target(arch)?;
    let force_upload = std::env::var_os("LANGATE_SERVER_BINARY").is_some()
        || target.sha256.trim().is_empty();
    let sha_token = if target.sha256.trim().is_empty() {
        "-"
    } else {
        target.sha256.trim()
    };
    let url_token = if target.url.trim().is_empty() {
        "-"
    } else {
        target.url.trim()
    };

    writeln!(
        input,
        "{operation} {} {sha_token} {url_token}",
        u8::from(force_upload)
    )?;
    writeln!(input, "{request}")?;
    input.flush()?;

    let first = reply(output)?;
    if first["stage"] == "need_binary" {
        let need_arch = first["arch"].as_str().unwrap_or(arch);
        let need_target = release_target(need_arch)?;
        let binary = locate_or_fetch_server_binary(prefs_path, need_arch, &need_target)?;
        upload_binary_over_ssh(c, input, &binary)?;
        return reply(output);
    }
    Ok(first)
}

fn seal_access(host: &str, access: &Creation, fingerprint: &str) -> io::Result<String> {
    let record = json!({
        "ip": access.ip, "port": access.port, "user": access.user,
        "password": access.password, "identity": access.identity, "fingerprint": fingerprint,
    });
    settings::seal_vps_access(host, &record.to_string())
}

fn saved_access(path: &Path, server: &str) -> io::Result<Creation> {
    let record = settings::load_vps_access(path, server)?;
    let access: Creation = serde_json::from_str(&record)
        .map_err(|_| invalid("Could not read SSH access saved on this PC."))?;
    access.validate_access()?;
    Ok(access)
}

pub fn has_saved_access(path: &Path, server: &str) -> bool {
    saved_access(path, server).is_ok()
}

fn ticket(v: &Value, host: &str) -> io::Result<String> {
    let url = format!(
        "langate://{host}/invite/{}",
        v["token"].as_str().unwrap_or_default()
    );
    if invite::instance_link(&url).is_none() {
        return Err(io::Error::other("Invalid invitation from the VPS."));
    }
    Ok(url)
}

pub struct CreatedNetwork {
    pub invitation: String,
    pub key: String,
}

pub fn create(
    c: Creation,
    path: &Path,
    allow_prompt: bool,
    step: impl Fn(i32),
) -> io::Result<CreatedNetwork> {
    c.validate()?;
    step(1);
    let (mut input, mut output, _lifetime, fingerprint, arch) = authenticated(&c, path)?;
    step(2);
    let scope = format!("{}:{}|{}|{}", c.ip, c.port, c.host(), c.name.trim());
    let group = settings::creation_id(path, &scope)?;
    let mut req = json!({
        "name": c.name.trim(),
        "ip": c.ip,
        "port": c.udp_port.unwrap_or(9993),
        "host": c.host(),
        "external_tls": !c.public_host.is_empty(),
        "bind": if c.proxy_bind.is_empty() { "127.0.0.1" } else { &c.proxy_bind },
        "group": group,
    });
    if let Some(stun_port) = c.stun_port {
        req["stun_port"] = json!(stun_port);
    }
    let created = dispatch_bootstrap(&c, path, &arch, "install", req, &mut input, &mut output)?;
    if created["group"] != group {
        return Err(io::Error::other("Unexpected network identifier from VPS."));
    }
    let host = created["host"]
        .as_str()
        .filter(|s| invite::valid_host(s) && (c.public_host.is_empty() || *s == c.public_host))
        .ok_or_else(|| invalid("Invalid public endpoint configuration."))?;
    let sealed_access = seal_access(host, &c, &fingerprint)?;
    let enrollment = ticket(&created, host)?;
    step(3);
    let membership = || -> io::Result<Option<crate::transport::Membership>> {
        Ok(settings::rooms(path)?
            .into_iter()
            .filter_map(|r| r.live)
            .find(|r| r.id == group && r.host == host))
    };
    if membership()?.is_none() {
        settings::join_with_progress(path, &enrollment, allow_prompt, &|_| {})?;
    }
    let own =
        membership()?.ok_or_else(|| io::Error::other("Could not find the owner's membership."))?;
    step(4);
    writeln!(input, "{}", json!({"node":own.node}))?;
    input.flush()?;
    drop(input);
    let invitation = ticket(&reply(&mut output)?, host)?;
    settings::finish_creation(path, &scope, &own, &sealed_access)?;
    let _ = crate::changed::notify();
    Ok(CreatedNetwork {
        invitation,
        key: own.key(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upgrade {
    pub server: String,
    pub access: Creation,
}

pub struct UpgradeReport {
    pub result: String,
    pub detail: String,
    pub log_file: PathBuf,
}

pub fn server_revision() -> u16 {
    include_str!("../server/revision.txt")
        .trim()
        .parse()
        .expect("invalid bundled server revision")
}

pub fn upgrade(request: Upgrade, path: &Path, progress: impl Fn(i32)) -> io::Result<UpgradeReport> {
    run_upgrade(request, path, true, progress)
}

pub fn upgrade_saved(
    server: String,
    path: &Path,
    progress: impl Fn(i32),
) -> io::Result<UpgradeReport> {
    let access = saved_access(path, &server)?;
    run_upgrade(Upgrade { server, access }, path, false, progress)
}

fn run_upgrade(
    request: Upgrade,
    path: &Path,
    remember: bool,
    progress: impl Fn(i32),
) -> io::Result<UpgradeReport> {
    let Upgrade { server, mut access } = request;
    access.validate_access()?;
    if !invite::valid_host(&server) {
        return Err(invalid("Enter the address shown in the network menu."));
    }
    if server != access.ip {
        access.public_host = server.clone();
    }
    let log_file = path.with_file_name("server-upgrade.log");
    std::fs::create_dir_all(
        log_file
            .parent()
            .ok_or_else(|| invalid("Invalid profile directory"))?,
    )?;
    let attempt = uuid::Uuid::new_v4().to_string();
    let record = |fields: Value| {
        let line = format!(
            "{}\n",
            json!({"attempt":attempt,"server":server,"time":chrono::Utc::now().to_rfc3339(),"event":fields})
        );
        let _ = settings::diagnostics::append(&log_file, &line);
    };
    progress(1);
    record(json!({"stage":"ssh","target":server_revision()}));
    let mut dispatched = false;
    let mut sealed_access = None;
    let result: io::Result<Value> = (|| {
        let (mut input, mut output, _lifetime, fingerprint, arch) = authenticated(&access, path)?;
        if remember {
            sealed_access = Some(seal_access(&server, &access, &fingerprint)?);
        }
        record(json!({"stage":"authenticated","arch":arch}));
        progress(2);
        let first_event = dispatch_bootstrap(
            &access,
            path,
            &arch,
            "upgrade",
            json!({"operation":"upgrade","host":server,"version":server_revision()}),
            &mut input,
            &mut output,
        )?;
        dispatched = true;
        drop(input);

        let mut next_event = Some(first_event);
        for _ in 0..1000 {
            let event = match next_event.take() {
                Some(ev) => ev,
                None => read_reply(&mut output)?,
            };
            if let Some(detail) = event["error"].as_str() {
                let response = json!({"stage":"done","result":"interrupted","detail":detail});
                record(response.clone());
                return Ok(response);
            }
            let stage = match event["stage"].as_str() {
                Some("queued" | "prepare") => 2,
                Some("backup") => 3,
                Some("apply") => 4,
                Some("verify") => 5,
                Some("rollback") => 6,
                Some("done") => 0,
                _ => return Err(io::Error::other("Unexpected SSH response.")),
            };
            let fields = [
                "stage", "time", "target", "source", "version", "job", "failure", "result",
                "detail",
            ];
            record(Value::Object(
                fields
                    .into_iter()
                    .filter_map(|field| {
                        event
                            .get(field)
                            .map(|value| (field.to_owned(), value.clone()))
                    })
                    .collect(),
            ));
            if stage == 0 {
                return Ok(event);
            }
            progress(stage);
        }
        Err(io::Error::other("Unexpected SSH response."))
    })();
    let (result, mut detail) = match result {
        Ok(event) => (
            event["result"]
                .as_str()
                .unwrap_or("interrupted")
                .to_owned(),
            event["detail"].as_str().unwrap_or_default().to_owned(),
        ),
        Err(error) => {
            let result = if dispatched { "interrupted" } else { "failed" };
            let kind = format!("{:?}", error.kind());
            record(json!({"stage":"finish","result":result,"kind":kind,"win32":error.raw_os_error()}));
            (result.to_owned(), error.to_string())
        }
    };
    if matches!(result.as_str(), "updated" | "current")
        && let Some(sealed) = sealed_access
        && let Err(error) = settings::save_vps_access(path, &server, &sealed)
    {
        record(json!({"stage":"save_ssh_access","result":"failed","kind":format!("{:?}", error.kind()),"win32":error.raw_os_error()}));
        detail = "Could not save SSH access on this PC.".into();
    }
    Ok(UpgradeReport {
        result,
        detail,
        log_file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_upgrade_access_is_private_and_bound_to_the_servers_public_name() {
        let directory = tempfile::tempdir().unwrap();
        let prefs = directory.path().join("prefs.json");
        let access = Creation {
            ip: "192.0.2.10".into(),
            port: 22141,
            user: "root".into(),
            password: "fixture-vps-password".into(),
            ..Default::default()
        };
        let host = "lan.example";
        let fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!has_saved_access(&prefs, host));
        let sealed = seal_access(host, &access, fingerprint).unwrap();
        settings::save_vps_access(&prefs, host, &sealed).unwrap();
        let file = std::fs::read_to_string(&prefs).unwrap();
        assert!(!file.contains(&access.password));
        assert!(!file.contains(&access.ip));

        let resumed = saved_access(&prefs, "LAN.EXAMPLE").unwrap();
        assert_eq!(resumed.ip, access.ip);
        assert_eq!(resumed.port, access.port);
        assert_eq!(resumed.user, access.user);
        assert_eq!(resumed.password, access.password);
        assert_eq!(resumed.fingerprint, fingerprint);
        assert!(!resumed.trust_on_first_use);

        settings::save_vps_access(&prefs, "other.example", &sealed).unwrap();
        assert!(!has_saved_access(&prefs, "other.example"));
        assert!(has_saved_access(&prefs, host));
    }

    #[test]
    fn stun_port_validation_rejects_zero_and_duplicate_main_udp_port() {
        let mut cfg = Creation {
            name: "Friends".into(),
            ip: "198.51.100.10".into(),
            port: 22,
            user: "root".into(),
            password: "secret".into(),
            trust_on_first_use: true,
            public_host: "lan.example".into(),
            proxy_bind: "10.0.0.2".into(),
            udp_port: Some(20001),
            stun_port: Some(20002),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        cfg.stun_port = Some(20001);
        assert!(cfg.validate().is_err());

        cfg.stun_port = Some(0);
        assert!(cfg.validate().is_err());

        cfg.stun_port = None;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn upload_binary_framing_roundtrips_gzipped_payload_and_sha256() {
        let c = Creation::default();
        let payload = b"ELF-mock-langate-server-binary-content".repeat(500);
        let mut wire = Vec::new();
        upload_binary_over_ssh(&c, &mut wire, &payload).unwrap();

        let text = String::from_utf8(wire).unwrap();
        let mut lines = text.lines();
        let header = lines.next().unwrap();
        let mut parts = header.split_whitespace();
        let count: usize = parts.next().unwrap().parse().unwrap();
        let expected_sha = parts.next().unwrap();
        assert_eq!(expected_sha, sha256_hex(&payload));

        let b64_lines: Vec<&str> = lines.collect();
        assert_eq!(b64_lines.len(), count);
        let compressed = STANDARD.decode(b64_lines.join("")).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&compressed[..]);
        let mut restored = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut restored).unwrap();
        assert_eq!(restored, payload);
    }

    #[test]
    fn bootstrap_script_probes_executable_temp_dir_and_reports_exec_failures() {
        let script = include_str!("../server/bootstrap.sh");
        assert!(script.contains("for base in /var/tmp /tmp /var/cache /var/lib /run; do"));
        assert!(script.contains(".exec-probe"));
        assert!(script.contains("Could not create an executable temporary directory on the VPS"));
        assert!(script.contains("if [ \"$rc\" -eq 126 ]; then"));
        assert!(script.contains("elif [ \"$rc\" -ge 128 ]; then"));
        let encoded = STANDARD.encode(script.replace("\r\n", "\n"));
        assert!(
            encoded.len() < 16_000,
            "encoded bootstrap.sh grew unexpectedly large for Windows CreateProcess command line: {} bytes",
            encoded.len()
        );
    }
}
