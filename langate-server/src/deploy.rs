use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{config::SERVER_REVISION, db::is_hex, engine::atomic_write_text};

pub const UPGRADE_UNIT: &str = "langate-server-upgrade.service";
pub const SERVICE_USER: &str = "langate-net";
pub const LEGACY_SERVICE_USER: &str = "uplink-net";
pub const LEGACY_SOURCES: &[&str] = &[
    "instance.py",
    "membership.py",
    "easytier.py",
    "engine_config.py",
    "engine.py",
    "rpc_guard.py",
    "client_api.py",
    "revision.txt",
];
pub const LEGACY_SERVICES: &[&str] = &[
    "uplink-engine.service",
    "uplink-rpc-guard.service",
    "uplink-owner.socket",
    "uplink-owner.service",
    "uplink-api.service",
];
pub const LEGACY_RUST_SERVICES: &[&str] = &["uplink-owner.socket", "langate-server.service"];
pub const LEGACY_CERT_UNITS: &[&str] = &["uplink-certificate.service", "uplink-certificate.timer"];
pub const NEW_SERVICES: &[&str] = &["langate-owner.socket", "langate-server.service"];

#[derive(Debug, Clone)]
pub struct DeployPaths {
    pub app_dir: PathBuf,
    pub units_dir: PathBuf,
    pub env_file: PathBuf,
    pub members_dir: PathBuf,
    pub engine_dir: PathBuf,
    pub work_dir: PathBuf,
    pub owner_socket: PathBuf,
    pub legacy_app_dir: PathBuf,
    pub legacy_env_file: PathBuf,
    pub legacy_members_dir: PathBuf,
    pub legacy_engine_dir: PathBuf,
    pub legacy_owner_socket: PathBuf,
    pub nginx_dir: PathBuf,
    pub legacy_cert_dir: PathBuf,
}

impl Default for DeployPaths {
    fn default() -> Self {
        Self {
            app_dir: PathBuf::from("/opt/langate"),
            units_dir: PathBuf::from("/etc/systemd/system"),
            env_file: PathBuf::from("/etc/langate-network.env"),
            members_dir: PathBuf::from("/var/lib/langate-members"),
            engine_dir: PathBuf::from("/var/lib/langate-engine"),
            work_dir: PathBuf::from("/var/lib/langate-upgrade"),
            owner_socket: PathBuf::from("/run/langate-owner.sock"),
            legacy_app_dir: PathBuf::from("/opt/uplink"),
            legacy_env_file: PathBuf::from("/etc/uplink-network.env"),
            legacy_members_dir: PathBuf::from("/var/lib/uplink-members"),
            legacy_engine_dir: PathBuf::from("/var/lib/uplink-engine"),
            legacy_owner_socket: PathBuf::from("/run/uplink-owner.sock"),
            nginx_dir: PathBuf::from("/etc/nginx"),
            legacy_cert_dir: PathBuf::from("/etc/letsencrypt/live/uplink-public"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupMarker {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub bind: Ipv4Addr,
    pub external_tls: bool,
    pub stun_port: Option<u16>,
}

impl SetupMarker {
    pub fn parse_json(raw: &str) -> anyhow::Result<Self> {
        let arr: Vec<Value> = serde_json::from_str(raw).context("invalid .setup.json")?;
        if arr.len() < 4 || arr.len() > 5 {
            bail!("unexpected .setup.json length");
        }
        let ip: Ipv4Addr = arr[0]
            .as_str()
            .ok_or_else(|| anyhow!("invalid ip in .setup.json"))?
            .parse()?;
        let port = arr[1]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or_else(|| anyhow!("invalid port in .setup.json"))?;
        let bind: Ipv4Addr = arr[2]
            .as_str()
            .ok_or_else(|| anyhow!("invalid bind in .setup.json"))?
            .parse()?;
        let external_tls = arr[3]
            .as_bool()
            .ok_or_else(|| anyhow!("invalid external_tls in .setup.json"))?;
        let stun_port = if arr.len() == 5 && !arr[4].is_null() {
            let sp = arr[4]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v > 0 && *v != port)
                .ok_or_else(|| anyhow!("invalid stun_port in .setup.json"))?;
            Some(sp)
        } else {
            None
        };
        Ok(Self {
            ip,
            port,
            bind,
            external_tls,
            stun_port,
        })
    }

    pub fn to_json(&self) -> String {
        match self.stun_port {
            Some(sp) => json!([
                self.ip.to_string(),
                self.port,
                self.bind.to_string(),
                self.external_tls,
                sp
            ])
            .to_string(),
            None => json!([
                self.ip.to_string(),
                self.port,
                self.bind.to_string(),
                self.external_tls
            ])
            .to_string(),
        }
    }

    pub fn effective_stun_ports(&self, listen_port: u16) -> (u16, Option<SocketAddrV4>) {
        if self.external_tls {
            match self.stun_port {
                Some(external_sp) if external_sp != self.port => {
                    let local_sp = if listen_port == 9994 { 9993 } else { 9994 };
                    (local_sp, Some(SocketAddrV4::new(self.ip, external_sp)))
                }
                _ => (0, None),
            }
        } else {
            let sp = self.stun_port.unwrap_or(if self.port == 9994 {
                9993
            } else {
                9994
            });
            if sp == self.port {
                (0, None)
            } else {
                (sp, Some(SocketAddrV4::new(self.ip, sp)))
            }
        }
    }
}

pub fn render_owner_socket_unit() -> &'static str {
    "[Unit]\n\
Description=Langate instance owner API\n\
\n\
[Socket]\n\
ListenStream=/run/langate-owner.sock\n\
Service=langate-server.service\n\
SocketUser=root\n\
SocketGroup=root\n\
SocketMode=0600\n\
RemoveOnStop=yes\n\
\n\
[Install]\n\
WantedBy=sockets.target\n"
}

pub fn render_server_service_unit(binary_path: &Path) -> String {
    format!(
        "[Unit]\n\
Description=Langate unified private network server\n\
Requires=langate-owner.socket\n\
After=langate-owner.socket network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
User={SERVICE_USER}\n\
Group={SERVICE_USER}\n\
WorkingDirectory=/opt/langate\n\
EnvironmentFile=/etc/langate-network.env\n\
ExecStart={bin} serve\n\
StateDirectory=langate-members langate-engine\n\
StateDirectoryMode=0700\n\
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
NoNewPrivileges=true\n\
ProtectSystem=strict\n\
ProtectHome=true\n\
PrivateTmp=true\n\
UMask=0077\n\
Restart=on-failure\n\
RestartSec=2s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        bin = binary_path.display()
    )
}

pub fn render_env_file(marker: &SetupMarker, listen_port: u16) -> String {
    let (stun_listen, stun_endpoint) = marker.effective_stun_ports(listen_port);
    let stun_ep_str = stun_endpoint.map(|a| a.to_string()).unwrap_or_default();
    format!(
        "LANGATE_BIND={bind}\n\
LANGATE_UDP_ENDPOINT={ip}:{port}\n\
LANGATE_LISTEN_PORT={listen_port}\n\
LANGATE_PUBLIC_IP={ip}\n\
LANGATE_EXTERNAL_TLS={ext}\n\
LANGATE_STUN_LISTEN_PORT={stun_listen}\n\
LANGATE_STUN_ENDPOINT={stun_ep_str}\n",
        bind = marker.bind,
        ip = marker.ip,
        port = marker.port,
        ext = if marker.external_tls { "true" } else { "false" },
    )
}

pub fn parse_env_file(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

/// Checks if `/etc/nginx` contains any non-Langate user sites when taking over ports 80/443.
pub fn has_unrelated_nginx_sites(nginx_dir: &Path) -> bool {
    let conf_d = nginx_dir.join("conf.d");
    if let Ok(entries) = fs::read_dir(&conf_d) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.ends_with(".conf")
                && s != "uplink-http.conf"
                && s != "uplink-https.conf"
                && s != "default.conf"
            {
                return true;
            }
        }
    }
    let sites = nginx_dir.join("sites-enabled");
    if let Ok(entries) = fs::read_dir(&sites) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s != "default" {
                return true;
            }
        }
    }
    false
}

/// Abstraction over systemd & healthchecks so migration + rollback can be tested deterministically.
pub trait SystemOps: Send + Sync {
    fn is_unit_active(&self, unit: &str) -> bool;
    fn stop_units(&self, units: &[&str]) -> anyhow::Result<()>;
    fn disable_units(&self, units: &[&str]) -> anyhow::Result<()>;
    fn enable_and_start(&self, units: &[&str]) -> anyhow::Result<()>;
    fn daemon_reload(&self) -> anyhow::Result<()>;
    fn verify_new_stack(&self, paths: &DeployPaths, marker: &SetupMarker, revision: u16) -> anyhow::Result<()>;
    fn verify_legacy_stack(&self, paths: &DeployPaths, marker: &SetupMarker, legacy_rust: bool) -> anyhow::Result<()>;
    fn ensure_service_user(&self, user: &str) -> anyhow::Result<()>;
    fn chown_service_user(&self, user: &str, path: &Path) -> anyhow::Result<()>;
    fn verify_trusted_dirs(&self, paths: &DeployPaths) -> anyhow::Result<()>;
}

pub struct RealSystemOps;

impl RealSystemOps {
    fn run_cmd(prog: &str, args: &[&str], timeout_secs: u64) -> anyhow::Result<()> {
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("failed spawning {prog}"))?;
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = io::Read::read_to_string(&mut stderr, &mut err_buf);
                }
                bail!(
                    "{prog} {} exited with code {} ({})",
                    args.first().copied().unwrap_or(""),
                    status.code().unwrap_or(-1),
                    err_buf.trim()
                );
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{prog} {} timed out", args.first().copied().unwrap_or(""));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl SystemOps for RealSystemOps {
    fn is_unit_active(&self, unit: &str) -> bool {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn stop_units(&self, units: &[&str]) -> anyhow::Result<()> {
        for unit in units {
            let _ = Self::run_cmd("systemctl", &["stop", unit], 60);
        }
        Ok(())
    }

    fn disable_units(&self, units: &[&str]) -> anyhow::Result<()> {
        for unit in units {
            let _ = Self::run_cmd("systemctl", &["disable", unit], 30);
        }
        Ok(())
    }

    fn enable_and_start(&self, units: &[&str]) -> anyhow::Result<()> {
        let mut args = vec!["enable", "--now"];
        args.extend_from_slice(units);
        Self::run_cmd("systemctl", &args, 60)
    }

    fn daemon_reload(&self) -> anyhow::Result<()> {
        Self::run_cmd("systemctl", &["daemon-reload"], 30)
    }

    fn verify_new_stack(
        &self,
        paths: &DeployPaths,
        marker: &SetupMarker,
        revision: u16,
    ) -> anyhow::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let check = (|| -> anyhow::Result<()> {
                for unit in NEW_SERVICES {
                    if !self.is_unit_active(unit) {
                        bail!("{unit} is not active");
                    }
                }
                rt.block_on(check_live_server(
                    &paths.owner_socket,
                    marker.bind,
                    8930,
                    marker.external_tls,
                    if marker.external_tls { 8930 } else { 443 },
                    Some(revision),
                    true,
                ))
            })();
            match check {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if Instant::now() >= deadline {
                        bail!("Health check failed: {e}");
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    fn verify_legacy_stack(
        &self,
        paths: &DeployPaths,
        marker: &SetupMarker,
        legacy_rust: bool,
    ) -> anyhow::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let check = (|| -> anyhow::Result<()> {
                let units: &[&str] = if legacy_rust {
                    LEGACY_RUST_SERVICES
                } else {
                    &["uplink-engine.service", "uplink-owner.socket", "uplink-api.service"]
                };
                for unit in units {
                    if !self.is_unit_active(unit) {
                        bail!("{unit} is not active");
                    }
                }
                rt.block_on(check_live_server(
                    &paths.legacy_owner_socket,
                    marker.bind,
                    8930,
                    if legacy_rust { marker.external_tls } else { true },
                    if legacy_rust && !marker.external_tls { 443 } else { 8930 },
                    None,
                    legacy_rust,
                ))
            })();
            match check {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if Instant::now() >= deadline {
                        bail!("Legacy health check failed: {e}");
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    fn ensure_service_user(&self, user: &str) -> anyhow::Result<()> {
        let has_user = Command::new("id")
            .arg(user)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_user {
            Self::run_cmd(
                "useradd",
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    user,
                ],
                30,
            )?;
        }
        Ok(())
    }

    fn chown_service_user(&self, user: &str, path: &Path) -> anyhow::Result<()> {
        let spec = format!("{user}:{user}");
        Self::run_cmd("chown", &["-R", &spec, &path.to_string_lossy()], 30)
    }

    fn verify_trusted_dirs(&self, paths: &DeployPaths) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mut roots: Vec<&Path> = vec![&paths.app_dir, &paths.units_dir];
            if paths.legacy_app_dir.exists() {
                roots.push(&paths.legacy_app_dir);
            }
            for root in roots {
                for ancestor in root.ancestors() {
                    if ancestor.as_os_str().is_empty() || !ancestor.exists() {
                        continue;
                    }
                    let meta = fs::symlink_metadata(ancestor)?;
                    if !meta.file_type().is_dir() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                        bail!("The Langate installation directory must be owned by root");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        let _ = paths;
        Ok(())
    }
}

/// Live health probe used by both `langate-server healthcheck` and `deploy`.
pub async fn check_live_server(
    owner_socket: &Path,
    bind: Ipv4Addr,
    api_port: u16,
    external_tls: bool,
    https_port: u16,
    expected_revision: Option<u16>,
    require_active_groups: bool,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let (status, instance) =
            crate::owner_api::owner_unix_call(owner_socket, "GET", "/v1/instance", &json!({}))
                .await
                .context("local owner API failed")?;
        if status != 200 {
            bail!("owner API returned HTTP {status}");
        }
        if require_active_groups {
            let networks = instance["networks"]
                .as_array()
                .ok_or_else(|| anyhow!("missing networks list"))?;
            let active = instance["active_networks"]
                .as_array()
                .ok_or_else(|| anyhow!("missing active_networks list"))?;
            for net in networks {
                if !active.contains(net) {
                    bail!("network {} is not active yet", net);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (owner_socket, require_active_groups);

    let (status, body) = if external_tls {
        http_post_ping_plain(bind, api_port).await?
    } else {
        http_post_ping_tls(Ipv4Addr::LOCALHOST, https_port).await?
    };
    if status != 200 {
        bail!("client API /v1/ping returned HTTP {status}");
    }
    if let Some(expected) = expected_revision {
        let got = body["server_revision"].as_u64().unwrap_or(0);
        if got != u64::from(expected) {
            bail!("unexpected server_revision: got {got}, expected {expected}");
        }
    }
    Ok(())
}

async fn http_post_ping_plain(ip: Ipv4Addr, port: u16) -> anyhow::Result<(u16, Value)> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;

    let stream = tokio::net::TcpStream::connect((ip, port)).await?;
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = hyper::Request::builder()
        .method("POST")
        .uri("/v1/ping")
        .header("Host", format!("{ip}:{port}"))
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes)?;
    Ok((status, parsed))
}

async fn http_post_ping_tls(ip: Ipv4Addr, port: u16) -> anyhow::Result<(u16, Value)> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Local healthcheck verifier: proves TLS handshake succeeds with a presented cert
    /// on loopback `127.0.0.1` (without requiring outbound CA lookup for the IP literal).
    #[derive(Debug)]
    struct LocalLoopbackVerifier;
    impl ServerCertVerifier for LocalLoopbackVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if end_entity.is_empty() {
                return Err(rustls::Error::NoCertificatesPresented);
            }
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(LocalLoopbackVerifier))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect((ip, port)).await?;
    let server_name = ServerName::IpAddress(std::net::IpAddr::V4(ip).into());
    let tls = connector.connect(server_name, tcp).await?;
    let io = hyper_util::rt::TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = hyper::Request::builder()
        .method("POST")
        .uri("/v1/ping")
        .header("Host", format!("{ip}:{port}"))
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes)?;
    Ok((status, parsed))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    stack: String, // "legacy_python" | "legacy_rust_uplink" | "langate_server"
    nginx_was_active: bool,
    cert_timer_was_active: bool,
    saved_app_files: Vec<String>,
    saved_unit_files: Vec<String>,
    saved_nginx_files: Vec<String>,
    had_env_file: bool,
    had_binary: bool,
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn copy_file_atomic(src: &Path, dst: &Path, mode: u32) -> io::Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let bytes = fs::read(src)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(dst).map_err(|e| e.error)?;
    Ok(())
}

fn write_event(job: &Path, stage: &str, fields: Value) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut obj = match fields {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    obj.insert("stage".into(), json!(stage));
    obj.insert("time".into(), json!(now));
    if let Ok(mut fh) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(job.join("events.jsonl"))
    {
        let _ = writeln!(fh, "{}", Value::Object(obj));
        let _ = fh.flush();
        let _ = fh.sync_all();
    }
}

fn save_backup(
    paths: &DeployPaths,
    ops: &dyn SystemOps,
    backup: &Path,
    stack: &str,
) -> anyhow::Result<BackupManifest> {
    fs::create_dir_all(backup.join("app"))?;
    fs::create_dir_all(backup.join("units"))?;
    fs::create_dir_all(backup.join("nginx"))?;

    let legacy_layout = stack != "langate_server";
    let src_app = if legacy_layout { &paths.legacy_app_dir } else { &paths.app_dir };
    let src_env = if legacy_layout { &paths.legacy_env_file } else { &paths.env_file };
    let src_members = if legacy_layout { &paths.legacy_members_dir } else { &paths.members_dir };
    let src_engine = if legacy_layout { &paths.legacy_engine_dir } else { &paths.engine_dir };

    let mut manifest = BackupManifest {
        stack: stack.to_owned(),
        nginx_was_active: ops.is_unit_active("nginx"),
        cert_timer_was_active: ops.is_unit_active("uplink-certificate.timer"),
        saved_app_files: Vec::new(),
        saved_unit_files: Vec::new(),
        saved_nginx_files: Vec::new(),
        had_env_file: false,
        had_binary: false,
    };

    for name in LEGACY_SOURCES.iter().chain([".public-host", ".setup.json"].iter()) {
        let p = src_app.join(name);
        if p.is_file() {
            fs::copy(&p, backup.join("app").join(name))?;
            manifest.saved_app_files.push((*name).to_owned());
        }
    }
    let cur_bin = src_app.join("bin").join("langate-server");
    if cur_bin.is_file() {
        fs::copy(&cur_bin, backup.join("langate-server"))?;
        manifest.had_binary = true;
    }

    for name in LEGACY_SERVICES
        .iter()
        .chain(LEGACY_CERT_UNITS.iter())
        .chain(NEW_SERVICES.iter())
    {
        if manifest.saved_unit_files.iter().any(|x| x == name) {
            continue;
        }
        let p = paths.units_dir.join(name);
        if p.is_file() {
            fs::copy(&p, backup.join("units").join(name))?;
            manifest.saved_unit_files.push((*name).to_owned());
        }
    }

    for conf in ["uplink-http.conf", "uplink-https.conf"] {
        let p = paths.nginx_dir.join("conf.d").join(conf);
        if p.is_file() {
            fs::copy(&p, backup.join("nginx").join(conf))?;
            manifest.saved_nginx_files.push(conf.to_owned());
        }
    }

    if src_env.is_file() {
        fs::copy(src_env, backup.join("network.env"))?;
        manifest.had_env_file = true;
    }

    if src_members.is_dir() {
        copy_dir_recursive(src_members, &backup.join("members"))?;
    }
    if src_engine.is_dir() {
        copy_dir_recursive(src_engine, &backup.join("engine"))?;
    }

    atomic_write_text(
        &backup.join("manifest.json"),
        &serde_json::to_string_pretty(&manifest)?,
        0o600,
    )?;
    Ok(manifest)
}

fn restore_dir_atomic(backup_src: &Path, target: &Path) -> io::Result<()> {
    if !backup_src.is_dir() {
        return Ok(());
    }
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("missing state parent"))?;
    fs::create_dir_all(parent)?;
    let temp = tempfile::Builder::new()
        .prefix(".langate-restore-")
        .tempdir_in(parent)?;
    let restored = temp.path().join("restore");
    let previous = temp.path().join("previous");
    copy_dir_recursive(backup_src, &restored)?;
    if target.exists() {
        fs::rename(target, &previous)?;
    }
    if let Err(err) = fs::rename(&restored, target) {
        if !target.exists() && previous.exists() {
            let _ = fs::rename(&previous, target);
        }
        return Err(err);
    }
    Ok(())
}

fn restore_backup(paths: &DeployPaths, backup: &Path) -> anyhow::Result<BackupManifest> {
    let manifest: BackupManifest =
        serde_json::from_str(&fs::read_to_string(backup.join("manifest.json"))?)?;
    let legacy_layout = manifest.stack != "langate_server";
    let dst_app = if legacy_layout { &paths.legacy_app_dir } else { &paths.app_dir };
    let dst_env = if legacy_layout { &paths.legacy_env_file } else { &paths.env_file };
    let dst_members = if legacy_layout { &paths.legacy_members_dir } else { &paths.members_dir };
    let dst_engine = if legacy_layout { &paths.legacy_engine_dir } else { &paths.engine_dir };

    if legacy_layout {
        let _ = fs::remove_file(&paths.env_file);
        let _ = fs::remove_dir_all(&paths.app_dir);
        let _ = fs::remove_dir_all(&paths.members_dir);
        let _ = fs::remove_dir_all(&paths.engine_dir);
    }

    fs::create_dir_all(dst_app)?;
    for name in LEGACY_SOURCES.iter().chain([".public-host", ".setup.json"].iter()) {
        let target = dst_app.join(name);
        let saved = backup.join("app").join(name);
        if saved.is_file() {
            let mode = if *name == ".setup.json" { 0o600 } else { 0o644 };
            copy_file_atomic(&saved, &target, mode)?;
        } else {
            let _ = fs::remove_file(&target);
        }
    }
    let cur_bin = dst_app.join("bin").join("langate-server");
    if manifest.had_binary && backup.join("langate-server").is_file() {
        copy_file_atomic(&backup.join("langate-server"), &cur_bin, 0o755)?;
    } else if manifest.stack == "legacy_python" {
        let _ = fs::remove_file(&cur_bin);
    }

    for name in LEGACY_SERVICES
        .iter()
        .chain(LEGACY_CERT_UNITS.iter())
        .chain(NEW_SERVICES.iter())
    {
        let target = paths.units_dir.join(name);
        let saved = backup.join("units").join(name);
        if saved.is_file() {
            copy_file_atomic(&saved, &target, 0o644)?;
        } else {
            let _ = fs::remove_file(&target);
        }
    }

    for conf in ["uplink-http.conf", "uplink-https.conf"] {
        let target = paths.nginx_dir.join("conf.d").join(conf);
        let saved = backup.join("nginx").join(conf);
        if saved.is_file() {
            copy_file_atomic(&saved, &target, 0o644)?;
        }
    }

    if manifest.had_env_file && backup.join("network.env").is_file() {
        copy_file_atomic(&backup.join("network.env"), dst_env, 0o600)?;
    }

    restore_dir_atomic(&backup.join("members"), dst_members)?;
    restore_dir_atomic(&backup.join("engine"), dst_engine)?;
    Ok(manifest)
}

fn restart_restored_stack(
    paths: &DeployPaths,
    ops: &dyn SystemOps,
    marker: &SetupMarker,
    manifest: &BackupManifest,
) -> anyhow::Result<()> {
    let legacy_layout = manifest.stack != "langate_server";
    let user = if legacy_layout { LEGACY_SERVICE_USER } else { SERVICE_USER };
    let members_dir = if legacy_layout { &paths.legacy_members_dir } else { &paths.members_dir };
    let engine_dir = if legacy_layout { &paths.legacy_engine_dir } else { &paths.engine_dir };

    for dir in [members_dir, engine_dir] {
        if dir.is_dir() {
            ops.chown_service_user(user, dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
    }
    ops.daemon_reload()?;
    match manifest.stack.as_str() {
        "legacy_python" => {
            ops.enable_and_start(&[
                "uplink-engine.service",
                "uplink-owner.socket",
                "uplink-api.service",
            ])?;
            if manifest.nginx_was_active {
                let _ = ops.enable_and_start(&["nginx"]);
            }
            if manifest.cert_timer_was_active {
                let _ = ops.enable_and_start(&["uplink-certificate.timer"]);
            }
            ops.verify_legacy_stack(paths, marker, false)?;
        }
        "legacy_rust_uplink" => {
            ops.enable_and_start(LEGACY_RUST_SERVICES)?;
            ops.verify_legacy_stack(paths, marker, true)?;
        }
        _ => {
            ops.enable_and_start(NEW_SERVICES)?;
            ops.verify_new_stack(paths, marker, SERVER_REVISION)?;
        }
    }
    Ok(())
}

/// Executes an in-place upgrade or legacy `/opt/uplink` (Python rev 1..7 or pre-rename rev 8) ->
/// canonical `/opt/langate` migration with full atomic backup and automatic rollback on failure.
pub fn execute_upgrade(
    paths: &DeployPaths,
    ops: &dyn SystemOps,
    staged_binary: &Path,
    job: &Path,
    host: &str,
    target_version: u16,
) -> anyhow::Result<()> {
    fs::create_dir_all(job)?;
    let pending = paths.work_dir.join("pending");
    let backup = job.join("backup");
    let mut stage = "prepare";
    let mut stopped = false;
    let mut finished = false;
    let mut recovering = false;
    let mut parsed_marker: Option<SetupMarker> = None;
    let mut active_maintenance: Option<PathBuf> = None;

    let run_result: anyhow::Result<()> = (|| {
        write_event(job, stage, json!({ "target": target_version }));
        if target_version == 0 {
            bail!("Invalid server revision");
        }
        ops.verify_trusted_dirs(paths)?;

        let legacy_layout = !paths.app_dir.join(".public-host").is_file()
            && paths.legacy_app_dir.join(".public-host").is_file();
        let src_app = if legacy_layout { &paths.legacy_app_dir } else { &paths.app_dir };
        let src_env = if legacy_layout { &paths.legacy_env_file } else { &paths.env_file };
        let maintenance = src_app.join(".update-in-progress");
        active_maintenance = Some(maintenance.clone());

        let actual_host = fs::read_to_string(src_app.join(".public-host"))
            .context("Missing .public-host")?
            .trim()
            .to_owned();
        if !host.eq_ignore_ascii_case(&actual_host) {
            bail!("This VPS does not serve the selected network address");
        }

        let marker = SetupMarker::parse_json(
            &fs::read_to_string(src_app.join(".setup.json"))
                .context("Missing .setup.json")?,
        )?;
        parsed_marker = Some(marker.clone());

        if pending.exists() {
            recovering = true;
            stage = "rollback";
            let prev_id = fs::read_to_string(&pending)?.trim().to_owned();
            if !is_hex(&prev_id, 32) {
                bail!("The previous update needs manual recovery");
            }
            let prev_backup = paths.work_dir.join(&prev_id).join("backup");
            write_event(
                job,
                "rollback",
                json!({ "detail": "Recovering a previously interrupted update" }),
            );
            ops.stop_units(NEW_SERVICES)?;
            ops.stop_units(LEGACY_SERVICES)?;
            let manifest = restore_backup(paths, &prev_backup)?;
            restart_restored_stack(paths, ops, &marker, &manifest)?;
            let _ = fs::remove_file(&pending);
            let _ = fs::remove_file(&maintenance);
            let _ = fs::remove_file(paths.app_dir.join(".update-in-progress"));
            write_event(
                job,
                "done",
                json!({ "result": "restored", "detail": "The interrupted update was rolled back" }),
            );
            finished = true;
            return Ok(());
        }

        let revision_path = src_app.join("revision.txt");
        let current_rev: Option<u16> = if revision_path.is_file() {
            Some(
                fs::read_to_string(&revision_path)?
                    .trim()
                    .parse::<u16>()
                    .context("Invalid installed revision.txt")?,
            )
        } else {
            None
        };
        if let Some(cur) = current_rev {
            if cur > target_version {
                bail!("This server is already running a newer version");
            }
        }
        if !staged_binary.is_file() {
            bail!("Missing staged langate-server binary");
        }

        let is_legacy_python = legacy_layout
            && !paths.units_dir.join("langate-server.service").is_file()
            && (paths.units_dir.join("uplink-api.service").is_file()
                || paths.legacy_app_dir.join("client_api.py").is_file());
        let stack = if is_legacy_python {
            "legacy_python"
        } else if legacy_layout {
            "legacy_rust_uplink"
        } else {
            "langate_server"
        };

        if is_legacy_python && !marker.external_tls && has_unrelated_nginx_sites(&paths.nginx_dir) {
            bail!(
                "Unrelated nginx sites are configured on ports 80/443; migration stopped safely before making changes"
            );
        }

        // Fast path: already on canonical /opt/langate at target revision with identical binary.
        let installed_bin = paths.app_dir.join("bin").join("langate-server");
        if !legacy_layout
            && current_rev == Some(target_version)
            && installed_bin.is_file()
            && fs::read(&installed_bin)? == fs::read(staged_binary)?
        {
            ops.verify_new_stack(paths, &marker, target_version)?;
            let _ = fs::remove_file(&maintenance);
            write_event(
                job,
                "done",
                json!({ "result": "current", "version": target_version }),
            );
            finished = true;
            return Ok(());
        }

        stage = "backup";
        write_event(
            job,
            stage,
            json!({
                "source": current_rev.map(|v| json!(v)).unwrap_or_else(|| json!("unversioned"))
            }),
        );

        stopped = true;
        atomic_write_text(&maintenance, "\n", 0o644)?;
        if is_legacy_python {
            ops.stop_units(LEGACY_SERVICES)?;
        } else if legacy_layout {
            ops.stop_units(LEGACY_RUST_SERVICES)?;
            ops.stop_units(LEGACY_SERVICES)?;
        } else {
            ops.stop_units(NEW_SERVICES)?;
        }

        let _manifest = save_backup(paths, ops, &backup, stack)?;
        let job_id = job
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid job dir"))?;
        atomic_write_text(&pending, job_id, 0o600)?;

        stage = "apply";
        write_event(job, stage, json!({}));

        ops.ensure_service_user(SERVICE_USER)?;

        let existing_env = fs::read_to_string(src_env)
            .ok()
            .map(|raw| parse_env_file(&raw))
            .unwrap_or_default();
        let listen_port = existing_env
            .get("LANGATE_LISTEN_PORT")
            .or_else(|| existing_env.get("UPLINK_LISTEN_PORT"))
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(9993);

        if legacy_layout {
            fs::create_dir_all(paths.app_dir.join("bin"))?;
            atomic_write_text(&paths.app_dir.join(".public-host"), &actual_host, 0o644)?;
            atomic_write_text(&paths.app_dir.join(".setup.json"), &marker.to_json(), 0o600)?;
            atomic_write_text(&paths.app_dir.join(".update-in-progress"), "\n", 0o644)?;

            if paths.legacy_members_dir.is_dir() {
                if paths.members_dir.exists() {
                    let _ = fs::remove_dir_all(&paths.members_dir);
                }
                copy_dir_recursive(&paths.legacy_members_dir, &paths.members_dir)?;
                ops.chown_service_user(SERVICE_USER, &paths.members_dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&paths.members_dir, fs::Permissions::from_mode(0o700));
                }
            }
            if paths.legacy_engine_dir.is_dir() {
                if paths.engine_dir.exists() {
                    let _ = fs::remove_dir_all(&paths.engine_dir);
                }
                copy_dir_recursive(&paths.legacy_engine_dir, &paths.engine_dir)?;
                // Drop old rendered networks/*.toml so EasyTier regenerates paths under /var/lib/langate-engine.
                let nets_dir = paths.engine_dir.join("networks");
                if nets_dir.is_dir() {
                    let _ = fs::remove_dir_all(&nets_dir);
                }
                fs::create_dir_all(&nets_dir)?;
                ops.chown_service_user(SERVICE_USER, &paths.engine_dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&paths.engine_dir, fs::Permissions::from_mode(0o700));
                }
            }
        }

        if is_legacy_python && !marker.external_tls {
            // Bootstrap valid legacy certbot certificate into /var/lib/langate-engine/acme/
            // BEFORE stopping nginx so langate-server starts HTTPS instantaneously.
            let legacy_chain = paths.legacy_cert_dir.join("fullchain.pem");
            let legacy_key = paths.legacy_cert_dir.join("privkey.pem");
            if legacy_chain.is_file() && legacy_key.is_file() {
                let acme_dir = paths.engine_dir.join("acme");
                fs::create_dir_all(&acme_dir)?;
                copy_file_atomic(&legacy_chain, &acme_dir.join("fullchain.pem"), 0o644)?;
                copy_file_atomic(&legacy_key, &acme_dir.join("privkey.pem"), 0o600)?;
                let _ = ops.chown_service_user(SERVICE_USER, &acme_dir);
            }
            ops.stop_units(&["uplink-certificate.timer", "uplink-certificate.service", "nginx"])?;
            ops.disable_units(&["uplink-certificate.timer", "nginx"])?;
            let _ = fs::remove_file(paths.nginx_dir.join("conf.d").join("uplink-http.conf"));
            let _ = fs::remove_file(paths.nginx_dir.join("conf.d").join("uplink-https.conf"));
        }

        if legacy_layout {
            ops.disable_units(LEGACY_SERVICES)?;
        }

        copy_file_atomic(staged_binary, &installed_bin, 0o755)?;
        atomic_write_text(
            &paths.app_dir.join("revision.txt"),
            &format!("{target_version}\n"),
            0o644,
        )?;
        atomic_write_text(
            &paths.env_file,
            &render_env_file(&marker, listen_port),
            0o600,
        )?;
        atomic_write_text(
            &paths.units_dir.join("langate-owner.socket"),
            render_owner_socket_unit(),
            0o644,
        )?;
        atomic_write_text(
            &paths.units_dir.join("langate-server.service"),
            &render_server_service_unit(&installed_bin),
            0o644,
        )?;

        ops.daemon_reload()?;
        ops.enable_and_start(NEW_SERVICES)?;

        stage = "verify";
        write_event(job, stage, json!({}));
        ops.verify_new_stack(paths, &marker, target_version)?;

        let _ = fs::remove_file(&pending);
        let _ = fs::remove_file(&maintenance);
        let _ = fs::remove_file(paths.app_dir.join(".update-in-progress"));
        if legacy_layout {
            for unit in LEGACY_SERVICES.iter().chain(LEGACY_CERT_UNITS.iter()) {
                let _ = fs::remove_file(paths.units_dir.join(unit));
            }
            let _ = fs::remove_file(&paths.legacy_env_file);
            let _ = fs::remove_dir_all(&paths.legacy_app_dir);
            let _ = fs::remove_dir_all(&paths.legacy_members_dir);
            let _ = fs::remove_dir_all(&paths.legacy_engine_dir);
            let _ = ops.daemon_reload();
        }
        write_event(
            job,
            "done",
            json!({ "result": "updated", "version": target_version }),
        );
        finished = true;
        Ok(())
    })();

    if let Err(error) = run_result {
        let detail = error.to_string().chars().take(220).collect::<String>();
        write_event(job, stage, json!({ "failure": detail }));
        let result = if !stopped {
            if recovering {
                "restore_failed"
            } else {
                "failed"
            }
        } else {
            write_event(job, "rollback", json!({ "detail": detail }));
            let rollback_res: anyhow::Result<()> = (|| {
                let marker = parsed_marker
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing marker for rollback"))?;
                ops.stop_units(NEW_SERVICES)?;
                if pending.exists() {
                    let manifest = restore_backup(paths, &backup)?;
                    restart_restored_stack(paths, ops, marker, &manifest)?;
                } else {
                    ops.enable_and_start(LEGACY_SERVICES)?;
                }
                let _ = fs::remove_file(&pending);
                if let Some(m) = &active_maintenance {
                    let _ = fs::remove_file(m);
                }
                let _ = fs::remove_file(paths.app_dir.join(".update-in-progress"));
                Ok(())
            })();
            match rollback_res {
                Ok(()) => {
                    finished = true;
                    "restored"
                }
                Err(recovery_err) => {
                    write_event(
                        job,
                        "rollback",
                        json!({ "failure": recovery_err.to_string().chars().take(220).collect::<String>() }),
                    );
                    "restore_failed"
                }
            }
        };
        write_event(job, "done", json!({ "result": result, "detail": detail }));
    }

    if finished && backup.is_dir() {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// Interactive fresh install + initial group/owner setup protocol (drop-in replacement for `provision.py`).
#[cfg(unix)]
pub fn run_install_setup(staged_binary: &Path, request: &Value) -> anyhow::Result<()> {
    use std::io::BufRead;
    use std::net::TcpListener as StdTcpListener;

    let paths = DeployPaths::default();
    let ops = RealSystemOps;

    let group = request["group"]
        .as_str()
        .filter(|g| is_hex(g, 32))
        .ok_or_else(|| anyhow!("Invalid network identifier"))?;
    let name = request["name"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing network name"))?;
    let ip: Ipv4Addr = request["ip"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing public IP"))?
        .parse()?;
    let mut port = request["port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| anyhow!("Expected an external UDP port"))?;
    let mut bind: Ipv4Addr = request["bind"]
        .as_str()
        .unwrap_or("127.0.0.1")
        .parse()?;
    let mut external_tls = request["external_tls"].as_bool().unwrap_or(false);
    let mut stun_port = request
        .get("stun_port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| *v > 0);
    let mut public_host = request
        .get("host")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| ip.to_string());

    if unsafe { libc::geteuid() } != 0 {
        bail!("Administrator access is required on the VPS.");
    }
    if fs::read_to_string("/proc/1/comm")
        .map(|s| s.trim() != "systemd")
        .unwrap_or(true)
    {
        bail!("The VPS requires systemd");
    }

    let legacy_layout = !paths.app_dir.join(".public-host").is_file()
        && paths.legacy_app_dir.join(".public-host").is_file();
    let active_app_dir = if legacy_layout { &paths.legacy_app_dir } else { &paths.app_dir };
    let endpoint_path = active_app_dir.join(".public-host");
    let setup_marker_path = active_app_dir.join(".setup.json");
    if endpoint_path.is_file() && !external_tls {
        let prev = SetupMarker::parse_json(&fs::read_to_string(&setup_marker_path)?)?;
        if prev.ip != ip {
            bail!("The public IP of this Langate instance has changed");
        }
        public_host = fs::read_to_string(&endpoint_path)?.trim().to_owned();
        port = prev.port;
        bind = prev.bind;
        external_tls = prev.external_tls;
        if stun_port.is_none() {
            stun_port = prev.stun_port;
        }
    }

    if (external_tls && !bind.is_private() && !bind.is_loopback())
        || bind.is_unspecified()
        || (!external_tls && bind != Ipv4Addr::LOCALHOST)
    {
        bail!("The proxy backend requires a private interface");
    }
    if let Some(sp) = stun_port {
        if sp == port {
            bail!("The secondary UDP port for P2P must differ from the main UDP port");
        }
    }

    let marker = SetupMarker {
        ip,
        port,
        bind,
        external_tls,
        stun_port,
    };

    let is_fresh = !setup_marker_path.is_file();
    if is_fresh {
        if paths.engine_dir.exists()
            || paths.legacy_engine_dir.exists()
            || paths.legacy_app_dir.join("instance.py").exists()
            || paths.units_dir.join("langate-server.service").exists()
        {
            bail!("Existing unmanaged Langate instance; installation stopped");
        }
        if !external_tls {
            for tcp in [80u16, 443] {
                StdTcpListener::bind((Ipv4Addr::UNSPECIFIED, tcp))
                    .with_context(|| format!("TCP port {tcp} is already in use on this VPS"))?;
            }
        }
    }

    fs::create_dir_all(paths.app_dir.join("bin"))?;
    ops.verify_trusted_dirs(&paths)?;
    ops.ensure_service_user(SERVICE_USER)?;

    // If this VPS already runs on legacy /opt/uplink (Python or pre-rename rev 8), migrate to /opt/langate first!
    if legacy_layout {
        let job = paths.work_dir.join(uuid::Uuid::new_v4().simple().to_string());
        execute_upgrade(&paths, &ops, staged_binary, &job, &public_host, SERVER_REVISION)?;
    } else {
        let installed_bin = paths.app_dir.join("bin").join("langate-server");
        if staged_binary != installed_bin {
            copy_file_atomic(staged_binary, &installed_bin, 0o755)?;
        }
        atomic_write_text(&paths.app_dir.join(".setup.json"), &marker.to_json(), 0o600)?;
        atomic_write_text(&paths.app_dir.join(".public-host"), &public_host, 0o644)?;
        atomic_write_text(
            &paths.app_dir.join("revision.txt"),
            &format!("{SERVER_REVISION}\n"),
            0o644,
        )?;
        atomic_write_text(&paths.env_file, &render_env_file(&marker, 9993), 0o600)?;
        atomic_write_text(
            &paths.units_dir.join("langate-owner.socket"),
            render_owner_socket_unit(),
            0o644,
        )?;
        atomic_write_text(
            &paths.units_dir.join("langate-server.service"),
            &render_server_service_unit(&installed_bin),
            0o644,
        )?;
        ops.daemon_reload()?;
        ops.enable_and_start(NEW_SERVICES)?;
        ops.verify_new_stack(&paths, &marker, SERVER_REVISION)?;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let owner_call = |method: &str, route: &str, data: Value| -> anyhow::Result<Value> {
        let (status, body) = rt.block_on(crate::owner_api::owner_unix_call(
            &paths.owner_socket,
            method,
            route,
            &data,
        ))?;
        if status != 200 && status != 201 {
            bail!(
                "{}",
                body["error"]
                    .as_str()
                    .unwrap_or("Owner API request failed")
            );
        }
        Ok(body)
    };

    owner_call("PUT", &format!("/v1/groups/{group}"), json!({ "name": name }))?;
    let ticket = owner_call("POST", &format!("/v1/networks/{group}/invites"), json!({}))?;
    println!(
        "{}",
        json!({ "group": group, "token": ticket["token"], "host": public_host })
    );
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let owner_payload: Value = serde_json::from_str(&line)?;
    let node = owner_payload["node"]
        .as_str()
        .filter(|n| is_hex(n, 10))
        .ok_or_else(|| anyhow!("Invalid owner identifier"))?;
    owner_call(
        "PUT",
        &format!("/v1/networks/{group}/owner"),
        json!({ "node": node }),
    )?;
    let invite = owner_call("POST", &format!("/v1/networks/{group}/invites"), json!({}))?;
    println!("{invite}");
    io::stdout().flush()?;
    Ok(())
}

/// Launches the upgrade inside a detached `systemd-run` transient unit and streams JSONL events to stdout.
#[cfg(unix)]
pub fn launch_upgrade_detached(staged_binary: &Path, request: &Value) -> anyhow::Result<()> {
    use std::io::BufRead;
    let paths = DeployPaths::default();
    let ops = RealSystemOps;
    let host = request["host"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing host"))?;
    let version = request["version"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| anyhow!("Invalid server revision"))?;

    ops.verify_trusted_dirs(&paths)?;
    fs::create_dir_all(&paths.work_dir)?;

    let job_id = uuid::Uuid::new_v4().simple().to_string();
    let job = paths.work_dir.join(&job_id);
    fs::create_dir_all(&job)?;
    let job_bin = job.join("langate-server");
    copy_file_atomic(staged_binary, &job_bin, 0o755)?;
    atomic_write_text(
        &job.join("request.json"),
        &json!([host, version]).to_string(),
        0o600,
    )?;
    atomic_write_text(&paths.work_dir.join("current"), &job_id, 0o600)?;

    let _ = RealSystemOps::run_cmd("systemctl", &["reset-failed", UPGRADE_UNIT], 10);
    RealSystemOps::run_cmd(
        "systemd-run",
        &[
            "--quiet",
            "--collect",
            &format!("--unit={UPGRADE_UNIT}"),
            "--property=Restart=on-failure",
            "--property=RestartSec=1s",
            "--property=StartLimitBurst=3",
            "--property=StartLimitIntervalSec=60",
            &job_bin.to_string_lossy(),
            "upgrade-job",
            &job.to_string_lossy(),
        ],
        30,
    )?;

    println!("{}", json!({ "stage": "queued", "job": job_id }));
    io::stdout().flush()?;

    let unit_running = || -> bool {
        Command::new("systemctl")
            .args(["show", "--property=ActiveState", "--value", UPGRADE_UNIT])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| matches!(s.trim(), "active" | "activating" | "reloading"))
            .unwrap_or(false)
    };

    let events_path = job.join("events.jsonl");
    let mut offset: u64 = 0;
    loop {
        if let Ok(mut fh) = fs::File::open(&events_path) {
            use std::io::Seek;
            let _ = fh.seek(io::SeekFrom::Start(offset));
            let mut reader = io::BufReader::new(fh);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 || !line.ends_with('\n') {
                    break;
                }
                offset += n as u64;
                print!("{line}");
                io::stdout().flush()?;
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    if val["stage"] == "done" {
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        if !unit_running() {
            // Drain any final line written right before unit exit.
            if let Ok(content) = fs::read_to_string(&events_path) {
                if content.len() as u64 > offset {
                    let rest = &content[offset as usize..];
                    for line in rest.lines() {
                        println!("{line}");
                        if let Ok(val) = serde_json::from_str::<Value>(line) {
                            if val["stage"] == "done" {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            bail!("The VPS update was interrupted. Start the update again to recover.");
        }
    }
}
