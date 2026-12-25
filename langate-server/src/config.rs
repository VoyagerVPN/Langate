use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
};

pub const SERVER_REVISION: u16 = 9;

fn env_var(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(legacy).ok())
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_ip: Ipv4Addr,
    pub http_api_port: u16,
    pub public_ip: Option<Ipv4Addr>,
    pub udp_endpoint: SocketAddrV4,
    pub listen_port: u16,
    pub stun_listen_port: u16,
    pub stun_endpoint: Option<SocketAddrV4>,
    pub external_tls: bool,
    pub acme_http_port: u16,
    pub https_port: u16,
    pub acme_directory: Option<String>,
    pub acme_ca_cert: Option<PathBuf>,
    pub app_dir: PathBuf,
    pub members_dir: PathBuf,
    pub engine_dir: PathBuf,
    pub owner_socket: PathBuf,
    pub maintenance_flag: PathBuf,
    pub legacy_cert_dir: PathBuf,
}

impl ServerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let bind_ip: Ipv4Addr = env_var("LANGATE_BIND", "UPLINK_BIND")
            .unwrap_or_else(|| "127.0.0.1".to_owned())
            .trim()
            .parse()?;
        let http_api_port: u16 = env_var("LANGATE_API_PORT", "UPLINK_API_PORT")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(8930);
        let udp_endpoint: SocketAddrV4 = env_var("LANGATE_UDP_ENDPOINT", "UPLINK_UDP_ENDPOINT")
            .ok_or_else(|| anyhow::anyhow!("LANGATE_UDP_ENDPOINT is required"))?
            .trim()
            .parse()?;
        let listen_port: u16 = env_var("LANGATE_LISTEN_PORT", "UPLINK_LISTEN_PORT")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(9993);
        if listen_port == 0 {
            anyhow::bail!("LANGATE_LISTEN_PORT must be 1..=65535");
        }
        let external_tls = match env_var("LANGATE_EXTERNAL_TLS", "UPLINK_EXTERNAL_TLS") {
            Some(val) => matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            None => bind_ip != Ipv4Addr::LOCALHOST,
        };
        let public_ip = match env_var("LANGATE_PUBLIC_IP", "UPLINK_PUBLIC_IP") {
            Some(val) if !val.trim().is_empty() => Some(val.trim().parse::<Ipv4Addr>()?),
            _ => (!external_tls).then_some(*udp_endpoint.ip()),
        };

        let stun_listen_port: u16 = match env_var("LANGATE_STUN_LISTEN_PORT", "UPLINK_STUN_LISTEN_PORT") {
            Some(val) if !val.trim().is_empty() => val.trim().parse()?,
            _ => {
                if external_tls {
                    0
                } else if listen_port == 9994 {
                    9993
                } else {
                    9994
                }
            }
        };
        let stun_endpoint: Option<SocketAddrV4> = match env_var("LANGATE_STUN_ENDPOINT", "UPLINK_STUN_ENDPOINT") {
            Some(val) if !val.trim().is_empty() => Some(val.trim().parse()?),
            _ => {
                if stun_listen_port > 0 && !external_tls {
                    Some(SocketAddrV4::new(*udp_endpoint.ip(), stun_listen_port))
                } else {
                    None
                }
            }
        };

        let acme_http_port: u16 = std::env::var("LANGATE_ACME_HTTP_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(80);
        let https_port: u16 = std::env::var("LANGATE_HTTPS_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(443);
        let acme_directory = std::env::var("LANGATE_ACME_DIRECTORY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let acme_ca_cert = std::env::var("LANGATE_ACME_CA_CERT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        let app_dir = PathBuf::from(
            env_var("LANGATE_APP_DIR", "UPLINK_APP_DIR")
                .unwrap_or_else(|| "/opt/langate".to_owned()),
        );
        let members_dir = PathBuf::from(
            env_var("LANGATE_MEMBERS_DIR", "UPLINK_MEMBERS_DIR")
                .unwrap_or_else(|| "/var/lib/langate-members".to_owned()),
        );
        let engine_dir = PathBuf::from(
            env_var("LANGATE_ENGINE_DIR", "UPLINK_ENGINE_DIR")
                .unwrap_or_else(|| "/var/lib/langate-engine".to_owned()),
        );
        let owner_socket = PathBuf::from(
            env_var("LANGATE_OWNER_SOCKET", "UPLINK_OWNER_SOCKET")
                .unwrap_or_else(|| "/run/langate-owner.sock".to_owned()),
        );
        let maintenance_flag = env_var("LANGATE_MAINTENANCE_FLAG", "UPLINK_MAINTENANCE_FLAG")
            .map(PathBuf::from)
            .unwrap_or_else(|| app_dir.join(".update-in-progress"));
        let legacy_cert_dir = PathBuf::from(
            env_var("LANGATE_LEGACY_CERT_DIR", "UPLINK_LEGACY_CERT_DIR")
                .unwrap_or_else(|| "/etc/letsencrypt/live/uplink-public".to_owned()),
        );

        Ok(Self {
            bind_ip,
            http_api_port,
            public_ip,
            udp_endpoint,
            listen_port,
            stun_listen_port,
            stun_endpoint,
            external_tls,
            acme_http_port,
            https_port,
            acme_directory,
            acme_ca_cert,
            app_dir,
            members_dir,
            engine_dir,
            owner_socket,
            maintenance_flag,
            legacy_cert_dir,
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.members_dir.join("networks.db")
    }

    pub fn acme_dir(&self) -> PathBuf {
        self.engine_dir.join("acme")
    }

    pub fn advertised_stun_servers(&self) -> Vec<String> {
        match self.stun_endpoint {
            Some(secondary) if secondary != self.udp_endpoint => {
                vec![self.udp_endpoint.to_string(), secondary.to_string()]
            }
            _ => Vec::new(),
        }
    }
}
