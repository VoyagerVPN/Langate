use std::{
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    path::Path,
    sync::Mutex,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::{RngCore, rngs::OsRng};

use crate::{db::is_hex, error::ApiError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCredential {
    pub secret: String,
    pub expires_at: i64,
}

#[async_trait]
pub trait EngineBackend: Send + Sync {
    async fn sync_groups(&self, groups: &[(String, u32)]) -> Result<(), ApiError>;
    async fn active_groups(&self) -> Vec<String>;
    async fn issue(&self, network: &str, node: &str) -> Result<IssuedCredential, ApiError>;
    async fn revoke(&self, network: &str, node: &str) -> Result<(), ApiError>;
    async fn shutdown(&self) {}
}

/// Pure in-memory engine mock used for unit & integration tests without TUN/EasyTier.
pub struct MockEngine {
    pub active: Mutex<HashMap<(String, String), IssuedCredential>>,
    pub groups: Mutex<BTreeMap<String, u32>>,
    pub ttl_secs: i64,
    pub clock: crate::db::Clock,
}

impl MockEngine {
    pub fn new(clock: crate::db::Clock) -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            groups: Mutex::new(BTreeMap::new()),
            ttl_secs: 30 * 86400,
            clock,
        }
    }

    pub fn active_keys(&self) -> Vec<(String, String)> {
        self.active.lock().unwrap().keys().cloned().collect()
    }
}

#[async_trait]
impl EngineBackend for MockEngine {
    async fn sync_groups(&self, groups: &[(String, u32)]) -> Result<(), ApiError> {
        let mut map = self.groups.lock().unwrap();
        map.clear();
        for (id, subnet) in groups {
            map.insert(id.clone(), *subnet);
        }
        Ok(())
    }

    async fn active_groups(&self) -> Vec<String> {
        self.groups.lock().unwrap().keys().cloned().collect()
    }

    async fn issue(&self, network: &str, node: &str) -> Result<IssuedCredential, ApiError> {
        if !is_hex(network, 32) || !is_hex(node, 10) {
            return Err(ApiError::bad_request("Invalid identifier"));
        }
        let now = (self.clock)();
        let mut active = self.active.lock().unwrap();
        let key = (network.to_owned(), node.to_owned());
        if let Some(existing) = active.get(&key) {
            if existing.expires_at > now {
                return Ok(existing.clone());
            }
        }
        let mut secret_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut secret_bytes);
        let cred = IssuedCredential {
            secret: BASE64.encode(secret_bytes),
            expires_at: now + self.ttl_secs,
        };
        active.insert(key, cred.clone());
        Ok(cred)
    }

    async fn revoke(&self, network: &str, node: &str) -> Result<(), ApiError> {
        if !is_hex(network, 32) || !is_hex(node, 10) {
            return Err(ApiError::bad_request("Invalid identifier"));
        }
        self.active
            .lock()
            .unwrap()
            .remove(&(network.to_owned(), node.to_owned()));
        Ok(())
    }
}

pub fn atomic_write_text(path: &Path, text: &str, mode: u32) -> std::io::Result<bool> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == text {
            return Ok(false);
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent dir"))?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(true)
}

pub fn ensure_secret(path: &Path) -> anyhow::Result<String> {
    if !path.exists() {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let hex_secret = hex::encode(raw);
        atomic_write_text(path, &hex_secret, 0o600)?;
    }
    let raw = std::fs::read_to_string(path)?;
    let value = raw.trim().to_owned();
    if !is_hex(&value, 64) {
        anyhow::bail!("Invalid saved Langate network secret at {}", path.display());
    }
    Ok(value)
}

pub fn render_group_toml(
    state_dir: &Path,
    group: &str,
    subnet: u32,
    listen_port: u16,
    secret: &str,
    host_tun: bool,
) -> anyhow::Result<String> {
    if !is_hex(group, 32) {
        anyhow::bail!("Invalid network identifier");
    }
    if listen_port == 0 {
        anyhow::bail!("Invalid UDP port");
    }
    let instance_id = uuid::Uuid::parse_str(group)?;
    let address = Ipv4Addr::from(subnet + 1);
    let dev_name = format!("lg{}", &group[..12]);
    let state_posix = state_dir.to_string_lossy().replace('\\', "/");
    let no_tun = if host_tun { "false" } else { "true" };
    Ok(format!(
        r#"instance_name = "{group}"
instance_id = "{instance_id}"
ipv4 = "{address}/24"
dhcp = false
listeners = []
stun_servers = []
routes = []
credential_file = "{state_posix}/{group}.credentials"
[[peer]]
uri = "udp://127.0.0.1:{listen_port}"
[network_identity]
network_name = "{group}"
network_secret = "{secret}"
[secure_mode]
enabled = true
[flags]
dev_name = "{dev_name}"
no_tun = {no_tun}
private_mode = true
enable_ipv6 = false
disable_upnp = true
disable_p2p = true
bind_device = false
"#
    ))
}

pub fn render_ingress_toml(
    relay_secret: &str,
    listen_port: u16,
    group_names: &[String],
) -> anyhow::Result<String> {
    if !is_hex(relay_secret, 64) {
        anyhow::bail!("Invalid relay secret");
    }
    if listen_port == 0 {
        anyhow::bail!("Invalid UDP port");
    }
    let instance_id = uuid::Uuid::parse_str(&relay_secret[..32])?;
    let whitelist = group_names.join(" ");
    let net_name = format!("ingress-{}", &relay_secret[..16]);
    Ok(format!(
        r#"instance_name = "ingress"
instance_id = "{instance_id}"
listeners = ["udp://0.0.0.0:{listen_port}"]
stun_servers = []
[network_identity]
network_name = "{net_name}"
network_secret = "{relay_secret}"
[secure_mode]
enabled = true
[flags]
no_tun = true
enable_ipv6 = false
disable_upnp = true
relay_network_whitelist = "{whitelist}"
relay_all_peer_rpc = false
"#
    ))
}

#[cfg(feature = "easytier")]
pub mod embedded {
    use std::{
        collections::BTreeMap,
        path::PathBuf,
        sync::Arc,
        time::Duration,
    };

    use async_trait::async_trait;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use easytier::instance::factory::{NativeInstanceManager, native_instance_manager_with_runtime};
    use easytier_core::{
        config::{
            peers::HostRoutingPolicy,
            runtime::CoreInstanceRuntimeConfig,
            toml::TomlConfig,
        },
        instance::{
            CoreConnectivityMode, CoreInstanceConfig, CoreInstanceHostConfig,
            manager::ConfigFileControl,
        },
        peers::credential_manager::CredentialCreateOptions,
    };
    use tokio::sync::Mutex as AsyncMutex;
    use uuid::Uuid;

    use super::{
        EngineBackend, IssuedCredential, atomic_write_text, ensure_secret, render_group_toml,
        render_ingress_toml,
    };
    use crate::{db::is_hex, error::ApiError};

    const CREDENTIAL_TTL_SECS: u64 = 2_592_000; // 30 days

    struct EngineState {
        ingress_id: Option<Uuid>,
        relay_secret: Option<String>,
        groups: BTreeMap<String, (Uuid, u32)>,
        last_whitelist: Vec<String>,
    }

    pub struct EasyTierBackend {
        state_dir: PathBuf,
        listen_port: u16,
        host_tun: bool,
        manager: Arc<NativeInstanceManager>,
        inner: AsyncMutex<EngineState>,
    }

    impl EasyTierBackend {
        pub fn new(state_dir: PathBuf, listen_port: u16, host_tun: bool) -> anyhow::Result<Self> {
            std::fs::create_dir_all(state_dir.join("networks"))?;
            let handle = tokio::runtime::Handle::current();
            let manager = Arc::new(native_instance_manager_with_runtime(handle));
            Ok(Self {
                state_dir,
                listen_port,
                host_tun,
                manager,
                inner: AsyncMutex::new(EngineState {
                    ingress_id: None,
                    relay_secret: None,
                    groups: BTreeMap::new(),
                    last_whitelist: Vec::new(),
                }),
            })
        }

        pub fn detect_host_tun() -> bool {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                std::fs::metadata("/dev/net/tun")
                    .map(|m| m.file_type().is_char_device())
                    .unwrap_or(false)
            }
            #[cfg(not(unix))]
            {
                false
            }
        }

        fn server_host_config() -> CoreInstanceHostConfig {
            CoreInstanceHostConfig {
                hostname_fallback: std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()),
                host_routing: HostRoutingPolicy {
                    local_exit_node_fallback: false,
                },
                force_exit_node: false,
                allow_interface_bind: true,
                smoltcp_available: true,
                requires_smoltcp: false,
                icmp_failure_is_fatal: true,
                public_ipv6_provider_supported: false,
                gateway_enabled: false,
                proxy_enabled: true,
                vpn_portal_enabled: false,
                magic_dns_enabled: false,
                kcp_enabled: false,
                quic_enabled: false,
                udp_broadcast_enabled: false,
                upnp_enabled: false,
                tcp_hole_punching_enabled: false,
                ignore_unsupported_config: false,
                connectivity: CoreConnectivityMode::Full,
                easytier_version: easytier::VERSION.to_owned(),
                endpoint_protocols: vec!["tcp".to_owned(), "udp".to_owned()],
            }
        }

        async fn wait_instance_ready(&self, id: Uuid, label: &str) -> Result<(), ApiError> {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(inst) = self.manager.instance(id) {
                    if inst.is_ready() {
                        return Ok(());
                    }
                    if let Some(err) = inst.latest_error() {
                        if !err.trim().is_empty() {
                            tracing::error!(instance = label, error = %err, "EasyTier instance error");
                            return Err(ApiError::unavailable("Network engine unavailable"));
                        }
                    }
                } else {
                    return Err(ApiError::unavailable("Network engine unavailable"));
                }
                if tokio::time::Instant::now() >= deadline {
                    tracing::error!(instance = label, "timed out waiting for EasyTier instance");
                    return Err(ApiError::unavailable("Network engine unavailable"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        fn write_network_file(&self, filename: &str, contents: &str) -> Result<(), ApiError> {
            let path = self.state_dir.join("networks").join(filename);
            atomic_write_text(&path, contents, 0o600).map_err(|err| {
                tracing::error!(path = %path.display(), error = %err, "failed writing EasyTier config");
                ApiError::unavailable("Network engine unavailable")
            })?;
            Ok(())
        }
    }

    #[async_trait]
    impl EngineBackend for EasyTierBackend {
        async fn sync_groups(&self, groups: &[(String, u32)]) -> Result<(), ApiError> {
            let mut state = self.inner.lock().await;
            let desired: BTreeMap<String, u32> = groups.iter().cloned().collect();
            let whitelist: Vec<String> = desired.keys().cloned().collect();

            // 1. Ensure ingress is started once, or hot-update its relay_network_whitelist without restart.
            let relay_secret = match &state.relay_secret {
                Some(sec) => sec.clone(),
                None => {
                    let sec = ensure_secret(&self.state_dir.join("relay.secret")).map_err(|e| {
                        tracing::error!(error = %e, "failed reading/creating relay.secret");
                        ApiError::unavailable("Network engine unavailable")
                    })?;
                    state.relay_secret = Some(sec.clone());
                    sec
                }
            };
            let ingress_toml_str =
                render_ingress_toml(&relay_secret, self.listen_port, &whitelist).map_err(|e| {
                    tracing::error!(error = %e, "failed rendering ingress.toml");
                    ApiError::unavailable("Network engine unavailable")
                })?;
            self.write_network_file("ingress.toml", &ingress_toml_str)?;
            let ingress_toml = TomlConfig::new_from_str(&ingress_toml_str).map_err(|e| {
                tracing::error!(error = %e, "failed parsing ingress.toml");
                ApiError::unavailable("Network engine unavailable")
            })?;

            match state.ingress_id {
                None => {
                    let id = self
                        .manager
                        .run_network_instance(ingress_toml, ConfigFileControl::STATIC_CONFIG)
                        .map_err(|e| {
                            tracing::error!(error = %e, "failed starting EasyTier ingress");
                            ApiError::unavailable("Network engine unavailable")
                        })?;
                    self.wait_instance_ready(id, "ingress").await?;
                    state.ingress_id = Some(id);
                    state.last_whitelist = whitelist.clone();
                    tracing::info!(
                        port = self.listen_port,
                        groups = whitelist.len(),
                        "EasyTier ingress started"
                    );
                }
                Some(ingress_id) => {
                    if state.last_whitelist != whitelist {
                        let Some(ingress) = self.manager.instance(ingress_id) else {
                            return Err(ApiError::unavailable("Network engine unavailable"));
                        };
                        let host = Self::server_host_config();
                        let normalized =
                            CoreInstanceConfig::from_toml_with_host(&ingress_toml, &host)
                                .map_err(|e| {
                                    tracing::error!(error = %e, "failed normalizing ingress runtime config");
                                    ApiError::unavailable("Network engine unavailable")
                                })?;
                        let runtime = CoreInstanceRuntimeConfig {
                            services: normalized.connectivity.runtime,
                            peer: Arc::new(normalized.peer.snapshot),
                        };
                        ingress.update_runtime_config(runtime).await.map_err(|e| {
                            tracing::error!(error = %e, "failed hot-updating ingress relay whitelist");
                            ApiError::unavailable("Network engine unavailable")
                        })?;
                        state.last_whitelist = whitelist.clone();
                        tracing::info!(
                            groups = whitelist.len(),
                            "hot-updated EasyTier ingress relay_network_whitelist without restart"
                        );
                    }
                }
            }

            // 2. Stop removed groups.
            let removed_keys: Vec<String> = state
                .groups
                .keys()
                .filter(|k| !desired.contains_key(*k))
                .cloned()
                .collect();
            let mut removed_uuids = Vec::new();
            for key in removed_keys {
                if let Some((uuid, _)) = state.groups.remove(&key) {
                    removed_uuids.push(uuid);
                }
            }
            if !removed_uuids.is_empty() {
                let _ = self.manager.delete_network_instances(removed_uuids).await;
            }

            // 3. Start newly added groups without touching running groups.
            for (group, subnet) in desired {
                if let Some(&(existing_uuid, existing_subnet)) = state.groups.get(&group) {
                    if existing_subnet == subnet && self.manager.instance(existing_uuid).is_some() {
                        continue;
                    }
                }
                let secret = ensure_secret(&self.state_dir.join(format!("{group}.secret")))
                    .map_err(|e| {
                        tracing::error!(group = %group, error = %e, "failed loading group secret");
                        ApiError::unavailable("Network engine unavailable")
                    })?;
                let group_toml_str = render_group_toml(
                    &self.state_dir,
                    &group,
                    subnet,
                    self.listen_port,
                    &secret,
                    self.host_tun,
                )
                .map_err(|e| {
                    tracing::error!(group = %group, error = %e, "failed rendering group toml");
                    ApiError::unavailable("Network engine unavailable")
                })?;
                self.write_network_file(&format!("{group}.toml"), &group_toml_str)?;
                let group_toml = TomlConfig::new_from_str(&group_toml_str).map_err(|e| {
                    tracing::error!(group = %group, error = %e, "failed parsing group toml");
                    ApiError::unavailable("Network engine unavailable")
                })?;
                let id = self
                    .manager
                    .run_network_instance(group_toml, ConfigFileControl::STATIC_CONFIG)
                    .map_err(|e| {
                        tracing::error!(group = %group, error = %e, "failed starting group instance");
                        ApiError::unavailable("Network engine unavailable")
                    })?;
                self.wait_instance_ready(id, &group).await?;
                state.groups.insert(group.clone(), (id, subnet));
                tracing::info!(group = %group, host_tun = self.host_tun, "EasyTier group instance running");
            }

            Ok(())
        }

        async fn active_groups(&self) -> Vec<String> {
            let state = self.inner.lock().await;
            state
                .groups
                .iter()
                .filter_map(|(group, (uuid, _))| {
                    self.manager
                        .instance(*uuid)
                        .filter(|inst| inst.is_ready())
                        .map(|_| group.clone())
                })
                .collect()
        }

        async fn issue(&self, network: &str, node: &str) -> Result<IssuedCredential, ApiError> {
            if !is_hex(network, 32) || !is_hex(node, 10) {
                return Err(ApiError::bad_request("Invalid identifier"));
            }
            let uuid = {
                let state = self.inner.lock().await;
                state.groups.get(network).map(|(id, _)| *id)
            }
            .ok_or_else(|| ApiError::unavailable("Network engine unavailable"))?;

            let instance = self
                .manager
                .instance(uuid)
                .ok_or_else(|| ApiError::unavailable("Network engine unavailable"))?;
            let generated = instance
                .generate_credential(CredentialCreateOptions {
                    groups: Vec::new(),
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    ttl: Duration::from_secs(CREDENTIAL_TTL_SECS),
                    credential_id: Some(node.to_owned()),
                    reusable: false,
                })
                .map_err(|e| {
                    tracing::error!(network = %network, error = %e, "credential generation failed");
                    ApiError::unavailable("Network engine unavailable")
                })?;

            if generated.credential_id != node
                || BASE64
                    .decode(&generated.secret)
                    .map(|b| b.len() != 32)
                    .unwrap_or(true)
                || generated.expiry_unix <= 0
            {
                return Err(ApiError::unavailable("Invalid network engine response"));
            }

            Ok(IssuedCredential {
                secret: generated.secret,
                expires_at: generated.expiry_unix,
            })
        }

        async fn revoke(&self, network: &str, node: &str) -> Result<(), ApiError> {
            if !is_hex(network, 32) || !is_hex(node, 10) {
                return Err(ApiError::bad_request("Invalid identifier"));
            }
            let uuid = {
                let state = self.inner.lock().await;
                state.groups.get(network).map(|(id, _)| *id)
            }
            .ok_or_else(|| ApiError::unavailable("Network engine unavailable"))?;

            let instance = self
                .manager
                .instance(uuid)
                .ok_or_else(|| ApiError::unavailable("Network engine unavailable"))?;
            instance.revoke_credential(node).map_err(|e| {
                tracing::error!(network = %network, error = %e, "credential revocation failed");
                ApiError::unavailable("Network engine unavailable")
            })?;
            Ok(())
        }

        async fn shutdown(&self) {
            let ids = self.manager.instance_ids();
            let _ = self.manager.delete_network_instances(ids).await;
        }
    }
}
