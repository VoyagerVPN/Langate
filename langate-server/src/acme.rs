use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow, bail};
use arc_swap::ArcSwap;
use axum::{
    Router,
    body::Body,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, RetryPolicy,
};
use rand::{Rng, rngs::OsRng};
use rustls::{
    ServerConfig as RustlsServerConfig,
    crypto::ring::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

use crate::engine::atomic_write_text;

pub type ChallengeStore = Arc<RwLock<HashMap<String, String>>>;

/// TLS certificate resolver that serves the current IPv4 certificate even when
/// the client connects directly to an IP literal with NO SNI (RFC 6066).
#[derive(Debug)]
pub struct IpCertResolver {
    current: Arc<ArcSwap<CertifiedKey>>,
}

impl IpCertResolver {
    pub fn new(initial: CertifiedKey) -> Self {
        Self {
            current: Arc::new(ArcSwap::from_pointee(initial)),
        }
    }

    pub fn update(&self, next: CertifiedKey) {
        self.current.store(Arc::new(next));
    }

    pub fn shared_slot(&self) -> Arc<ArcSwap<CertifiedKey>> {
        self.current.clone()
    }
}

impl ResolvesServerCert for IpCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

#[derive(Debug, Clone)]
pub struct CertMetadata {
    pub not_before: i64,
    pub not_after: i64,
    pub leaf_der: Vec<u8>,
    pub matches_ip: bool,
}

pub fn load_certified_key_and_meta(
    fullchain_pem: &str,
    privkey_pem: &str,
    expected_ip: Ipv4Addr,
) -> anyhow::Result<(CertifiedKey, CertMetadata)> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(fullchain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .context("failed parsing fullchain PEM")?;
    if certs.is_empty() {
        bail!("fullchain PEM contains no certificates");
    }
    let key = PrivateKeyDer::from_pem_slice(privkey_pem.as_bytes())
        .context("failed parsing private key PEM")?;
    let signing_key = any_supported_type(&key).context("unsupported private key type")?;

    let leaf_der = certs[0].as_ref().to_vec();
    let (_, parsed) =
        X509Certificate::from_der(&leaf_der).context("failed parsing leaf X.509 certificate")?;
    let not_before = parsed.validity().not_before.timestamp();
    let not_after = parsed.validity().not_after.timestamp();

    let mut matches_ip = false;
    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::IPAddress(bytes) = name {
                if bytes.len() == 4 && *bytes == expected_ip.octets() {
                    matches_ip = true;
                    break;
                }
            }
        }
    } else {
        for ext in parsed.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    if let GeneralName::IPAddress(bytes) = name {
                        if bytes.len() == 4 && *bytes == expected_ip.octets() {
                            matches_ip = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    let certified_key = CertifiedKey::new(certs, signing_key);
    Ok((
        certified_key,
        CertMetadata {
            not_before,
            not_after,
            leaf_der,
            matches_ip,
        },
    ))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn cert_needs_renewal_fallback(meta: &CertMetadata, now: i64) -> bool {
    let lifetime = (meta.not_after - meta.not_before).max(60);
    let remaining = meta.not_after - now;
    remaining <= lifetime / 3 || remaining <= 3600
}

fn build_account_builder(ca_cert_path: Option<&Path>) -> anyhow::Result<instant_acme::AccountBuilder> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match ca_cert_path {
        Some(ca_path) => Account::builder_with_root(ca_path)
            .map_err(|e| anyhow!("failed building ACME client with custom CA: {e}")),
        None => Account::builder().map_err(|e| anyhow!("failed building ACME client: {e}")),
    }
}

#[derive(Clone)]
pub struct AcmeManager {
    pub public_ip: Ipv4Addr,
    pub state_dir: PathBuf,
    pub legacy_cert_dir: PathBuf,
    pub directory_url: String,
    pub ca_cert_path: Option<PathBuf>,
    pub challenges: ChallengeStore,
}

impl AcmeManager {
    pub fn new(
        public_ip: Ipv4Addr,
        state_dir: PathBuf,
        legacy_cert_dir: PathBuf,
        directory_url: Option<String>,
        ca_cert_path: Option<PathBuf>,
    ) -> Self {
        Self {
            public_ip,
            state_dir,
            legacy_cert_dir,
            directory_url: directory_url.unwrap_or_else(|| LetsEncrypt::Production.url().to_owned()),
            ca_cert_path,
            challenges: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn account_path(&self) -> PathBuf {
        self.state_dir.join("account.json")
    }

    fn fullchain_path(&self) -> PathBuf {
        self.state_dir.join("fullchain.pem")
    }

    fn privkey_path(&self) -> PathBuf {
        self.state_dir.join("privkey.pem")
    }

    /// Try loading a valid existing certificate from `acme/` or bootstrapping from legacy certbot.
    pub fn load_existing_valid(&self) -> Option<(CertifiedKey, CertMetadata)> {
        if let Some(loaded) = self.try_load_pair(&self.fullchain_path(), &self.privkey_path()) {
            return Some(loaded);
        }
        let legacy_chain = self.legacy_cert_dir.join("fullchain.pem");
        let legacy_key = self.legacy_cert_dir.join("privkey.pem");
        if let Some((ck, meta)) = self.try_load_pair(&legacy_chain, &legacy_key) {
            if let (Ok(chain_txt), Ok(key_txt)) = (
                std::fs::read_to_string(&legacy_chain),
                std::fs::read_to_string(&legacy_key),
            ) {
                let _ = self.persist_cert_pair(&chain_txt, &key_txt);
                tracing::info!(
                    ip = %self.public_ip,
                    "bootstrapped TLS certificate from legacy certbot directory"
                );
            }
            return Some((ck, meta));
        }
        None
    }

    fn try_load_pair(
        &self,
        chain_path: &Path,
        key_path: &Path,
    ) -> Option<(CertifiedKey, CertMetadata)> {
        let chain_pem = std::fs::read_to_string(chain_path).ok()?;
        let key_pem = std::fs::read_to_string(key_path).ok()?;
        let (ck, meta) = load_certified_key_and_meta(&chain_pem, &key_pem, self.public_ip).ok()?;
        let now = now_unix();
        if meta.matches_ip && meta.not_after > now + 300 {
            Some((ck, meta))
        } else {
            None
        }
    }

    fn persist_cert_pair(&self, fullchain_pem: &str, privkey_pem: &str) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.state_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.state_dir, std::fs::Permissions::from_mode(0o700));
        }
        atomic_write_text(&self.privkey_path(), privkey_pem, 0o600)?;
        atomic_write_text(&self.fullchain_path(), fullchain_pem, 0o644)?;
        Ok(())
    }

    async fn load_or_create_account(&self) -> anyhow::Result<Account> {
        if let Ok(raw) = std::fs::read_to_string(self.account_path()) {
            if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&raw) {
                if let Ok(builder) = build_account_builder(self.ca_cert_path.as_deref()) {
                    if let Ok(account) = builder.from_credentials(creds).await {
                        return Ok(account);
                    }
                }
            }
        }

        let (account, credentials) = build_account_builder(self.ca_cert_path.as_deref())?
            .create(
                &NewAccount {
                    contact: &[],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory_url.clone(),
                None,
            )
            .await
            .context("ACME account creation failed")?;

        std::fs::create_dir_all(&self.state_dir)?;
        let serialized = serde_json::to_string_pretty(&credentials)?;
        atomic_write_text(&self.account_path(), &serialized, 0o600)?;
        Ok(account)
    }

    pub async fn obtain_certificate(
        &self,
        replaces_leaf_der: Option<&[u8]>,
    ) -> anyhow::Result<(CertifiedKey, CertMetadata)> {
        let account = self.load_or_create_account().await?;
        let identifiers = [Identifier::Ip(IpAddr::V4(self.public_ip))];

        let replaces_id = replaces_leaf_der.and_then(|der| {
            let cert_der = CertificateDer::from(der);
            instant_acme::CertificateIdentifier::try_from(&cert_der)
                .ok()
                .map(|id| id.into_owned())
        });

        let mut new_order = NewOrder::new(&identifiers).profile("shortlived");
        if let Some(ref cid) = replaces_id {
            new_order = new_order.replaces(cid.clone());
        }

        let mut order = match account.new_order(&new_order).await {
            Ok(order) => order,
            Err(err) if replaces_id.is_some() => {
                // Retry without replaces if the previous cert came from another CA/account.
                tracing::warn!(error = %err, "ACME order with ARI replaces failed; retrying fresh shortlived order");
                let retry_order = NewOrder::new(&identifiers).profile("shortlived");
                account.new_order(&retry_order).await?
            }
            Err(err) => return Err(err.into()),
        };

        let mut tokens_to_clear = Vec::new();
        let auth_result: anyhow::Result<()> = async {
            let mut authorizations = order.authorizations();
            while let Some(authz_res) = authorizations.next().await {
                let mut authz = authz_res?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => bail!("unexpected ACME authorization status: {other:?}"),
                }
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| anyhow!("ACME server did not offer HTTP-01 challenge"))?;
                let token = challenge.token.clone();
                let key_auth = challenge.key_authorization().as_str().to_owned();
                self.challenges
                    .write()
                    .unwrap()
                    .insert(token.clone(), key_auth);
                tokens_to_clear.push(token);
                challenge.set_ready().await?;
            }
            Ok(())
        }
        .await;

        let poll_and_finalize: anyhow::Result<(String, String)> = async {
            auth_result?;
            let status = order.poll_ready(&RetryPolicy::default()).await?;
            if status != instant_acme::OrderStatus::Ready {
                bail!("ACME order did not become Ready: {status:?}");
            }
            let privkey_pem = order.finalize().await?;
            let fullchain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
            Ok((fullchain_pem, privkey_pem))
        }
        .await;

        {
            let mut guard = self.challenges.write().unwrap();
            for token in tokens_to_clear {
                guard.remove(&token);
            }
        }

        let (fullchain_pem, privkey_pem) = poll_and_finalize?;
        let (certified_key, meta) =
            load_certified_key_and_meta(&fullchain_pem, &privkey_pem, self.public_ip)?;
        if !meta.matches_ip {
            bail!("issued certificate SAN does not match {}", self.public_ip);
        }
        self.persist_cert_pair(&fullchain_pem, &privkey_pem)?;
        tracing::info!(
            ip = %self.public_ip,
            not_after = meta.not_after,
            "issued and saved 6-day ACME IP certificate"
        );
        Ok((certified_key, meta))
    }

    async fn next_renewal_delay(&self, meta: &CertMetadata) -> Duration {
        let now = now_unix();
        if let Ok(account) = self.load_or_create_account().await {
            let cert_der = CertificateDer::from(meta.leaf_der.as_slice());
            if let Ok(cert_id) = instant_acme::CertificateIdentifier::try_from(&cert_der) {
                if let Ok((renewal_info, retry_after)) = account.renewal_info(&cert_id).await {
                    let start = renewal_info.suggested_window.start.unix_timestamp();
                    let end = renewal_info.suggested_window.end.unix_timestamp();
                    if now >= start {
                        return Duration::from_secs(0);
                    }
                    let span = (end - start).max(1);
                    let offset = OsRng.gen_range(0..span);
                    let target = start + offset;
                    let wait_secs = (target - now).max(60) as u64;
                    let poll_cap = retry_after.as_secs().clamp(300, 6 * 3600);
                    return Duration::from_secs(wait_secs.min(poll_cap));
                }
            }
        }
        if cert_needs_renewal_fallback(meta, now) {
            Duration::from_secs(0)
        } else {
            let lifetime = (meta.not_after - meta.not_before).max(60);
            let target = meta.not_after - (lifetime / 3).max(3600);
            let wait = (target - now).max(60) as u64;
            Duration::from_secs(wait.min(6 * 3600))
        }
    }

    pub async fn run_renewal_loop(
        self,
        initial_meta: CertMetadata,
        slot: Arc<ArcSwap<CertifiedKey>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut current_meta = initial_meta;
        loop {
            let wait = self.next_renewal_delay(&current_meta).await;
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
            if *shutdown.borrow() {
                return;
            }
            // Re-check whether ARI or fallback says it's actually time to renew (vs periodic poll wakeup).
            let should_renew = {
                let now = now_unix();
                if cert_needs_renewal_fallback(&current_meta, now) {
                    true
                } else {
                    self.next_renewal_delay(&current_meta).await.is_zero()
                }
            };
            if !should_renew {
                continue;
            }
            match self
                .obtain_certificate(Some(&current_meta.leaf_der))
                .await
            {
                Ok((new_key, new_meta)) => {
                    slot.store(Arc::new(new_key));
                    current_meta = new_meta;
                    tracing::info!(ip = %self.public_ip, "hot-reloaded renewed TLS certificate");
                }
                Err(err) => {
                    tracing::warn!(ip = %self.public_ip, error = %err, "ACME renewal attempt failed; will retry");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Serve ONLY `GET /.well-known/acme-challenge/<token>` on HTTP port (default 80).
pub async fn serve_http01_challenge(
    bind: SocketAddr,
    challenges: ChallengeStore,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    async fn handle_challenge(
        State(store): State<ChallengeStore>,
        AxumPath(token): AxumPath<String>,
    ) -> impl IntoResponse {
        if let Some(value) = store.read().unwrap().get(&token).cloned() {
            (StatusCode::OK, value).into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    }

    let app = Router::new()
        .route("/.well-known/acme-challenge/{token}", get(handle_challenge))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .with_state(challenges);

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed binding ACME HTTP-01 listener on {bind}"))?;
    tracing::info!(addr = %listener.local_addr()?, "ACME HTTP-01 challenge listener ready");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}

/// Serve the Axum client API over HTTPS using `IpCertResolver` (handles No-SNI IP connections).
pub async fn serve_https_api(
    bind: SocketAddr,
    resolver: Arc<IpCertResolver>,
    app: Router,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed binding HTTPS listener on {bind}"))?;
    tracing::info!(addr = %listener.local_addr()?, "HTTPS client API listener ready");

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp, _)) = accepted else {
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let service = app.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let hyper_service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let svc = service.clone();
                        async move { svc.oneshot(req.map(Body::new)).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, hyper_service)
                        .await;
                });
            }
        }
    }
    Ok(())
}

/// Serve plain HTTP client API (used for `external_tls = true` proxy mode AND local healthcheck loopback).
pub async fn serve_plain_http_api(
    bind: SocketAddr,
    app: Router,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed binding plain HTTP API listener on {bind}"))?;
    tracing::info!(addr = %listener.local_addr()?, "HTTP client API listener ready");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}
