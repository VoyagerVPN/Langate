use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use serde_json::Value;
use tokio::sync::watch;

use langate_server::{
    acme::{AcmeManager, IpCertResolver, serve_http01_challenge, serve_https_api, serve_plain_http_api},
    config::{SERVER_REVISION, ServerConfig},
    db::{Networks, system_clock},
    deploy,
    engine::EngineBackend,
    http_api::{ClientApiState, build_client_router},
    stun::serve_udp_stun,
};
#[cfg(unix)]
use langate_server::owner_api::OwnerApiState;

fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("langate_server=info,warn")),
        )
        .with_target(false)
        .init();

    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("version") | Some("--version") | Some("-V") => {
            println!("langate-server {} (revision {})", env!("CARGO_PKG_VERSION"), SERVER_REVISION);
            Ok(())
        }
        Some("serve") | None => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(run_serve()),
        Some("healthcheck") => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run_healthcheck(&args[2..])),
        Some("owner-call") => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run_owner_call(&args[2..])),
        Some("install") => run_install_cmd(&args[2..]),
        Some("upgrade") => run_upgrade_cmd(&args[2..]),
        Some("upgrade-job") => run_upgrade_job_cmd(&args[2..]),
        Some(other) => bail!("Unknown subcommand: {other}"),
    }
}

async fn run_serve() -> anyhow::Result<()> {
    let config = ServerConfig::from_env()?;
    std::fs::create_dir_all(&config.members_dir)?;
    std::fs::create_dir_all(&config.engine_dir)?;

    let engine = build_engine(&config)?;
    let networks = Arc::new(Networks::new(config.db_path(), engine.clone(), system_clock()));

    // Initial EasyTier sync for all persisted rooms before opening client/owner traffic.
    let initial_groups = networks
        .list_groups()
        .await
        .map_err(|e| anyhow!("failed listing persisted groups: {e}"))?;
    engine
        .sync_groups(&initial_groups)
        .await
        .map_err(|e| anyhow!("failed starting embedded EasyTier engine: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut tasks = Vec::new();

    // 1. Secondary UDP STUN responder (for 2-port P2P NAT discovery) when enabled.
    if config.stun_listen_port > 0 {
        let stun_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.stun_listen_port));
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_udp_stun(stun_addr, rx).await {
                tracing::error!(error = %err, "UDP STUN server exited with error");
            }
        }));
    }

    // 2. Local root-only Owner Unix API.
    #[cfg(unix)]
    {
        let owner_state = Arc::new(OwnerApiState {
            networks: networks.clone(),
        });
        let sock_path = config.owner_socket.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = langate_server::owner_api::serve_owner_unix(&sock_path, owner_state, rx).await {
                tracing::error!(error = %err, "owner Unix API exited with error");
            }
        }));
    }

    // 3. Client API (either plain HTTP behind external_tls proxy, OR built-in 6-day ACME ARI HTTPS).
    let client_state = Arc::new(ClientApiState::new(
        networks.clone(),
        config.udp_endpoint.to_string(),
        config.advertised_stun_servers(),
        config.maintenance_flag.clone(),
    ));
    let client_router = build_client_router(client_state);

    if config.external_tls {
        let http_bind = SocketAddr::from((config.bind_ip, config.http_api_port));
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_plain_http_api(http_bind, client_router, rx).await {
                tracing::error!(error = %err, "plain HTTP API exited with error");
            }
        }));
    } else {
        let public_ip = config
            .public_ip
            .ok_or_else(|| anyhow!("UPLINK_PUBLIC_IP is required when UPLINK_EXTERNAL_TLS=false"))?;
        let acme = AcmeManager::new(
            public_ip,
            config.acme_dir(),
            config.legacy_cert_dir.clone(),
            config.acme_directory.clone(),
            config.acme_ca_cert.clone(),
        );

        // Start HTTP-01 challenge listener on port 80 FIRST so initial ACME validation succeeds.
        let http01_bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.acme_http_port));
        let challenges = acme.challenges.clone();
        let rx_http01 = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_http01_challenge(http01_bind, challenges, rx_http01).await {
                tracing::error!(error = %err, "ACME HTTP-01 listener exited with error");
            }
        }));

        // Give HTTP-01 listener a brief moment to bind before ACME order triggers validation.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let (initial_key, initial_meta) = match acme.load_existing_valid() {
            Some(pair) => pair,
            None => {
                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    match acme.obtain_certificate(None).await {
                        Ok(pair) => break pair,
                        Err(err) if attempt < 4 => {
                            let delay = Duration::from_secs(3 * u64::from(attempt));
                            tracing::warn!(
                                attempt,
                                error = %err,
                                "initial ACME IP certificate issuance failed; retrying"
                            );
                            tokio::time::sleep(delay).await;
                        }
                        Err(err) => {
                            return Err(err).context("initial ACME IP certificate issuance failed");
                        }
                    }
                }
            }
        };

        let resolver = Arc::new(IpCertResolver::new(initial_key));
        let slot = resolver.shared_slot();
        let rx_renew = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            acme.run_renewal_loop(initial_meta, slot, rx_renew).await;
        }));

        let https_bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.https_port));
        let rx_https = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_https_api(https_bind, resolver, client_router, rx_https).await {
                tracing::error!(error = %err, "HTTPS client API exited with error");
            }
        }));
    }

    tracing::info!(
        revision = SERVER_REVISION,
        external_tls = config.external_tls,
        udp_endpoint = %config.udp_endpoint,
        stun_servers = ?config.advertised_stun_servers(),
        "langate-server ready"
    );

    wait_shutdown_signal().await;
    tracing::info!("shutdown signal received; stopping langate-server");
    let _ = shutdown_tx.send(true);
    engine.shutdown().await;
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    Ok(())
}

fn build_engine(config: &ServerConfig) -> anyhow::Result<Arc<dyn EngineBackend>> {
    #[cfg(feature = "easytier")]
    {
        if std::env::var("LANGATE_MOCK_ENGINE").ok().as_deref() == Some("1") {
            tracing::warn!("LANGATE_MOCK_ENGINE=1 set; using in-memory MockEngine");
            return Ok(Arc::new(langate_server::engine::MockEngine::new(
                system_clock(),
            )));
        }
        let host_tun = langate_server::engine::embedded::EasyTierBackend::detect_host_tun();
        let backend = langate_server::engine::embedded::EasyTierBackend::new(
            config.engine_dir.clone(),
            config.listen_port,
            host_tun,
        )?;
        Ok(Arc::new(backend))
    }
    #[cfg(not(feature = "easytier"))]
    {
        let _ = config;
        Ok(Arc::new(langate_server::engine::MockEngine::new(
            system_clock(),
        )))
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_healthcheck(args: &[String]) -> anyhow::Result<()> {
    let mut bind = Ipv4Addr::LOCALHOST;
    let mut api_port = 8930u16;
    let mut https_port = 443u16;
    let mut external_tls = false;
    let mut revision: Option<u16> = Some(SERVER_REVISION);
    let mut owner_socket = PathBuf::from("/run/langate-owner.sock");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].parse()?;
                i += 2;
            }
            "--api-port" if i + 1 < args.len() => {
                api_port = args[i + 1].parse()?;
                i += 2;
            }
            "--https-port" if i + 1 < args.len() => {
                https_port = args[i + 1].parse()?;
                i += 2;
            }
            "--external-tls" => {
                external_tls = true;
                i += 1;
            }
            "--revision" if i + 1 < args.len() => {
                revision = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--owner-socket" if i + 1 < args.len() => {
                owner_socket = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => bail!("Unknown healthcheck option: {other}"),
        }
    }

    deploy::check_live_server(
        &owner_socket,
        bind,
        api_port,
        external_tls,
        https_port,
        revision,
        true,
    )
    .await
}

async fn run_owner_call(args: &[String]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let method = args
            .first()
            .ok_or_else(|| anyhow!("Usage: langate-server owner-call <METHOD> <PATH> [JSON]"))?;
        let path = args
            .get(1)
            .ok_or_else(|| anyhow!("Usage: langate-server owner-call <METHOD> <PATH> [JSON]"))?;
        let body: Value = match args.get(2) {
            Some(raw) => serde_json::from_str(raw)?,
            None => serde_json::json!({}),
        };
        let sock = PathBuf::from(
            std::env::var("LANGATE_OWNER_SOCKET")
                .ok()
                .or_else(|| std::env::var("UPLINK_OWNER_SOCKET").ok())
                .unwrap_or_else(|| "/run/langate-owner.sock".to_owned()),
        );
        let (status, reply) =
            langate_server::owner_api::owner_unix_call(&sock, method, path, &body).await?;
        println!("{reply}");
        if status >= 400 {
            bail!("Owner API returned HTTP {status}");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        bail!("owner-call is only supported on Unix")
    }
}

fn run_install_cmd(args: &[String]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let req_raw = args
            .first()
            .ok_or_else(|| anyhow!("Usage: langate-server install <REQUEST_JSON_PATH>"))?;
        let request: Value = serde_json::from_str(&std::fs::read_to_string(req_raw)?)?;
        let exe = std::env::current_exe()?;
        if let Err(err) = deploy::run_install_setup(&exe, &request) {
            println!("{}", serde_json::json!({ "error": err.to_string().chars().take(350).collect::<String>() }));
            std::process::exit(1);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        bail!("install is only supported on Linux")
    }
}

fn run_upgrade_cmd(args: &[String]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let req_raw = args
            .first()
            .ok_or_else(|| anyhow!("Usage: langate-server upgrade <REQUEST_JSON_PATH>"))?;
        let request: Value = serde_json::from_str(&std::fs::read_to_string(req_raw)?)?;
        let exe = std::env::current_exe()?;
        if let Err(err) = deploy::launch_upgrade_detached(&exe, &request) {
            println!("{}", serde_json::json!({ "error": err.to_string().chars().take(350).collect::<String>() }));
            std::process::exit(1);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        bail!("upgrade is only supported on Linux")
    }
}

fn run_upgrade_job_cmd(args: &[String]) -> anyhow::Result<()> {
    let job_dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow!("Usage: langate-server upgrade-job <JOB_DIR>"))?,
    );
    let req: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(job_dir.join("request.json"))?)?;
    let host = req
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("invalid request.json host"))?;
    let version = req
        .get(1)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| anyhow!("invalid request.json version"))?;
    let exe = std::env::current_exe()?;
    let paths = deploy::DeployPaths::default();
    let ops = deploy::RealSystemOps;
    deploy::execute_upgrade(&paths, &ops, &exe, &job_dir, host, version)
}
