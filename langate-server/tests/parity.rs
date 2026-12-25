use std::{
    collections::HashMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::{Compression, write::ZlibEncoder};
use rusqlite::Connection;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use tower::ServiceExt;

use langate_server::{
    acme::{IpCertResolver, load_certified_key_and_meta, serve_https_api},
    config::SERVER_REVISION,
    db::{Clock, Networks, password_hash, validate_ssh_grant},
    deploy::{DeployPaths, LEGACY_SERVICES, LEGACY_SOURCES, SetupMarker, SystemOps, execute_upgrade},
    engine::{EngineBackend, IssuedCredential, MockEngine, render_group_toml, render_ingress_toml},
    error::ApiError,
    http_api::{ClientApiState, MemoryLogSink, build_client_router, route_client},
    owner_api::route_owner,
};

fn fake_clock(initial: i64) -> (Arc<AtomicI64>, Clock) {
    let val = Arc::new(AtomicI64::new(initial));
    let clone = val.clone();
    (val, Arc::new(move || clone.load(Ordering::SeqCst)))
}

fn ssh_identity(byte: u8) -> String {
    let mut wire = Vec::with_capacity(51);
    wire.extend_from_slice(b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
    wire.extend_from_slice(&[byte; 32]);
    format!("ssh-ed25519 {}", BASE64.encode(wire))
}

#[tokio::test]
async fn crossed_ssh_requests_are_approved_and_closed_independently() {
    let tmp = tempfile::tempdir().unwrap();
    let (now, clock) = fake_clock(1000);
    let engine = Arc::new(MockEngine::new(clock.clone()));
    let api = Arc::new(Networks::new(tmp.path().join("networks.db"), engine, clock));
    let state = ClientApiState::new(
        api.clone(),
        "127.0.0.1:9993".into(),
        vec!["127.0.0.1:9993".into(), "127.0.0.1:9994".into()],
        tmp.path().join(".update-in-progress"),
    );

    let group = "ab".repeat(16);
    let alice = "1".repeat(64);
    let bob = "2".repeat(64);
    api.create_group(&group, Some("Test")).await.unwrap();
    let source = api
        .redeem(Some(&api.issue(&group).await.unwrap()), Some(&alice), Some("Alice"))
        .await
        .unwrap();
    let target = api
        .redeem(Some(&api.issue(&group).await.unwrap()), Some(&bob), Some("Bob"))
        .await
        .unwrap();

    let a = route_client(
        &state,
        &Method::POST,
        "/v1/ssh/request",
        &json!({ "session": alice, "recipient": target["node"], "public_key": ssh_identity(1) }),
    )
    .await
    .unwrap()
    .1;
    let b = route_client(
        &state,
        &Method::POST,
        "/v1/ssh/request",
        &json!({ "session": bob, "recipient": source["node"], "public_key": ssh_identity(2) }),
    )
    .await
    .unwrap()
    .1;
    assert_ne!(a["id"], b["id"]);

    let grant = json!({
        "login": "bob",
        "port": 54321,
        "host_key": ssh_identity(3),
        "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA",
        "seconds": 900,
    });
    let wrong = route_client(
        &state,
        &Method::POST,
        "/v1/ssh/respond",
        &json!({ "session": alice, "id": a["id"], "decision": "approve", "grant": grant }),
    )
    .await
    .unwrap_err();
    assert_eq!(wrong.status, StatusCode::NOT_FOUND);

    let approved = route_client(
        &state,
        &Method::POST,
        "/v1/ssh/respond",
        &json!({ "session": bob, "id": a["id"], "decision": "approve", "grant": grant }),
    )
    .await
    .unwrap()
    .1;
    assert_eq!(approved["state"], "granted");
    assert_eq!(approved["grant"]["expires_at"], 1900);
    // Idempotent repeat approve returns exact same summary
    let repeat = route_client(
        &state,
        &Method::POST,
        "/v1/ssh/respond",
        &json!({ "session": bob, "id": a["id"], "decision": "approve", "grant": grant }),
    )
    .await
    .unwrap()
    .1;
    assert_eq!(repeat, approved);

    route_client(
        &state,
        &Method::POST,
        "/v1/ssh/respond",
        &json!({ "session": bob, "id": b["id"], "decision": "cancel" }),
    )
    .await
    .unwrap();

    let snap = route_client(
        &state,
        &Method::POST,
        "/v1/sync",
        &json!({ "session": alice, "nick": "Alice", "ssh_requests": true }),
    )
    .await
    .unwrap()
    .1;
    assert_eq!(snap["server_revision"], SERVER_REVISION);
    assert_eq!(snap["stun_servers"], json!(["127.0.0.1:9993", "127.0.0.1:9994"]));
    let states: HashMap<_, _> = snap["ssh_requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r["state"].as_str().unwrap()))
        .collect();
    assert_eq!(states[a["id"].as_str().unwrap()], "granted");
    assert_eq!(states[b["id"].as_str().unwrap()], "cancelled");

    now.store(1900, Ordering::SeqCst);
    let snap2 = route_client(
        &state,
        &Method::POST,
        "/v1/sync",
        &json!({ "session": alice, "nick": "Alice", "ssh_requests": true }),
    )
    .await
    .unwrap()
    .1;
    let states2: HashMap<_, _> = snap2["ssh_requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r["state"].as_str().unwrap()))
        .collect();
    assert_eq!(states2[a["id"].as_str().unwrap()], "expired");
    assert_eq!(states2[b["id"].as_str().unwrap()], "cancelled");
    let hist_a: Vec<&str> = snap2["ssh_history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["id"] == a["id"])
        .map(|e| e["state"].as_str().unwrap())
        .collect();
    assert_eq!(hist_a, vec!["expired", "granted"]);
}

#[test]
fn ssh_grant_allows_spaces_inside_windows_login() {
    let base = json!({
        "port": 54321,
        "host_key": ssh_identity(3),
        "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA",
        "seconds": 900,
    });
    let mut ok_grant = base.clone();
    ok_grant["login"] = json!("droid 1652");
    assert_eq!(
        validate_ssh_grant(Some(&ok_grant)).unwrap()["login"],
        "droid 1652"
    );
    let too_long = "a".repeat(65);
    for bad in ["", " ", " droid", "droid ", "droid\"1652", "droid\n1652", "droid\t1652", &too_long] {
        let mut g = base.clone();
        g["login"] = json!(bad);
        assert!(validate_ssh_grant(Some(&g)).is_err(), "expected failure for {bad:?}");
    }
}

#[tokio::test]
async fn invitation_grants_one_member_and_leave_revokes_only_that_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, clock) = fake_clock(1000);
    let engine = Arc::new(MockEngine::new(clock.clone()));
    let api = Networks::new(tmp.path().join("networks.db"), engine.clone(), clock);

    let group = "a1".repeat(16);
    api.create_group(&group, Some("LAN")).await.unwrap();
    let first = api.issue(&group).await.unwrap();
    let session = "37".repeat(32);

    let grant = api.redeem(Some(&first), Some(&session), Some("Alice")).await.unwrap();
    assert_eq!(grant["id"], group);
    assert_eq!(
        api.redeem(Some(&first), Some(&session), Some("Alice")).await.unwrap(),
        grant
    );
    assert!(
        api.redeem(Some(&first), Some(&"26".repeat(32)), Some("Bob"))
            .await
            .is_err()
    );

    let other_ticket = api.issue(&group).await.unwrap();
    let other = api
        .redeem(Some(&other_ticket), Some(&"41".repeat(32)), Some("Bob"))
        .await
        .unwrap();
    assert_ne!(grant["credential"], other["credential"]);
    assert_ne!(grant["ip"], other["ip"]);
    assert_eq!(
        api.sync(Some(&session), Some("Alice"), None, None, false)
            .await
            .unwrap()["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    api.leave(Some(&session)).await.unwrap();
    api.leave(Some(&session)).await.unwrap();
    assert_eq!(
        engine.active_keys(),
        vec![(group.clone(), other["node"].as_str().unwrap().to_owned())]
    );
    assert!(api.redeem(Some(&first), Some(&session), Some("Alice")).await.is_err());
}

#[tokio::test]
async fn saved_member_recovers_after_six_months_until_revoked() {
    let tmp = tempfile::tempdir().unwrap();
    let (now, clock) = fake_clock(1_800_000_000);
    let engine = Arc::new(MockEngine::new(clock.clone()));
    let api = Arc::new(Networks::new(tmp.path().join("networks.db"), engine.clone(), clock));
    let state = ClientApiState::new(
        api.clone(),
        "127.0.0.1:9993".into(),
        vec![], // 1-port NAT mode advertises empty stun_servers
        tmp.path().join(".update-in-progress"),
    );

    let group = "a1".repeat(16);
    let owner = "b2".repeat(32);
    let friend = "c3".repeat(32);
    api.create_group(&group, Some("Friends")).await.unwrap();
    let me = api
        .redeem(Some(&api.issue(&group).await.unwrap()), Some(&owner), Some("Owner"))
        .await
        .unwrap();
    api.assign_owner(&group, me["node"].as_str()).await.unwrap();
    let ticket = api.issue(&group).await.unwrap();
    let grant = api
        .redeem(Some(&ticket), Some(&friend), Some("Friend"))
        .await
        .unwrap();
    api.manage(Some(&owner), Some("role"), grant["node"].as_str())
        .await
        .unwrap();

    let snap_before = route_client(
        &state,
        &Method::POST,
        "/v1/sync",
        &json!({
            "session": friend,
            "nick": "Friend",
            "network": group,
            "credential_expires_at": grant["credential_expires_at"],
        }),
    )
    .await
    .unwrap()
    .1;
    assert!(snap_before.get("transport_profile").is_none());
    assert_eq!(snap_before["stun_servers"], json!([]));

    now.fetch_add(183 * 86400, Ordering::SeqCst);
    assert!(api.lookup(Some(&ticket)).await.is_err());
    let snap_after = route_client(
        &state,
        &Method::POST,
        "/v1/sync",
        &json!({
            "session": friend,
            "nick": "Friend",
            "network": group,
            "credential_expires_at": grant["credential_expires_at"],
        }),
    )
    .await
    .unwrap()
    .1;
    let renewed = &snap_after["transport_profile"];
    assert_eq!(renewed["node"], grant["node"]);
    assert_eq!(renewed["ip"], grant["ip"]);
    assert_ne!(renewed["credential"], grant["credential"]);
    assert!(renewed["credential_expires_at"].as_i64().unwrap() > now.load(Ordering::SeqCst));
    assert_eq!(renewed["endpoint"], "127.0.0.1:9993");
    assert_eq!(renewed["stun_servers"], json!([]));

    api.manage(Some(&owner), Some("remove"), renewed["node"].as_str())
        .await
        .unwrap();
    assert!(
        route_client(
            &state,
            &Method::POST,
            "/v1/sync",
            &json!({ "session": friend, "nick": "Friend", "network": group, "credential_expires_at": 0 }),
        )
        .await
        .is_err()
    );
    assert!(api.profile(Some(&friend)).await.is_err());
}

#[tokio::test]
async fn roles_password_rotation_avatar_and_concurrent_claims() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, clock) = fake_clock(5000);
    let engine = Arc::new(MockEngine::new(clock.clone()));
    let api = Arc::new(Networks::new(tmp.path().join("networks.db"), engine, clock));

    let net = "ab".repeat(16);
    let other = "cd".repeat(16);
    api.create_group(&net, Some("Friday")).await.unwrap();
    assert_eq!(
        api.create_group(&other, Some("friday")).await.unwrap_err().status,
        StatusCode::CONFLICT
    );

    let owner = "12".repeat(32);
    let guest = "34".repeat(32);
    let orig = api
        .redeem(Some(&api.issue(&net).await.unwrap()), Some(&owner), Some("Owner"))
        .await
        .unwrap();
    api.assign_owner(&net, orig["node"].as_str()).await.unwrap();
    let pw_res = api
        .manage(Some(&owner), Some("password"), Some("invite by name"))
        .await
        .unwrap();
    assert!(pw_res["password_revision"].as_str().unwrap().len() == 64);

    let login_tok = api.login(Some("FRIDAY"), Some("invite by name")).await.unwrap();
    let member = api
        .redeem(Some(&login_tok), Some(&guest), Some("Guest"))
        .await
        .unwrap();

    // Non-manager cannot set avatar or password (403 before 400).
    let err = api
        .manage(Some(&guest), Some("avatar"), Some("not-base64"))
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);

    // Valid 512x512 RGBA zlib avatar succeeds and returns via sync.
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&vec![0x7fu8; 512 * 512 * 4]).unwrap();
    let packed = enc.finish().unwrap();
    let avatar_b64 = BASE64.encode(&packed);
    api.manage(Some(&owner), Some("avatar"), Some(&avatar_b64))
        .await
        .unwrap();
    let synced = api
        .sync(Some(&guest), Some("Guest"), Some(String::new()), None, false)
        .await
        .unwrap();
    assert_eq!(synced["avatar"], avatar_b64);
    let rev = synced["avatar_revision"].as_str().unwrap().to_owned();
    let synced_cached = api
        .sync(Some(&guest), Some("Guest"), Some(rev), None, false)
        .await
        .unwrap();
    assert!(synced_cached.get("avatar").is_none());

    // Password rotation invalidates unclaimed password tickets.
    let unclaimed = api.login(Some("Friday"), Some("invite by name")).await.unwrap();
    api.manage(Some(&owner), Some("password"), Some("second"))
        .await
        .unwrap();
    assert!(api.lookup(Some(&unclaimed)).await.is_err());
    assert!(api.login(Some("Friday"), Some("invite by name")).await.is_err());

    // Concurrent claim on a single invitation has exactly one winner.
    let race_ticket = api.issue(&net).await.unwrap();
    let s77 = "77".repeat(32);
    let s88 = "88".repeat(32);
    let (r1, r2) = tokio::join!(
        api.redeem(Some(&race_ticket), Some(&s77), Some("One")),
        api.redeem(Some(&race_ticket), Some(&s88), Some("Two")),
    );
    let wins = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(wins, 1);

    // Verify member role promotion & owner API.
    api.manage(Some(&owner), Some("set-admin"), member["node"].as_str())
        .await
        .unwrap();
    let (_, inst) = route_owner(&api, &Method::GET, "/v1/instance", &json!({}))
        .await
        .unwrap();
    assert_eq!(inst["networks"], json!([net]));
}

#[tokio::test]
async fn slow_key_issue_does_not_block_another_membership() {
    struct SlowEngine {
        entered: Arc<AtomicBool>,
        entered_notify: Arc<Notify>,
        release: Arc<Notify>,
        inner: MockEngine,
    }
    #[async_trait]
    impl EngineBackend for SlowEngine {
        async fn sync_groups(&self, groups: &[(String, u32)]) -> Result<(), ApiError> {
            self.inner.sync_groups(groups).await
        }
        async fn active_groups(&self) -> Vec<String> {
            self.inner.active_groups().await
        }
        async fn issue(&self, network: &str, node: &str) -> Result<IssuedCredential, ApiError> {
            if !self.entered.swap(true, Ordering::SeqCst) {
                self.entered_notify.notify_waiters();
                tokio::time::timeout(Duration::from_secs(5), self.release.notified())
                    .await
                    .expect("independent join blocked");
            }
            self.inner.issue(network, node).await
        }
        async fn revoke(&self, network: &str, node: &str) -> Result<(), ApiError> {
            self.inner.revoke(network, node).await
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let (_, clock) = fake_clock(1000);
    let entered_notify = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let engine = Arc::new(SlowEngine {
        entered: Arc::new(AtomicBool::new(false)),
        entered_notify: entered_notify.clone(),
        release: release.clone(),
        inner: MockEngine::new(clock.clone()),
    });
    let api = Arc::new(Networks::new(tmp.path().join("state.db"), engine, clock));
    let group = "ab".repeat(16);
    api.create_group(&group, Some("LAN")).await.unwrap();
    let first = api.issue(&group).await.unwrap();
    let other = api.issue(&group).await.unwrap();

    let api1 = api.clone();
    let g1 = tokio::spawn(async move {
        api1.redeem(Some(&first), Some(&"a".repeat(64)), Some("A")).await
    });
    tokio::time::timeout(Duration::from_secs(2), entered_notify.notified())
        .await
        .unwrap();
    let second = api
        .redeem(Some(&other), Some(&"b".repeat(64)), Some("B"))
        .await
        .unwrap();
    assert_eq!(second["id"], group);
    release.notify_waiters();
    assert_eq!(g1.await.unwrap().unwrap()["id"], group);
}

#[tokio::test]
async fn client_logging_maintenance_and_login_rate_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, clock) = fake_clock(2000);
    let engine = Arc::new(MockEngine::new(clock.clone()));
    let api = Arc::new(Networks::new(tmp.path().join("networks.db"), engine, clock));
    let group = "aa".repeat(16);
    let owner = "11".repeat(32);
    api.create_group(&group, Some("SecretRoom")).await.unwrap();
    let me = api
        .redeem(Some(&api.issue(&group).await.unwrap()), Some(&owner), Some("Owner"))
        .await
        .unwrap();
    api.assign_owner(&group, me["node"].as_str()).await.unwrap();
    api.manage(Some(&owner), Some("password"), Some("my-secret"))
        .await
        .unwrap();

    let flag = tmp.path().join(".update-in-progress");
    let sink = Arc::new(MemoryLogSink::default());
    let state = Arc::new(
        ClientApiState::new(
            api.clone(),
            "127.0.0.1:9993".into(),
            vec![],
            flag.clone(),
        )
        .with_log_sink(sink.clone()),
    );
    let app = build_client_router(state.clone());

    // Login produces a tagged ticket; never logs raw secret or raw ticket.
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "name": "SecretRoom", "password": "my-secret" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value =
        serde_json::from_slice(&to_bytes(login_resp.into_body(), 4096).await.unwrap()).unwrap();
    let ticket = login_body["token"].as_str().unwrap().to_owned();

    // Bootstrap with same ticket must emit the SAME blake2s tag.
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": ticket }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Unknown path with secret query string must NOT leak into log.
    let unknown_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/private-detail?secret")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::FORBIDDEN);

    let joined_logs = sink.lines.lock().unwrap().join("\n");
    for forbidden in [&ticket, "my-secret", "private-detail", "/private-detail"] {
        assert!(!joined_logs.contains(forbidden), "leaked {forbidden} in {joined_logs}");
    }
    assert!(joined_logs.contains("stage=login status=200 reason=ok ticket="));
    assert!(joined_logs.contains("stage=bootstrap status=200 reason=ok ticket="));
    assert!(joined_logs.contains("stage=unknown status=403 reason=client_access_only ticket=-"));
    let lines = sink.lines.lock().unwrap().clone();
    let tag1 = lines[0].split("ticket=").nth(1).unwrap();
    let tag2 = lines[1].split("ticket=").nth(1).unwrap();
    assert_eq!(tag1.len(), 16);
    assert_eq!(tag1, tag2);

    // Maintenance flag allows /v1/ping and returns 503 on everything else.
    std::fs::write(&flag, b"\n").unwrap();
    let ping = route_client(&state, &Method::POST, "/v1/ping", &json!({}))
        .await
        .unwrap();
    assert_eq!(ping.1["server_revision"], SERVER_REVISION);
    let maint_err = route_client(&state, &Method::POST, "/v1/redeem", &json!({}))
        .await
        .unwrap_err();
    assert_eq!(maint_err.status, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_file(&flag).unwrap();

    // Login rate budget allows 12 attempts in 60s (1 already used above -> 11 more), 13th returns 429.
    for _ in 0..11 {
        let _ = route_client(
            &state,
            &Method::POST,
            "/v1/login",
            &json!({ "name": "SecretRoom", "password": "wrong" }),
        )
        .await;
    }
    let throttled = route_client(
        &state,
        &Method::POST,
        "/v1/login",
        &json!({ "name": "SecretRoom", "password": "wrong" }),
    )
    .await
    .unwrap_err();
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled.message, "Too many login attempts");
}

#[tokio::test]
async fn https_no_sni_ipv4_tls_and_hot_cert_reload() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let make_ip_cert = |cn: &str| {
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let (ck, meta) =
            load_certified_key_and_meta(&cert_pem, &key_pem, Ipv4Addr::LOCALHOST).unwrap();
        assert!(meta.matches_ip);
        (ck, cert_pem)
    };

    let (ck1, cert1_pem) = make_ip_cert("cert-one");
    let (ck2, cert2_pem) = make_ip_cert("cert-two");
    let resolver = Arc::new(IpCertResolver::new(ck1));
    let slot = resolver.shared_slot();

    let tmp = tempfile::tempdir().unwrap();
    let (_, clock) = fake_clock(1000);
    let api = Arc::new(Networks::new(
        tmp.path().join("networks.db"),
        Arc::new(MockEngine::new(clock.clone())),
        clock,
    ));
    let state = Arc::new(ClientApiState::new(
        api,
        "127.0.0.1:9993".into(),
        vec![],
        tmp.path().join(".update"),
    ));
    let router = build_client_router(state);

    // Reserve a free loopback port, drop, and bind HTTPS on it.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(serve_https_api(addr, resolver, router, rx));
    tokio::time::sleep(Duration::from_millis(100)).await;

    let ping_with_root = |root_pem: &str, target: SocketAddr| {
        let root_pem = root_pem.to_owned();
        async move {
            let mut roots = rustls::RootCertStore::empty();
            let cert =
                rustls::pki_types::CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap();
            roots.add(cert).unwrap();
            let cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let tcp = tokio::net::TcpStream::connect(target).await.unwrap();
            // IpAddress ServerName sends NO SNI on the wire per RFC 6066!
            let sname = rustls::pki_types::ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
            let tls = connector.connect(sname, tcp).await.unwrap();
            let io = hyper_util::rt::TokioIo::new(tls);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = hyper::Request::builder()
                .method("POST")
                .uri("/v1/ping")
                .header("Host", "127.0.0.1")
                .header("Content-Type", "application/json")
                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"{}")))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            use http_body_util::BodyExt;
            let body: Value =
                serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(body["server_revision"], SERVER_REVISION);
        }
    };

    ping_with_root(&cert1_pem, addr).await;
    // Hot-swap cert without restarting listener!
    slot.store(Arc::new(ck2));
    ping_with_root(&cert2_pem, addr).await;

    let _ = tx.send(true);
    let _ = srv.await;
}

#[test]
fn engine_config_render_matches_legacy_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let group_a = "11".repeat(16);
    let group_b = "22".repeat(16);
    let relay_secret = "aa".repeat(32);
    let group_secret = "bb".repeat(32);

    let g_toml =
        render_group_toml(tmp.path(), &group_a, u32::from(Ipv4Addr::new(10, 7, 1, 0)), 9993, &group_secret, true)
            .unwrap();
    assert!(g_toml.contains("ipv4 = \"10.7.1.1/24\""));
    assert!(g_toml.contains("disable_p2p = true"));
    assert!(g_toml.contains("no_tun = false"));
    assert!(g_toml.contains("uri = \"udp://127.0.0.1:9993\""));

    let i_toml = render_ingress_toml(&relay_secret, 9993, &[group_a.clone(), group_b.clone()]).unwrap();
    assert!(i_toml.contains("listeners = [\"udp://0.0.0.0:9993\"]"));
    assert!(i_toml.contains(&format!("relay_network_whitelist = \"{group_a} {group_b}\"")));
    assert!(i_toml.contains("relay_all_peer_rpc = false"));
}

#[test]
fn python_scrypt_compatibility_matches_reference_vector() {
    // Verified against Python 3:
    // hashlib.scrypt(b"correct horse battery staple", salt=bytes.fromhex("00112233445566778899aabbccddeeff"),
    //                n=2**15, r=8, p=1, maxmem=64*1024*1024, dklen=32).hex()
    let salt = hex::decode("00112233445566778899aabbccddeeff").unwrap();
    let rust_digest = password_hash("correct horse battery staple", &salt).unwrap();
    assert_eq!(rust_digest.len(), 32);
    // Exact scrypt output checked independently in test harness too:
    assert_eq!(
        hex::encode(&rust_digest),
        "ecf058348a9bfd4febce50a1ae9205da2720790fccdae3644bf0ed98c9740302"
    );
}

// --- Migration & Rollback Tests ---

struct MockSystemOps {
    nginx_active: bool,
    cert_timer_active: bool,
    fail_verify_new: bool,
    mutate_on_verify: Option<Box<dyn Fn(&DeployPaths) + Send + Sync>>,
    stop_calls: AtomicUsize,
    stopped_units: Mutex<Vec<String>>,
    started_units: Mutex<Vec<String>>,
}

impl MockSystemOps {
    fn new(nginx_active: bool, fail_verify_new: bool) -> Self {
        Self {
            nginx_active,
            cert_timer_active: nginx_active,
            fail_verify_new,
            mutate_on_verify: None,
            stop_calls: AtomicUsize::new(0),
            stopped_units: Mutex::new(Vec::new()),
            started_units: Mutex::new(Vec::new()),
        }
    }
}

impl SystemOps for MockSystemOps {
    fn is_unit_active(&self, unit: &str) -> bool {
        match unit {
            "nginx" => self.nginx_active,
            "uplink-certificate.timer" => self.cert_timer_active,
            _ => true,
        }
    }
    fn stop_units(&self, units: &[&str]) -> anyhow::Result<()> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        let mut s = self.stopped_units.lock().unwrap();
        for u in units {
            s.push((*u).to_owned());
        }
        Ok(())
    }
    fn disable_units(&self, _units: &[&str]) -> anyhow::Result<()> {
        Ok(())
    }
    fn enable_and_start(&self, units: &[&str]) -> anyhow::Result<()> {
        let mut s = self.started_units.lock().unwrap();
        for u in units {
            s.push((*u).to_owned());
        }
        Ok(())
    }
    fn daemon_reload(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn verify_new_stack(
        &self,
        paths: &DeployPaths,
        _marker: &SetupMarker,
        _revision: u16,
    ) -> anyhow::Result<()> {
        if let Some(ref f) = self.mutate_on_verify {
            f(paths);
        }
        if self.fail_verify_new {
            anyhow::bail!("Simulated health check failure");
        }
        Ok(())
    }
    fn verify_legacy_stack(
        &self,
        _paths: &DeployPaths,
        _marker: &SetupMarker,
        _legacy_rust: bool,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    fn ensure_service_user(&self, _user: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn chown_service_user(&self, _user: &str, _path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn verify_trusted_dirs(&self, _paths: &DeployPaths) -> anyhow::Result<()> {
        Ok(())
    }
}

fn setup_legacy_fixture(root: &Path, external_tls: bool) -> (DeployPaths, std::path::PathBuf, std::path::PathBuf) {
    let paths = DeployPaths {
        app_dir: root.join("opt/langate"),
        units_dir: root.join("units"),
        env_file: root.join("etc/langate-network.env"),
        members_dir: root.join("var/langate-members"),
        engine_dir: root.join("var/langate-engine"),
        work_dir: root.join("var/langate-upgrade"),
        owner_socket: root.join("run/langate-owner.sock"),
        legacy_app_dir: root.join("opt/uplink"),
        legacy_env_file: root.join("etc/uplink-network.env"),
        legacy_members_dir: root.join("var/uplink-members"),
        legacy_engine_dir: root.join("var/uplink-engine"),
        legacy_owner_socket: root.join("run/uplink-owner.sock"),
        nginx_dir: root.join("nginx"),
        legacy_cert_dir: root.join("letsencrypt"),
    };
    for dir in [
        &paths.legacy_app_dir,
        &paths.units_dir,
        &paths.legacy_members_dir,
        &paths.legacy_engine_dir,
        &paths.work_dir,
        &paths.nginx_dir.join("conf.d"),
        &paths.nginx_dir.join("sites-enabled"),
        &paths.legacy_cert_dir,
        paths.legacy_env_file.parent().unwrap(),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(paths.legacy_app_dir.join(".public-host"), "198.51.100.10").unwrap();
    let bind = if external_tls { "10.0.0.2" } else { "127.0.0.1" };
    std::fs::write(
        paths.legacy_app_dir.join(".setup.json"),
        json!(["198.51.100.10", 9993, bind, external_tls]).to_string(),
    )
    .unwrap();
    std::fs::write(
        &paths.legacy_env_file,
        format!("UPLINK_BIND={bind}\nUPLINK_UDP_ENDPOINT=198.51.100.10:9993\nUPLINK_LISTEN_PORT=9993\n"),
    )
    .unwrap();
    for src in LEGACY_SOURCES {
        let content = if *src == "revision.txt" { "7\n" } else { "# legacy python\n" };
        std::fs::write(paths.legacy_app_dir.join(src), content).unwrap();
    }
    for svc in LEGACY_SERVICES {
        std::fs::write(paths.units_dir.join(svc), "# legacy unit\n").unwrap();
    }
    if !external_tls {
        std::fs::write(paths.nginx_dir.join("conf.d/uplink-http.conf"), "server {}\n").unwrap();
        std::fs::write(paths.nginx_dir.join("conf.d/uplink-https.conf"), "server {}\n").unwrap();
        std::fs::write(paths.legacy_cert_dir.join("fullchain.pem"), "CERT-DATA\n").unwrap();
        std::fs::write(paths.legacy_cert_dir.join("privkey.pem"), "KEY-DATA\n").unwrap();
    }
    // Create real SQLite DB with preserved row
    let db = Connection::open(paths.legacy_members_dir.join("networks.db")).unwrap();
    db.execute("CREATE TABLE invites (token TEXT)", []).unwrap();
    db.execute("INSERT INTO invites VALUES ('saved-invitation')", []).unwrap();
    drop(db);
    std::fs::write(paths.legacy_engine_dir.join("relay.secret"), "aa".repeat(32)).unwrap();

    let staged = root.join("langate-server.staged");
    std::fs::write(&staged, b"ELF-LANGATE-SERVER-V9").unwrap();
    let job = paths.work_dir.join("0123456789abcdef0123456789abcdef");
    (paths, staged, job)
}

#[test]
fn legacy_rev7_direct_ip_migrates_cleanly_to_langate_server_with_2port_stun() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, staged, job) = setup_legacy_fixture(tmp.path(), false);
    let ops = MockSystemOps::new(true, false);

    execute_upgrade(&paths, &ops, &staged, &job, "198.51.100.10", SERVER_REVISION).unwrap();

    let events: Vec<Value> = std::fs::read_to_string(job.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["result"], "updated");
    assert_eq!(
        std::fs::read_to_string(paths.app_dir.join("revision.txt")).unwrap().trim(),
        "9"
    );
    assert!(paths.app_dir.join("bin/langate-server").is_file());
    assert!(!paths.legacy_app_dir.exists());
    assert!(!paths.legacy_members_dir.exists());
    assert!(!paths.legacy_engine_dir.exists());
    assert!(!paths.legacy_env_file.exists());
    assert!(paths.units_dir.join("langate-server.service").is_file());
    assert!(paths.units_dir.join("langate-owner.socket").is_file());
    assert!(!paths.units_dir.join("uplink-owner.socket").exists());
    assert!(!paths.nginx_dir.join("conf.d/uplink-https.conf").exists());
    // Certbot cert was bootstrapped into engine/acme/
    assert_eq!(
        std::fs::read_to_string(paths.engine_dir.join("acme/fullchain.pem")).unwrap(),
        "CERT-DATA\n"
    );
    // Env file gained LANGATE_* variables and 2-port STUN
    let env = std::fs::read_to_string(&paths.env_file).unwrap();
    assert!(env.contains("LANGATE_STUN_LISTEN_PORT=9994"));
    assert!(env.contains("LANGATE_STUN_ENDPOINT=198.51.100.10:9994"));
    assert!(env.contains("LANGATE_EXTERNAL_TLS=false"));
    // DB and EasyTier secret preserved intact under /var/lib/langate-*
    let db = Connection::open(paths.members_dir.join("networks.db")).unwrap();
    let tok: String = db
        .query_row("SELECT token FROM invites", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tok, "saved-invitation");
    assert_eq!(
        std::fs::read_to_string(paths.engine_dir.join("relay.secret")).unwrap(),
        "aa".repeat(32)
    );
}

#[test]
fn legacy_rev7_external_tls_migrates_without_touching_nginx_and_disables_2nd_stun() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, staged, job) = setup_legacy_fixture(tmp.path(), true);
    let ops = MockSystemOps::new(false, false);

    execute_upgrade(&paths, &ops, &staged, &job, "198.51.100.10", SERVER_REVISION).unwrap();

    let env = std::fs::read_to_string(&paths.env_file).unwrap();
    assert!(env.contains("LANGATE_EXTERNAL_TLS=true"));
    assert!(env.contains("LANGATE_STUN_LISTEN_PORT=0"));
    assert!(env.contains("LANGATE_STUN_ENDPOINT=\n"));
    assert!(!ops.stopped_units.lock().unwrap().iter().any(|u| u == "nginx"));
}

#[test]
fn legacy_rust_rev8_on_uplink_paths_migrates_cleanly_to_langate_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, staged, job) = setup_legacy_fixture(tmp.path(), true);
    // Convert fixture into pre-rename rev 8 Rust layout (/opt/uplink + langate-server.service + 2nd STUN port).
    for src in LEGACY_SOURCES {
        let _ = std::fs::remove_file(paths.legacy_app_dir.join(src));
    }
    for svc in LEGACY_SERVICES {
        let _ = std::fs::remove_file(paths.units_dir.join(svc));
    }
    std::fs::create_dir_all(paths.legacy_app_dir.join("bin")).unwrap();
    std::fs::write(paths.legacy_app_dir.join("bin/langate-server"), b"OLD-REV8").unwrap();
    std::fs::write(paths.legacy_app_dir.join("revision.txt"), "8\n").unwrap();
    std::fs::write(
        paths.legacy_app_dir.join(".setup.json"),
        json!(["198.51.100.10", 30000, "10.0.0.2", true, 39994]).to_string(),
    )
    .unwrap();
    std::fs::write(paths.units_dir.join("uplink-owner.socket"), "# rev8 socket\n").unwrap();
    std::fs::write(paths.units_dir.join("langate-server.service"), "# rev8 svc\n").unwrap();
    std::fs::create_dir_all(paths.legacy_engine_dir.join("networks")).unwrap();
    std::fs::write(
        paths.legacy_engine_dir.join("networks/old.toml"),
        "credential_file = \"/var/lib/uplink-engine/old.credentials\"\n",
    )
    .unwrap();

    let ops = MockSystemOps::new(false, false);
    execute_upgrade(&paths, &ops, &staged, &job, "198.51.100.10", SERVER_REVISION).unwrap();

    let events: Vec<Value> = std::fs::read_to_string(job.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["result"], "updated");
    assert!(paths.app_dir.join("bin/langate-server").is_file());
    assert!(!paths.legacy_app_dir.exists());
    assert!(!paths.units_dir.join("uplink-owner.socket").exists());
    assert!(paths.units_dir.join("langate-owner.socket").is_file());
    // Stale networks/*.toml cleared so EasyTier regenerates paths under /var/lib/langate-engine
    assert!(!paths.engine_dir.join("networks/old.toml").exists());
    // 2nd STUN port preserved in LANGATE_* env!
    let env = std::fs::read_to_string(&paths.env_file).unwrap();
    assert!(env.contains("LANGATE_STUN_LISTEN_PORT=9994"));
    assert!(env.contains("LANGATE_STUN_ENDPOINT=198.51.100.10:39994"));
}

#[test]
fn failed_migration_healthcheck_restores_full_legacy_python_stack_and_mutated_state() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, staged, job) = setup_legacy_fixture(tmp.path(), false);
    let mut ops = MockSystemOps::new(true, true);
    ops.mutate_on_verify = Some(Box::new(|p: &DeployPaths| {
        let db = Connection::open(p.members_dir.join("networks.db")).unwrap();
        db.execute("DROP TABLE invites", []).unwrap();
        std::fs::write(p.engine_dir.join("relay.secret"), "CORRUPTED").unwrap();
    }));

    execute_upgrade(&paths, &ops, &staged, &job, "198.51.100.10", SERVER_REVISION).unwrap();

    let events: Vec<Value> = std::fs::read_to_string(job.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["result"], "restored");
    // Every legacy file, unit, nginx config, SQLite row, and secret MUST be restored under legacy /opt/uplink!
    assert_eq!(
        std::fs::read_to_string(paths.legacy_app_dir.join("revision.txt")).unwrap(),
        "7\n"
    );
    assert!(paths.legacy_app_dir.join("membership.py").is_file());
    assert!(paths.units_dir.join("uplink-api.service").is_file());
    assert!(!paths.units_dir.join("langate-server.service").exists());
    assert!(!paths.units_dir.join("langate-owner.socket").exists());
    assert!(!paths.app_dir.exists());
    assert!(paths.nginx_dir.join("conf.d/uplink-https.conf").is_file());
    let db = Connection::open(paths.legacy_members_dir.join("networks.db")).unwrap();
    let tok: String = db
        .query_row("SELECT token FROM invites", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tok, "saved-invitation");
    assert_eq!(
        std::fs::read_to_string(paths.legacy_engine_dir.join("relay.secret")).unwrap(),
        "aa".repeat(32)
    );
    assert!(!paths.work_dir.join("pending").exists());
    assert!(!paths.legacy_app_dir.join(".update-in-progress").exists());
    assert!(ops.started_units.lock().unwrap().iter().any(|u| u == "nginx"));
}

#[test]
fn unrelated_nginx_site_blocks_migration_before_stopping_services() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, staged, job) = setup_legacy_fixture(tmp.path(), false);
    std::fs::write(paths.nginx_dir.join("conf.d/my-blog.conf"), "server {}\n").unwrap();
    let ops = MockSystemOps::new(true, false);

    execute_upgrade(&paths, &ops, &staged, &job, "198.51.100.10", SERVER_REVISION).unwrap();

    let events: Vec<Value> = std::fs::read_to_string(job.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["result"], "failed");
    assert_eq!(ops.stop_calls.load(Ordering::SeqCst), 0);
    assert!(paths.legacy_app_dir.join("membership.py").is_file());
}
