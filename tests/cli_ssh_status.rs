use serde_json::{Value, json};
use std::{fs, os::windows::process::CommandExt, process::Command};

fn status(ip: &str, prefs: Value) -> (i32, Value) {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path().join("Langate");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("prefs.json"), prefs.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_langatectl"))
        .creation_flags(0x08000000)
        .args(["ssh", "status", ip])
        .env("UPLINK_PREFS_DIR", profile.path())
        .output()
        .unwrap();
    let payload = if output.status.success() {
        output.stdout
    } else {
        output.stderr
    };
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&payload).unwrap(),
    )
}

fn prefs(requests: Value) -> Value {
    let url = "uplink://example.org/networks/1234";
    json!({"rooms":[url],"live":{(url):{
        "host":"example.org","id":"1234","name":"Test","node":"me","session":"fixture",
        "ssh_supported":true,"own_ip":"10.1.2.3","health":"ok",
        "rows":[{"node":"peer","nick":"Peer","ip":"10.1.2.4","present":false,"ping_ms":7}],
        "ssh_requests":requests
    }}})
}

#[test]
fn incoming_grant_does_not_authorize_an_outgoing_probe() {
    let (exit, result) = status(
        "10.1.2.4",
        prefs(json!([
            {"id":"incoming","requester":"peer","recipient":"me","state":"granted"}
        ])),
    );
    assert_eq!(exit, 0, "{result}");
    let data = &result["data"];
    assert_eq!(data["online"], true);
    assert_eq!(data["grant_state"], "none");
    assert_eq!(data["reason"], "no_grant");
    assert_eq!(data.get("ssh_verified"), Some(&Value::Null));
}

#[test]
fn refuses_invalid_input_and_reports_missing_network() {
    assert_eq!(status("10.1.2.4:22", json!({})).0, 2);
    let (exit, result) = status("10.1.2.4", json!({}));
    assert_eq!((exit, result["code"].as_str()), (1, Some("not_in_room")));
}

#[test]
fn closed_and_expired_grants_skip_both_probes() {
    for (state, expected) in [
        ("granted", "expired"),
        ("pending", "pending"),
        ("revoked", "revoked"),
    ] {
        let requests = json!([{
            "id":"out","requester":"me","recipient":"peer","state":state,
            "grant":{"login":"user","port":52525,"host_key":"fixture","certificate":"fixture",
                     "seconds":60,"expires_at":1}
        }]);
        let (exit, result) = status("10.1.2.4", prefs(requests));
        assert_eq!(exit, 0, "{result}");
        let data = &result["data"];
        assert_eq!(data["grant_state"], expected);
        assert_eq!(data["reason"], "no_grant");
        assert!(
            data["port"].is_null()
                && data["port_reachable"].is_null()
                && data["ssh_verified"].is_null()
        );
    }
}

#[test]
fn power_off_preserves_cached_grant_and_marks_presence_unknown() {
    let mut profile = prefs(json!([{
        "id":"out","requester":"me","recipient":"peer","state":"granted",
        "grant":{"login":"user","port":52525,"host_key":"fixture","certificate":"fixture",
                 "seconds":0,"expires_at":null}
    }]));
    profile["power"] = false.into();
    let (exit, result) = status("10.1.2.4", profile);
    assert_eq!(exit, 0, "{result}");
    let data = &result["data"];
    assert_eq!(data["reason"], "network_unavailable");
    assert_eq!(data["grant_state"], "granted");
    assert_eq!(data["port"], 52525);
    assert!(
        data["online"].is_null()
            && data["port_reachable"].is_null()
            && data["ssh_verified"].is_null()
    );
}

#[test]
fn unknown_member_skips_the_probe() {
    let (exit, result) = status("10.1.2.88", prefs(json!([])));
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["data"]["reason"], "unknown_member");
    assert!(result["data"]["port_reachable"].is_null());
}

fn run_cli(args: &[&str], prefs: &Value, secret_markers: &[&str]) -> (i32, Value, bool) {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path().join("Langate");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("prefs.json");
    let raw = prefs.to_string();
    fs::write(&file, &raw).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_langatectl"))
        .creation_flags(0x08000000)
        .args(args)
        .env("LANGATE_PREFS_DIR", profile.path())
        .env("UPLINK_PREFS_DIR", profile.path())
        .env("CODEX_HOME", profile.path().join("codex"))
        .output()
        .unwrap();
    let payload = if output.status.success() {
        output.stdout
    } else {
        output.stderr
    };
    let text = String::from_utf8_lossy(&payload);
    for marker in secret_markers {
        assert!(!text.contains(marker), "secret leaked for {args:?}: {text}");
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), raw);
    let rooms_failed = langate::settings::rooms(&file).is_err();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&payload).unwrap(),
        rooms_failed,
    )
}

#[test]
fn ssh_status_and_check_skip_dpapi_and_match_plaintext_baseline() {
    let room = "uplink://example.org/networks/sealed";
    let fixture = "uplink://join/after-hours";
    let invalid_dpapi = "bm90LWEtdmFsaWQtZHBhcGktYmxvYg==";
    let malformed_b64 = "not!base64";
    let markers = [invalid_dpapi, malformed_b64, "plain-tok"];

    let build_live = |power: bool, requests: Value, session: Value, sealed: Option<&str>| {
        let mut entry = json!({
            "host": "example.org",
            "id": "sealed",
            "name": "Sealed",
            "node": "me",
            "session": session,
            "ssh_supported": true,
            "own_ip": "10.1.2.3",
            "health": "ok",
            "rows": [{"node": "peer", "nick": "Peer", "ip": "10.1.2.4", "present": true}],
            "ssh_requests": requests
        });
        if let Some(blob) = sealed {
            entry["session_dpapi"] = json!(blob);
        }
        json!({"power": power, "rooms": [room], "live": {(room): entry}})
    };

    let build_mixed = |session: Value, sealed: Option<&str>| {
        let mut prefs = build_live(true, json!([]), session, sealed);
        prefs["rooms"] = json!([fixture, room]);
        prefs
    };

    let variants: [(&str, Value, Option<&str>); 3] = [
        ("modern_dpapi", json!(""), Some(invalid_dpapi)),
        ("malformed_base64", json!(""), Some(malformed_b64)),
        ("legacy_envelope", json!({"dpapi": invalid_dpapi}), None),
    ];

    let cached_grant = json!([{
        "id": "out", "requester": "me", "recipient": "peer", "state": "granted",
        "grant": {"login": "user", "port": 52525, "host_key": "fixture", "certificate": "fixture",
                  "seconds": 0, "expires_at": null}
    }]);

    let scenarios: [(&str, Vec<&str>, Value, bool); 6] = [
        ("live_status", vec!["ssh", "status", "10.1.2.4"], build_live(true, json!([]), json!("plain-tok"), None), true),
        ("live_check", vec!["ssh", "check", room, "peer"], build_live(true, json!([]), json!("plain-tok"), None), true),
        ("power_off_status", vec!["ssh", "status", "10.1.2.4"], build_live(false, cached_grant.clone(), json!("plain-tok"), None), true),
        ("power_off_check", vec!["ssh", "check", room, "peer"], build_live(false, cached_grant, json!("plain-tok"), None), true),
        ("mixed_fixture_status", vec!["ssh", "status", "192.0.2.10"], build_mixed(json!("plain-tok"), None), true),
        ("mixed_fixture_check", vec!["ssh", "check", fixture, "192.0.2.10"], build_mixed(json!("plain-tok"), None), false),
    ];

    for (name, args, baseline_prefs, expect_ok) in scenarios {
        let (base_exit, base_body, base_rooms_err) = run_cli(&args, &baseline_prefs, &markers);
        assert!(!base_rooms_err, "{name}: plaintext baseline should decrypt");
        if expect_ok {
            assert_eq!(base_exit, 0, "{name}: {base_body}");
            assert_eq!(base_body["ok"], true, "{name}: {base_body}");
        } else {
            assert_eq!(base_exit, 1, "{name}: {base_body}");
            assert_eq!(base_body["code"], "operation_failed", "{name}: {base_body}");
        }
        if name.starts_with("live_") {
            assert_eq!(base_body["data"]["reason"], "no_grant");
            assert_eq!(base_body["data"]["grant_state"], "none");
            assert_eq!(base_body["data"]["online"], true);
        } else if name.starts_with("power_off_") {
            assert_eq!(base_body["data"]["reason"], "network_unavailable");
            assert_eq!(base_body["data"]["grant_state"], "granted");
            assert_eq!(base_body["data"]["port"], 52525);
            assert!(base_body["data"]["online"].is_null());
        } else if name == "mixed_fixture_status" {
            assert_eq!(base_body["data"]["reason"], "ssh_unsupported");
        }

        for (variant_name, session, sealed) in &variants {
            let mut variant_prefs = baseline_prefs.clone();
            let entry = variant_prefs["live"][room].as_object_mut().unwrap();
            entry.insert("session".into(), session.clone());
            if let Some(blob) = sealed {
                entry.insert("session_dpapi".into(), json!(blob));
            }
            let (exit, body, rooms_err) = run_cli(&args, &variant_prefs, &markers);
            assert!(rooms_err, "{name}/{variant_name}: control decrypt check must fail");
            assert_eq!(exit, base_exit, "{name}/{variant_name}: {body}");
            assert_eq!(body, base_body, "{name}/{variant_name}: output differed from baseline");
        }
    }
}
