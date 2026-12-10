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
