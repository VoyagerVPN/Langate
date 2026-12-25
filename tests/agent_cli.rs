use serde_json::{Value, json};
use std::io::Write;
use std::{
    fs,
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Output},
};

fn run(profile: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_langatectl"))
        .args(args)
        .creation_flags(0x08000000)
        .env("CODEX_HOME", profile.join("codex"))
        .env("UPLINK_PREFS_DIR", profile)
        .output()
        .unwrap()
}

fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn skill_is_opt_in_repeatable_and_preserves_local_edits() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let file = profile.join("codex/skills/langate/SKILL.md");
    let status = success(run(profile, &["skill", "status"]));
    assert_eq!(status["data"]["installed"], false);
    assert!(!file.exists());
    assert_eq!(
        success(run(profile, &["skill", "install"]))["data"]["installed"],
        true
    );
    let original = fs::read_to_string(&file).unwrap();
    assert_eq!(
        original.lines().take(2).collect::<Vec<_>>(),
        ["---", "name: langate"]
    );
    success(run(profile, &["skill", "install"]));
    fs::write(&file, "local edits").unwrap();
    assert!(!run(profile, &["skill", "install"]).status.success());
    assert_eq!(fs::read_to_string(file).unwrap(), "local edits");
}

#[test]
fn finding_a_nick_preserves_all_candidates_and_the_active_network() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("Langate");
    fs::create_dir(&dir).unwrap();
    let room = |id: &str| format!("uplink://example.org/networks/{id}");
    let network = |id: &str| {
        json!({"host":"example.org","id":id,"name":"LAN","node":"me",
        "session":"private-fixture","rows":[{"ip":"10.1.2.3","nick":"Elder","node":id,"present":true}]})
    };
    let prefs = json!({"rooms":[room("aaa"),room("bbb")],"live":{
        (room("aaa")):network("aaa"),(room("bbb")):network("bbb")}});
    let file = dir.join("prefs.json");
    fs::write(&file, prefs.to_string()).unwrap();
    let data = success(run(temp.path(), &["member", "find", "elder"]));
    let matches = data["data"]["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["room"], room("aaa"));
    assert_eq!(matches[1]["member"], "bbb");
    assert!(!data.to_string().contains("private-fixture"));
    assert!(
        !run(temp.path(), &["ssh", "check", &room("bbb"), "bbb"])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(file).unwrap(), prefs.to_string());
}

#[test]
fn joins_by_stdin_with_an_invitation_or_network_credentials_without_echoing_them() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("Langate");
    fs::create_dir(&dir).unwrap();
    let url = "langate://coop.example/rooms/coop";
    let secret = "sample secret ! $ &";
    fs::write(
        dir.join("prefs.json"),
        json!({"network_settings":{(url):{"password":secret}}}).to_string(),
    )
    .unwrap();
    let join = |payload: Value| {
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_langatectl"))
            .creation_flags(0x08000000)
            .args(["join", "--stdin"])
            .env("UPLINK_PREFS_DIR", temp.path())
            .env("CODEX_HOME", temp.path().join("codex"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
        out
    };
    assert_eq!(
        success(join(json!({"invite":"uplink://join/after-hours"})))["data"]["joined"],
        true
    );
    assert_eq!(
        success(join(
            json!({"server":"coop.example","login":"Кооп","password":secret})
        ))["data"]["joined"],
        true
    );
    assert_eq!(
        success(run(temp.path(), &["rooms"]))["data"]["rooms"][0]["url"],
        url
    );
    assert!(
        !join(json!({"server":"coop.example","login":"Кооп","password":"wrong"}))
            .status
            .success()
    );
    assert_eq!(
        join(json!({"invite":url,"password":secret})).status.code(),
        Some(2)
    );
}

#[test]
fn read_only_commands_skip_dpapi_decryption_while_live_invite_still_requires_session() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("Langate");
    fs::create_dir(&dir).unwrap();
    let primary = "uplink://example.org/networks/sealed";
    let secondary = "uplink://example.org/networks/legacy";
    let invalid_dpapi = "bm90LWEtdmFsaWQtZHBhcGktYmxvYg==";
    let prefs = json!({
        "nickname": "Mira",
        "language": "en",
        "tray_icon": "ping",
        "power": true,
        "rooms": [primary, secondary],
        "live": {
            (primary): {
                "host": "example.org",
                "id": "sealed",
                "name": "Sealed",
                "node": "me",
                "session": "",
                "session_dpapi": invalid_dpapi,
                "own_ip": "10.1.2.3",
                "health": "ok",
                "server_ms": 24,
                "server_revision": 5,
                "methods": {"link": true, "qr": true, "password": false},
                "rows": [
                    {"node": "me", "nick": "Mira", "ip": "10.1.2.3", "present": true, "role": "owner"},
                    {"node": "peer", "nick": "Elder", "ip": "10.1.2.4", "present": true, "role": "member", "ping_ms": 12}
                ],
                "ssh_supported": true,
                "ssh_requests": [
                    {"id": "req-out", "requester": "me", "recipient": "peer", "state": "pending", "occurred_at": 100},
                    {"id": "req-in", "requester": "peer", "recipient": "me", "state": "pending", "occurred_at": 101}
                ]
            },
            (secondary): {
                "host": "example.org",
                "id": "legacy",
                "name": "Envelope",
                "node": "me",
                "session": {"dpapi": invalid_dpapi},
                "own_ip": "10.1.3.3",
                "health": "ok",
                "server_ms": 31,
                "rows": [
                    {"node": "other", "nick": "Elder", "ip": "10.1.3.4", "present": true, "role": "member"}
                ]
            }
        }
    });
    let file = dir.join("prefs.json");
    let raw_prefs = prefs.to_string();
    fs::write(&file, &raw_prefs).unwrap();

    let status = success(run(temp.path(), &["status"]));
    assert_eq!(status["source"], "easytier");
    assert_eq!(status["data"]["nick"], "Mira");
    assert_eq!(status["data"]["room"], "Sealed");
    assert_eq!(status["data"]["ip"], "10.1.2.3");
    assert_eq!(status["data"]["server_ping_ms"], 24);
    assert_eq!(status["data"]["language"], "en");
    assert_eq!(status["data"]["tray_icon"], "ping");
    assert!(!status.to_string().contains(invalid_dpapi));

    let rooms = success(run(temp.path(), &["rooms"]));
    let room_list = rooms["data"]["rooms"].as_array().unwrap();
    assert_eq!(room_list.len(), 2);
    assert_eq!(room_list[0]["url"], primary);
    assert_eq!(room_list[0]["selected"], true);
    assert_eq!(room_list[0]["connected"], true);
    assert_eq!(room_list[0]["ip"], "10.1.2.3");
    assert_eq!(room_list[1]["url"], secondary);
    assert_eq!(room_list[1]["selected"], false);
    assert!(!rooms.to_string().contains(invalid_dpapi));

    let members = success(run(temp.path(), &["members"]));
    let member_list = members["data"]["members"].as_array().unwrap();
    assert_eq!(member_list.len(), 2);
    assert_eq!(member_list[0]["nick"], "Mira");
    assert_eq!(member_list[0]["self"], true);
    assert_eq!(member_list[0]["creator"], true);
    assert_eq!(member_list[1]["nick"], "Elder");
    assert_eq!(member_list[1]["ip"], "10.1.2.4");
    assert_eq!(member_list[1]["ping_ms"], 12);
    assert!(!members.to_string().contains(invalid_dpapi));

    let found = success(run(temp.path(), &["member", "find", "elder"]));
    let matches = found["data"]["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["room"], primary);
    assert_eq!(matches[0]["selected"], true);
    assert_eq!(matches[1]["room"], secondary);
    assert_eq!(matches[1]["selected"], false);
    assert!(!found.to_string().contains(invalid_dpapi));

    let info = success(run(temp.path(), &["network", "info", primary]));
    assert_eq!(info["data"]["room"], primary);
    assert_eq!(info["data"]["name"], "Sealed");
    assert_eq!(info["data"]["can_manage"], true);
    assert_eq!(info["data"]["server_revision"], 5);
    assert_eq!(info["data"]["links_enabled"], true);
    assert_eq!(info["data"]["qr_enabled"], true);
    assert!(!info.to_string().contains(invalid_dpapi));

    let requests = success(run(temp.path(), &["ssh", "requests"]));
    assert_eq!(requests["data"]["room"], primary);
    let request_list = requests["data"]["requests"].as_array().unwrap();
    assert_eq!(request_list.len(), 2);
    assert_eq!(request_list[0]["id"], "req-out");
    assert_eq!(request_list[0]["direction"], "outgoing");
    assert_eq!(request_list[1]["id"], "req-in");
    assert_eq!(request_list[1]["direction"], "incoming");
    assert!(!requests.to_string().contains(invalid_dpapi));

    let existing = success(run(temp.path(), &["ssh", "request", primary, "peer"]));
    assert_eq!(existing["data"]["id"], "req-out");
    assert_eq!(existing["data"]["already_requested"], true);

    // Контрольная проверка: settings::rooms() и live-ветки invite должны падать на невалидном DPAPI.
    assert!(langate::settings::rooms(&file).is_err());
    for args in [&["invite"][..], &["invite", primary][..]] {
        let out = run(temp.path(), args);
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["ok"], false);
        assert!(
            !err["message"]
                .as_str()
                .unwrap_or_default()
                .contains("langatectl")
        );
    }

    assert_eq!(fs::read_to_string(&file).unwrap(), raw_prefs);

    // Приглашение для локальной комнаты-фикстуры не трогает DPAPI даже при наличии зашифрованных комнат в профиле.
    let fixture_url = "uplink://join/after-hours";
    let mut mixed = prefs;
    mixed["rooms"] = json!([fixture_url, primary, secondary]);
    fs::write(&file, mixed.to_string()).unwrap();
    let fixture_invite = success(run(temp.path(), &["invite"]));
    assert_eq!(fixture_invite["source"], "local_fixture");
    assert_eq!(fixture_invite["data"]["url"], fixture_url);
}
