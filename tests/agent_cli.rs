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
