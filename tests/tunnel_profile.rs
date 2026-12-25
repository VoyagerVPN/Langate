use langate::tunnel_profile::Profile;

#[test]
fn the_service_accepts_only_member_profiles_with_a_private_virtual_ip() {
    let mut grant = serde_json::json!({
        "id":"a1".repeat(16),"ip":"10.7.9.2","endpoint":"192.0.2.1:9993",
        "credential":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    });
    let config = serde_json::from_value::<Profile>(grant.clone())
        .unwrap()
        .config()
        .unwrap();
    assert!(config.contains("dev_name = \"Langate\""));
    assert!(config.contains("ipv4 = \"10.7.9.2/24\""));
    let (top, flags) = config.split_once("[flags]").unwrap();
    assert!(top.lines().any(|line| line == "stun_servers = []"));
    assert!(top.lines().any(|line| line == "tcp_stun_servers = []"));
    assert!(flags.lines().any(|line| line == "disable_p2p = true"));
    assert!(
        flags
            .lines()
            .any(|line| line == "disable_tcp_hole_punching = true")
    );
    grant["ip"] = "8.8.8.8".into();
    assert!(
        serde_json::from_value::<Profile>(grant.clone())
            .unwrap()
            .config()
            .is_err()
    );
    grant["ip"] = "10.7.9.2".into();
    grant["shell_hook"] = "ignored?".into();
    assert!(serde_json::from_value::<Profile>(grant).is_err());
}
