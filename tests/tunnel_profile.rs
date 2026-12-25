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

#[test]
fn p2p_enables_only_when_opt_in_and_server_advertises_two_distinct_stun_endpoints() {
    let base = serde_json::json!({
        "id": "a1".repeat(16),
        "ip": "10.7.9.2",
        "endpoint": "192.0.2.1:9993",
        "credential": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "stun_servers": ["192.0.2.1:9993", "192.0.2.1:9994"],
        "p2p": true
    });
    let cfg = serde_json::from_value::<Profile>(base.clone())
        .unwrap()
        .config()
        .unwrap();
    let (top, flags) = cfg.split_once("[flags]").unwrap();
    assert!(
        top.lines()
            .any(|l| l == r#"stun_servers = ["udp://192.0.2.1:9993", "udp://192.0.2.1:9994"]"#)
    );
    assert!(top.lines().any(|l| l == "tcp_stun_servers = []"));
    assert!(flags.lines().any(|l| l == "disable_p2p = false"));
    assert!(flags.lines().any(|l| l == "disable_tcp_hole_punching = true"));

    // User disabled P2P -> disable_p2p = true and stun_servers = []
    let mut off = base.clone();
    off["p2p"] = false.into();
    let cfg_off = serde_json::from_value::<Profile>(off).unwrap().config().unwrap();
    assert!(cfg_off.contains("stun_servers = []"));
    assert!(cfg_off.contains("disable_p2p = true"));

    // 1-port NAT (only 1 STUN server or duplicate port) -> safe relay fallback
    for stuns in [
        serde_json::json!(["192.0.2.1:9993"]),
        serde_json::json!(["192.0.2.1:9993", "192.0.2.1:9993"]),
        serde_json::json!([]),
    ] {
        let mut nat = base.clone();
        nat["stun_servers"] = stuns;
        let cfg_nat = serde_json::from_value::<Profile>(nat).unwrap().config().unwrap();
        assert!(cfg_nat.contains("stun_servers = []"));
        assert!(cfg_nat.contains("disable_p2p = true"));
    }

    // Rejects invalid STUN endpoint (port 0 or >2 entries)
    let mut bad = base.clone();
    bad["stun_servers"] = serde_json::json!(["192.0.2.1:0", "192.0.2.1:9994"]);
    assert!(serde_json::from_value::<Profile>(bad).unwrap().config().is_err());
    let mut too_many = base;
    too_many["stun_servers"] = serde_json::json!(["192.0.2.1:9993", "192.0.2.1:9994", "192.0.2.1:9995"]);
    assert!(serde_json::from_value::<Profile>(too_many).unwrap().config().is_err());
}
