pub const INVITATION: &str = "langate://join/after-hours";

pub const COOP: &str = "langate://coop.example/rooms/coop";
pub const ARENA: &str = "langate://join/arena";
pub const PINE: &str = "langate://join/pine";
pub const NIGHT: &str = "langate://join/night";
pub const NETWORKS: [&str; 5] = [INVITATION, COOP, ARENA, PINE, NIGHT];
const LEGACY_NETWORKS: [(&str, &str); 5] = [
    ("uplink://join/after-hours", INVITATION),
    ("uplink://coop.example/rooms/coop", COOP),
    ("uplink://join/arena", ARENA),
    ("uplink://join/pine", PINE),
    ("uplink://join/night", NIGHT),
];

pub fn canonical(value: &str) -> Option<&'static str> {
    let value = value.trim();
    let bare = value.strip_suffix("?via=qr").unwrap_or(value);
    NETWORKS
        .into_iter()
        .find(|&url| url == bare)
        .or_else(|| LEGACY_NETWORKS.into_iter().find_map(|(old, url)| (old == bare).then_some(url)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_instance_invites_require_a_host_and_a_single_secret() {
        let token = "a".repeat(64);
        assert!(accepts_invite(&format!(
            "langate://lan.example/invite/{token}"
        )));
        assert!(accepts_invite(&format!(
            "uplink://lan.example/invite/{token}"
        )));
        for authority in [
            "user@lan.example",
            "lan.example:80",
            "-bad.example",
            "..",
            "",
        ] {
            assert!(!accepts_invite(&format!(
                "langate://{authority}/invite/{token}"
            )));
        }
        assert!(!accepts_invite(&format!(
            "langate://lan.example/invite/{token}/extra"
        )));
    }

    #[test]
    fn opens_only_the_known_room_link() {
        assert!(accepts_invite("  langate://join/after-hours  "));
        assert!(accepts_invite("  uplink://join/after-hours  "));
        assert!(!accepts_invite("langate://join/unknown"));
        assert!(!accepts_invite(
            "https://example.org/?url=langate://join/after-hours"
        ));
    }
}

pub fn accepts_invite(value: &str) -> bool {
    canonical(value).is_some() || instance_link(value).is_some()
}

pub fn instance_link(value: &str) -> Option<(&str, &str)> {
    let trimmed = value.trim();
    let rest = trimmed
        .strip_prefix("langate://")
        .or_else(|| trimmed.strip_prefix("uplink://"))?;
    let (host, secret) = rest.split_once("/invite/")?;
    (valid_host(host)
        && secret.len() == 64
        && secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some((host, secret))
}

pub fn valid_host(host: &str) -> bool {
    let label = |s: &str| {
        !s.is_empty()
            && s.len() <= 63
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    !host.is_empty() && host.len() <= 253 && host.split('.').all(label)
}
