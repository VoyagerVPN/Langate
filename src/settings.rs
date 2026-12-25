use serde_json::Value;
pub(crate) mod diagnostics;
pub(crate) mod join_log;
pub mod ssh_requests;
mod membership_sessions;
mod network;
pub(crate) mod password;
mod peer_poll;
pub(crate) mod ssh_keys;
pub use peer_poll::run_peer_polls;
pub use network::network_password;
pub use network::{
    Policy, join_credentials, join_on_server, join_on_server_with_progress, network_action,
    rename_network_member,
};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

fn migrate_legacy_prefs_dir(legacy_dir: &Path, primary_dir: &Path) -> bool {
    if !legacy_dir.join("prefs.json").exists() || primary_dir.join("prefs.json").exists() {
        return false;
    }
    let primary_empty = !primary_dir.exists()
        || fs::read_dir(primary_dir)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
    if !primary_empty {
        return false;
    }
    if primary_dir.exists() && fs::remove_dir(primary_dir).is_err() {
        return false;
    }
    fs::rename(legacy_dir, primary_dir).is_ok()
}

pub fn migrate_legacy_profile() -> io::Result<()> {
    let root = std::env::var_os("LANGATE_PREFS_DIR")
        .or_else(|| std::env::var_os("UPLINK_PREFS_DIR"))
        .or_else(|| std::env::var_os("RUNE_PREFS_DIR"))
        .or_else(|| std::env::var_os("APPDATA"))
        .ok_or_else(|| io::Error::other("Settings directory unavailable"))?;
    let root = PathBuf::from(root);
    let _ = migrate_legacy_prefs_dir(&root.join("Uplink"), &root.join("Langate"));
    Ok(())
}

pub fn path() -> io::Result<PathBuf> {
    let root = std::env::var_os("LANGATE_PREFS_DIR")
        .or_else(|| std::env::var_os("UPLINK_PREFS_DIR"))
        .or_else(|| std::env::var_os("RUNE_PREFS_DIR"))
        .or_else(|| std::env::var_os("APPDATA"))
        .ok_or_else(|| io::Error::other("Settings directory unavailable"))?;
    let root = PathBuf::from(root);
    let primary = root.join("Langate").join("prefs.json");
    if !primary.exists() {
        let legacy = root.join("Uplink").join("prefs.json");
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    Ok(primary)
}

fn read(path: &Path) -> io::Result<Value> {
    let mut prefs = read_raw(path)?;
    membership_sessions::Sessions::decrypt(&mut prefs)?;
    Ok(prefs)
}

fn read_raw(path: &Path) -> io::Result<Value> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(serde_json::json!({})),
        Err(error) => Err(error),
    }
}

pub struct Room {
    pub policy: Policy,
    pub url: String,
    pub name: String,
    pub own_ip: String,
    pub creator_ip: String,
    pub server_ms: Option<u32>,
    pub live: Option<crate::transport::Membership>,
    pub server: String,
    pub password_shareable: bool,
}

fn saved_urls(prefs: &Value) -> io::Result<Vec<&str>> {
    use crate::invite;
    let Some(saved) = prefs.get("rooms") else {
        return Ok(if prefs["room"] == "demo" {
            vec![invite::INVITATION]
        } else {
            vec![]
        });
    };
    saved
        .as_array()
        .ok_or_else(|| io::Error::other("Invalid network list"))?
        .iter()
        .map(|url| {
            url.as_str()
                .filter(|url| invite::canonical(url).is_some() || prefs["live"][*url].is_object())
                .ok_or_else(|| io::Error::other("Unknown network in profile"))
        })
        .collect()
}

fn parse_membership_public(raw: &Value) -> Result<crate::transport::Membership, serde_json::Error> {
    let mut sanitized = raw.clone();
    if let Some(obj) = sanitized.as_object_mut() {
        obj.remove("session_dpapi");
        obj.insert("session".into(), Value::String(String::new()));
    }
    serde_json::from_value(sanitized)
}

fn room_info(prefs: &Value, url: &str) -> Room {
    let live = serde_json::from_value::<crate::transport::Membership>(prefs["live"][url].clone()).ok();
    room_info_with_live(prefs, url, live)
}

fn room_info_with_live(
    prefs: &Value,
    url: &str,
    live: Option<crate::transport::Membership>,
) -> Room {
    use crate::invite::{ARENA, COOP, NIGHT, PINE};
    if let Some(live) = live {
        let saved_revision = prefs["saved_passwords"][url]["revision"].as_str();
        let password_shareable = live.methods.as_ref().is_some_and(|methods| {
            methods.password && saved_revision.is_some()
                && methods.password_revision.as_deref() == saved_revision
        }) && live.rows.iter().any(|row| row.node == live.node && matches!(row.role.as_str(), "owner" | "admin"));
        return Room {
            url: url.into(),
            name: live.name.clone(),
            server: live.host.clone(),
            own_ip: live.own_ip.clone(),
            creator_ip: live
                .rows
                .iter()
                .find(|r| r.role == "owner")
                .map(|r| r.ip.clone())
                .unwrap_or_default(),
            server_ms: live.server_ms,
            policy: Policy {
                admins: live
                    .rows
                    .iter()
                    .filter(|r| r.role == "admin")
                    .map(|r| r.ip.clone())
                    .collect(),
                link_disabled: live.methods.as_ref().is_some_and(|m| !m.link),
                qr: live.methods.as_ref().is_some_and(|m| m.qr),
                password: live
                    .methods
                    .as_ref()
                    .is_some_and(|m| m.password)
                    .then(String::new),
                ..Policy::default()
            },
            live: Some(live),
            password_shareable,
        };
    }
    let guest = match url {
        COOP => Some(("Кооп", "coop.example", "198.51.100.11", "198.51.100.20", 54)),
        ARENA => Some(("Арена", "arena.example", "10.42.0.11", "10.42.0.20", 42)),
        PINE => Some(("Еловый бор", "pine.example", "10.64.0.11", "10.64.0.20", 31)),
        NIGHT => Some((
            "Ночная смена",
            "night.example",
            "10.85.0.11",
            "10.85.0.20",
            67,
        )),
        _ => None,
    };
    let policy = Policy::load(prefs, url);
    if let Some((name, server, own_ip, creator_ip, server_ms)) = guest {
        Room {
            password_shareable: policy.password.is_some(),
            url: url.into(),
            live: None,
            name: policy.name.clone().unwrap_or_else(|| name.into()),
            own_ip: own_ip.into(),
            creator_ip: policy.owner.clone().unwrap_or_else(|| creator_ip.into()),
            policy,
            server_ms: Some(server_ms),
            server: server.into(),
        }
    } else {
        Room {
            password_shareable: policy.password.is_some(),
            url: url.into(),
            live: None,
            name: policy.name.clone().unwrap_or_else(|| {
                prefs["demo_name"]
                    .as_str()
                    .unwrap_or(crate::peers::ROOM_NAME)
                    .into()
            }),
            own_ip: crate::peers::SELF_IP.into(),
            creator_ip: policy
                .owner
                .clone()
                .unwrap_or_else(|| fixture_creator(prefs).into()),
            policy,
            server_ms: Some(38),
            server: "after-hours.example".into(),
        }
    }
}

fn collect_rooms(prefs: &Value, redact_session: bool) -> io::Result<Vec<Room>> {
    saved_urls(prefs)?
        .into_iter()
        .map(|url| {
            let parsed_live = if redact_session {
                parse_membership_public(&prefs["live"][url])
            } else {
                serde_json::from_value::<crate::transport::Membership>(prefs["live"][url].clone())
            };
            let live = if crate::invite::canonical(url).is_none() {
                let membership = parsed_live?;
                if membership.key() != url && membership.legacy_key() != url {
                    return Err(io::Error::other("Invalid saved network"));
                }
                Some(membership)
            } else {
                parsed_live.ok()
            };
            Ok(room_info_with_live(prefs, url, live))
        })
        .collect()
}

pub fn rooms(path: &Path) -> io::Result<Vec<Room>> {
    collect_rooms(&read(path)?, false)
}

pub fn rooms_public(path: &Path) -> io::Result<Vec<Room>> {
    collect_rooms(&read_raw(path)?, true)
}

pub struct UiSnapshot {
    pub nickname: String,
    pub rooms: Vec<Room>,
    pub options: Options,
    pub language: String,
}

pub fn ui_snapshot(path: &Path, fallback_nick: &str) -> io::Result<UiSnapshot> {
    let prefs = read_raw(path)?;
    Ok(UiSnapshot {
        nickname: nickname_from(&prefs, fallback_nick),
        rooms: collect_rooms(&prefs, true)?,
        options: options_from(&prefs)?,
        language: language_from(&prefs),
    })
}

pub fn load(path: &Path) -> io::Result<bool> {
    Ok(!saved_urls(&read_raw(path)?)?.is_empty())
}

pub fn refresh_transport(path: &Path) -> io::Result<bool> {
    let result = refresh_transport_with(path, crate::service_control::power);
    if let Err(error) = &result {
        diagnostics::failure(path, "refresh_transport", format_args!(""), error);
    }
    result
}

fn refresh_transport_with(
    path: &Path,
    service_power: impl FnOnce(bool) -> io::Result<()>,
) -> io::Result<bool> {
    let prefs = read_raw(path)?;
    if !prefs["pending_power"].is_boolean()
        && !collect_rooms(&prefs, true)?.iter().any(|r| r.live.is_some())
    {
        return Ok(false);
    }
    let _guard = transport_lock(path)?;
    let mut changed = false;
    if let Some(desired) = read_raw(path)?["pending_power"].as_bool() {
        if let PowerResult::Failed { changed, .. } = apply_power(path, desired, service_power)? {
            return Ok(changed);
        }
        changed = true;
    }
    let prefs = read_raw(path)?;
    if !collect_rooms(&prefs, true)?.iter().any(|r| r.live.is_some()) {
        return Ok(changed);
    }
    let enabled = options_from(&prefs)?.enabled;
    let started = prefs["adapter_started_at"].as_u64();
    let nick = nickname_from(&prefs, &crate::peers::windows_name());
    for room in rooms(path)? {
        let Some(mut live) = room.live else {
            continue;
        };
        let key = room.url;
        let before = serde_json::to_value(&live)?;
        let joined_nick = live.rows.iter().find(|row| row.node == live.node)
            .map_or(nick.as_str(), |row| row.nick.as_str()).to_owned();
        let result = if enabled { live.refresh(&joined_nick, path) } else { Ok(()) };
        if enabled && live.availability == crate::transport::Availability::Available {
            ssh_requests::clear_closed_keys(path, &live);
            if let Err(error) = ssh_requests::retry_revocations(path, &mut live) {
                diagnostics::failure(path, "revoke_ssh_access", format_args!(""), &error);
            }
        }
        if live.availability.membership_gone() { crate::tunnel_profile::remove(&live.id)?; }
        let adapter_available = !live.own_ip.is_empty();
        live.health = if !enabled {
            "ok"
        } else if live.availability.membership_gone() {
            "warning"
        } else if !adapter_available {
            missing_ip_health(started, unix_seconds())
        } else if result.is_err() || live.server_ms.is_none() {
            "warning"
        } else {
            "ok"
        }
        .into();
        if !enabled {
            live.own_ip.clear();
            live.server_ms = None;
        }
        if live.own_ip.is_empty() {
            for row in &mut live.rows {
                row.ping_ms = if row.node == live.node { live.server_ms } else { None };
                row.present = false;
            }
        }
        let mut next = serde_json::to_value(&live)?;
        peer_poll::retain_readings(&mut next, &before);
        if next != before {
            let mut first_ping_saved = false;
            update(path, |prefs| {
                if prefs["live"][&key]["session"] == before["session"]
                    && saved_urls(prefs)?.contains(&key.as_str())
                    && prefs["power"].as_bool().unwrap_or(true) == enabled
                {
                    first_ping_saved = prefs["live"][&key]["server_ms"].is_null()
                        && next["server_ms"].is_number();
                    peer_poll::retain_readings(&mut next, &prefs["live"][&key]);
                    prefs["live"][&key] = next;
                    changed = true;
                }
                Ok(())
            })?;
            if first_ping_saved {
                let _ = crate::changed::notify();
            }
        }
        if enabled && result.is_ok() && live.availability == crate::transport::Availability::Available {
            ssh_requests::restore_grants(path, &live);
        }
    }
    Ok(changed)
}

fn transport_lock(path: &Path) -> io::Result<fs::File> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("No settings directory"))?;
    fs::create_dir_all(dir)?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("transport.lock"))?;
    file.lock()?;
    Ok(file)
}

fn store_urls(prefs: &mut Value, urls: Value) {
    prefs["rooms"] = urls;
    if let Some(obj) = prefs.as_object_mut() {
        obj.remove("room");
    }
}

fn open_room(path: &Path, url: &str, allow_join: bool) -> io::Result<()> {
    if !allow_join && read_raw(path)?["live"][url].is_object() {
        return update(path, |prefs| select_url(prefs, url, false));
    }
    let qr = url.trim().ends_with("?via=qr");
    let url = crate::invite::canonical(url)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Unknown invitation"))?;
    update(path, |prefs| {
        let p = Policy::load(prefs, url);
        if allow_join && (if qr { !p.qr } else { p.link_disabled }) {
            return Err(io::Error::other("This invitation is disabled"));
        }
        select_url(prefs, url, allow_join)
    })
}
fn select_url(prefs: &mut Value, url: &str, allow_join: bool) -> io::Result<()> {
    let mut urls = saved_urls(prefs)?;
    if !allow_join && !urls.contains(&url) {
        return Err(io::Error::other("You have left this network"));
    }
    urls.retain(|&saved| saved != url);
    urls.insert(0, url);
    let saved = serde_json::json!(urls);
    store_urls(prefs, saved);
    Ok(())
}

pub fn queue_invite(path: &Path, url: &str) -> io::Result<()> {
    if !crate::invite::accepts_invite(url) {
        return Err(io::Error::other("Unknown invitation"));
    }
    update(path, |prefs| {
        let mut queued: Vec<String> = serde_json::from_value(
            prefs
                .get("launch_invites")
                .cloned()
                .unwrap_or_else(|| serde_json::json!([])),
        )?;
        let url = url.trim();
        if !queued.iter().any(|item| item == url) {
            if queued.len() >= 16 {
                return Err(io::Error::other("Too many pending invitations"));
            }
            queued.push(url.to_owned());
        }
        prefs["launch_invites"] = serde_json::to_value(queued)?;
        Ok(())
    })
}

pub fn take_invite(path: &Path) -> io::Result<Option<String>> {
    if read_raw(path)?.get("launch_invites").is_none() {
        return Ok(None);
    }
    let mut next = None;
    update(path, |prefs| {
        if let Some(items) = prefs["launch_invites"].as_array_mut() {
            if !items.is_empty() {
                next = items.remove(0).as_str().map(str::to_owned);
            }
            if items.is_empty() {
                prefs.as_object_mut().unwrap().remove("launch_invites");
            }
        }
        Ok(())
    })?;
    Ok(next)
}

#[derive(Clone, Copy)]
pub enum JoinStage {
    Access = 1,
    Device,
    Approval,
    Address,
}

pub fn join(path: &Path, url: &str) -> io::Result<()> {
    join_with_progress(path, url, true, &|_| {})
}

pub fn join_headless(path: &Path, url: &str) -> io::Result<()> {
    join_with_progress(path, url, false, &|_| {})
}

pub fn join_with_progress(
    path: &Path,
    url: &str,
    allow_setup_prompt: bool,
    progress: &dyn Fn(JoinStage),
) -> io::Result<()> {
    join_log::run(
        path,
        if allow_setup_prompt {
            "link"
        } else {
            "headless_link"
        },
        progress,
        |notify| join_link(path, url, notify),
    )
}

fn join_link(
    path: &Path,
    url: &str,
    progress: &dyn Fn(JoinStage),
) -> io::Result<()> {
    progress(JoinStage::Access);
    if let Some((host, token)) = crate::invite::instance_link(url) {
        join_log::operation("lock_transport");
        let _guard = transport_lock(path)?;
        join_log::operation("read_settings");
        if !options(path)?.enabled {
            return Err(io::Error::other("Langate is disabled"));
        }
        let mut live = crate::transport::bootstrap(host, token, progress)?;
        let key = live.key();
        let prefs = read(path)?;
        let returning = prefs["live"][&key].is_object();
        join_log::operation("save_pending_membership");
        update(path, |prefs| {
            if let Some(prev) = prefs["live"][&key]
                .as_object()
                .or_else(|| prefs["pending"][&key].as_object())
            {
                let prev: crate::transport::Membership =
                    serde_json::from_value(Value::Object(prev.clone()))?;
                live.session = prev.session;
                live.node = prev.node;
            }
            prefs["pending"][&key] = serde_json::to_value(&live)?;
            Ok(())
        })?;
        join_log::operation("read_nickname");
        let nick = nickname(path, &crate::peers::windows_name())?;
        if let Err(error) = live.enroll(token, &nick, path, returning, progress) {
            if !returning && live.assigned_ip.is_some() {
                join_log::rollback(|| crate::tunnel_profile::remove(&live.id));
            }
            return Err(error);
        }
        join_log::operation("save_membership");
        return update(path, |prefs| {
            prefs["live"][&key] = serde_json::to_value(live)?;
            prefs["pending"].as_object_mut().map(|p| p.remove(&key));
            select_url(prefs, &key, true)
        });
    }
    join_log::operation("open_invitation");
    open_room(path, url, true)
}
pub fn select(path: &Path, url: &str) -> io::Result<()> {
    open_room(path, url, false)
}

pub fn save(path: &Path, joined: bool) -> io::Result<()> {
    if joined {
        return join(path, crate::invite::INVITATION);
    }
    leave(path, None)
}

pub fn leave(path: &Path, target: Option<&str>) -> io::Result<()> {
    let _guard = transport_lock(path)?;
    update(path, |prefs| {
        let mut urls: Vec<String> = saved_urls(prefs)?.into_iter().map(str::to_owned).collect();
        if let Some(target) = target.or_else(|| urls.first().map(String::as_str)) {
            if let Ok(live) = serde_json::from_value::<crate::transport::Membership>(
                prefs["live"][target].clone(),
            ) {
                if !live.availability.membership_gone() { live.leave_group()?; }
                crate::tunnel_profile::remove(&live.id)?;
                prefs["live"].as_object_mut().map(|v| v.remove(target));
            }
            let removed = target.to_owned();
            if let Some(entries) = prefs["saved_passwords"].as_object_mut() {
                entries.remove(target);
            }
            urls.retain(|url| url != &removed);
        }
        let saved = serde_json::json!(urls);
        store_urls(prefs, saved);
        Ok(())
    })
}

pub struct Options {
    pub enabled: bool,
    pub autoconnect: bool,
    pub autoupdate: bool,
    pub p2p: bool,
    pub health: String,
}

#[cfg(test)]
#[test]
fn partial_network_failure_preserves_other_connections() {
    assert_eq!(connection_health(["critical", "ok"].into_iter()), "warning");
    assert_eq!(
        connection_health(["critical", "critical"].into_iter()),
        "critical"
    );
    assert_eq!(connection_health(["warning"].into_iter()), "warning");
    assert_eq!(connection_health(["ok"].into_iter()), "ok");
}

pub fn options(path: &Path) -> io::Result<Options> {
    options_from(&read_raw(path)?)
}

fn options_from(prefs: &Value) -> io::Result<Options> {
    let urls = saved_urls(prefs)?;
    let mut live = urls
        .into_iter()
        .filter(|key| prefs["live"][*key].is_object())
        .map(|key| prefs["live"][key]["health"].as_str().unwrap_or("ok"))
        .peekable();
    let health = if prefs["power_failure_reported"] == true && prefs["pending_power"].is_boolean() {
        "critical"
    } else if live.peek().is_some() {
        connection_health(live)
    } else {
        prefs["demo_health"].as_str().unwrap_or("ok")
    };
    Ok(Options {
        enabled: prefs["power"].as_bool().unwrap_or(true),
        autoconnect: prefs["autoconnect"].as_bool().unwrap_or(true),
        health: health.to_owned(),
        autoupdate: prefs["autoupdate"].as_bool().unwrap_or(false),
        p2p: prefs["p2p"].as_bool().unwrap_or(true),
    })
}

fn connection_health<'a>(states: impl Iterator<Item = &'a str>) -> &'static str {
    let mut healthy = 0;
    let mut starting = 0;
    let mut critical = 0;
    let mut warning = 0;
    for state in states {
        match state {
            "starting" => starting += 1,
            "critical" => critical += 1,
            "warning" => warning += 1,
            _ => healthy += 1,
        }
    }
    if starting > 0 && healthy + critical == 0 {
        "starting"
    } else if critical > 0 && warning + healthy + starting == 0 {
        "critical"
    } else if warning + critical + starting > 0 {
        "warning"
    } else {
        "ok"
    }
}

pub fn set_option(path: &Path, key: &str, value: bool) -> io::Result<()> {
    if key == "autostart" {
        return crate::startup::set(value);
    }
    if !matches!(key, "power" | "autoconnect" | "autoupdate" | "p2p") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unknown setting",
        ));
    }
    if key == "power" {
        return match request_power(path, value, crate::service_control::power)? {
            PowerResult::Applied => Ok(()),
            PowerResult::Failed { error, .. } => Err(error),
        };
    }
    update(path, |prefs| {
        prefs[key] = Value::Bool(value);
        Ok(())
    })?;
    if key == "p2p" {
        crate::tunnel_profile::update_p2p_current_user(value)?;
    }
    Ok(())
}

enum PowerResult {
    Applied,
    Failed { error: io::Error, changed: bool },
}

fn request_power(
    path: &Path,
    value: bool,
    service_power: impl FnOnce(bool) -> io::Result<()>,
) -> io::Result<PowerResult> {
    let _guard = transport_lock(path)?;
    update(path, |prefs| {
        prefs["pending_power"] = Value::Bool(value);
        prefs.as_object_mut().unwrap().remove("power_failure_reported");
        Ok(())
    })?;
    apply_power(path, value, service_power)
}

// Отдельный результат команды сохраняет возможность повторить её после отказа службы.
fn apply_power(
    path: &Path,
    value: bool,
    service_power: impl FnOnce(bool) -> io::Result<()>,
) -> io::Result<PowerResult> {
    let prefs = read_raw(path)?;
    let networks = collect_rooms(&prefs, true)?;
    let previously_failed = prefs["power_failure_reported"] == true;
    let desired = if value { "on" } else { "off" };
    if (networks.is_empty() || networks.iter().any(|room| room.live.is_some()))
        && let Err(error) = service_power(value)
    {
        diagnostics::failure(path, "service_power", format_args!(" desired={desired}"), &error);
        let changed = !previously_failed;
        if changed {
            update_raw(path, |prefs| {
                prefs["power_failure_reported"] = Value::Bool(true);
                Ok(())
            })?;
        }
        return Ok(PowerResult::Failed { error, changed });
    }
    update_raw(path, |prefs| {
        if value {
            mark_adapter_start(prefs);
        }
        prefs["power"] = Value::Bool(value);
        let prefs = prefs.as_object_mut().unwrap();
        prefs.remove("pending_power");
        prefs.remove("power_failure_reported");
        Ok(())
    })?;
    if previously_failed {
        diagnostics::record(path, format_args!("operation=service_power desired={desired} result=recovered"));
    }
    Ok(PowerResult::Applied)
}

pub fn set_demo_health(path: &Path, health: &str) -> io::Result<()> {
    if !matches!(health, "ok" | "warning" | "critical") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Supported states: ok, warning, critical",
        ));
    }
    write_field(path, "demo_health", health)
}

pub fn start_session(path: &Path) -> io::Result<()> {
    let result = start_session_with(path, crate::service_control::power);
    if let Err(error) = &result {
        diagnostics::failure(path, "prepare_session", format_args!(""), error);
    }
    result
}

fn start_session_with(
    path: &Path,
    service_power: impl FnOnce(bool) -> io::Result<()>,
) -> io::Result<()> {
    if membership_sessions::needs_migration(&read_raw(path)?) {
        update(path, |_| Ok(()))?;
    }
    let options = options(path)?;
    if !options.autoconnect {
        // Отказ службы виден в интерфейсе, фоновая синхронизация продолжит попытки.
        request_power(path, false, service_power)?;
    } else if options.enabled && read_raw(path)?["live"].is_object() {
        update(path, |prefs| {
            if prefs["power"].as_bool() == Some(false) || prefs["pending_power"].is_boolean() {
                return Ok(());
            }
            if saved_urls(prefs)?.into_iter().any(|url| {
                let membership = &prefs["live"][url];
                membership.is_object()
                    && !matches!(membership["availability"].as_str(), Some("deleted" | "denied"))
            }) {
                // Фоновая синхронизация запустит службу перед первым обновлением сети.
                prefs["pending_power"] = Value::Bool(true);
                mark_adapter_start(prefs);
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn missing_ip_health(started: Option<u64>, now: u64) -> &'static str {
    if started.and_then(|start| now.checked_sub(start)).is_some_and(|age| age < 30) {
        "starting"
    } else {
        "critical"
    }
}

fn mark_adapter_start(prefs: &mut Value) {
    if let Some(live) = prefs.get_mut("live").and_then(Value::as_object_mut) {
        for network in live.values_mut() {
            if matches!(network["availability"].as_str(), Some("denied" | "deleted")) {
                network["health"] = "warning".into();
            } else if network["health"] == "critical" {
                network["health"] = "starting".into();
            }
        }
        prefs["adapter_started_at"] = unix_seconds().into();
    }
}

pub fn nickname(path: &Path, fallback: &str) -> io::Result<String> {
    Ok(nickname_from(&read_raw(path)?, fallback))
}

fn nickname_from(prefs: &Value, fallback: &str) -> String {
    prefs["nickname"].as_str().unwrap_or(fallback).to_owned()
}

fn validated_name(name: &str, limit: usize) -> io::Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > limit || name.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            if limit == 32 {
                "Enter between 1 and 32 visible characters"
            } else {
                "Enter between 1 and 64 visible characters"
            },
        ));
    }
    Ok(name)
}

pub fn save_nickname(path: &Path, name: &str) -> io::Result<()> {
    write_field(path, "nickname", validated_name(name, 32)?)
}

pub fn needs_welcome(path: &Path) -> io::Result<bool> {
    Ok(!read_raw(path)?["nickname"].is_string())
}

pub fn complete_welcome(path: &Path, name: &str) -> io::Result<()> {
    save_nickname(path, name)
}

pub fn room_name(path: &Path) -> io::Result<String> {
    let prefs = read_raw(path)?;
    let url = saved_urls(&prefs)?
        .first()
        .copied()
        .unwrap_or(crate::invite::INVITATION);
    let live = parse_membership_public(&prefs["live"][url]).ok();
    Ok(room_info_with_live(&prefs, url, live).name)
}

// В локальной модели адрес закреплён за участником и сохраняется при смене ника.
fn fixture_creator(prefs: &Value) -> &str {
    prefs["demo_creator_ip"]
        .as_str()
        .unwrap_or(crate::peers::SELF_IP)
}

pub fn rename_room(path: &Path, name: &str) -> io::Result<()> {
    rename_selected(path, None, name)
}

pub fn rename_selected(path: &Path, expected: Option<&str>, name: &str) -> io::Result<()> {
    if let Some(r) = rooms(path)?.first().filter(|r| r.live.is_some()) {
        if expected.is_some_and(|key| key != r.url) {
            return Err(io::Error::other("The selected network has changed"));
        }
        return network_action(path, &r.url, "name", name);
    }
    update(path, |prefs| {
        let urls = saved_urls(prefs)?;
        let Some(&url) = urls.first() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "You are not a member of a network",
            ));
        };
        if expected.is_some_and(|id| id != url) {
            return Err(io::Error::other("The selected network has changed"));
        }
        let room = room_info(prefs, url);
        if !room.manages() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Network management permission required",
            ));
        }
        let mut p = room.policy;
        p.name = Some(validated_name(name, 64)?.into());
        let key = url.to_owned();
        prefs["network_settings"][key] = serde_json::to_value(p)?;
        Ok(())
    })
}

pub fn tray_mode(path: &Path) -> io::Result<String> {
    Ok(read_raw(path)?["tray_icon"].as_str().unwrap_or("green").into())
}

pub fn save_tray_mode(path: &Path, mode: &str) -> io::Result<()> {
    if !matches!(mode, "green" | "ping" | "system") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Icon mode: green, ping or system",
        ));
    }
    write_field(path, "tray_icon", mode)
}

pub fn language(path: &Path) -> io::Result<String> {
    Ok(language_from(&read_raw(path)?))
}

fn language_from(prefs: &Value) -> String {
    prefs["language"]
        .as_str()
        .filter(|v| crate::i18n::supports(v))
        .unwrap_or("ru")
        .to_owned()
}

pub fn save_language(path: &Path, code: &str) -> io::Result<()> {
    if !crate::i18n::supports(code) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unsupported language",
        ));
    }
    write_field(path, "language", code)
}

fn read_ssh_notice_ids(prefs: &Value) -> BTreeSet<String> {
    prefs["read_ssh_notices"].as_array().into_iter().flatten()
        .filter_map(Value::as_str).map(str::to_owned).collect()
}

pub fn read_ssh_notices(path: &Path) -> io::Result<BTreeSet<String>> {
    Ok(read_ssh_notice_ids(&read_raw(path)?))
}

pub fn mark_ssh_notices_read(
    path: &Path,
    ids: impl IntoIterator<Item = String>,
) -> io::Result<BTreeSet<String>> {
    let mut read = BTreeSet::new();
    update(path, |prefs| {
        read = read_ssh_notice_ids(prefs);
        read.extend(ids);
        prefs["read_ssh_notices"] = serde_json::to_value(&read)?;
        Ok(())
    })?;
    Ok(read)
}

fn write_field(path: &Path, key: &str, text: &str) -> io::Result<()> {
    update(path, |prefs| {
        prefs[key] = Value::from(text);
        Ok(())
    })
}

fn update(path: &Path, change: impl FnOnce(&mut Value) -> io::Result<()>) -> io::Result<()> {
    update_mode(path, true, change)
}

pub(super) fn update_raw(
    path: &Path,
    change: impl FnOnce(&mut Value) -> io::Result<()>,
) -> io::Result<()> {
    update_mode(path, false, change)
}

fn update_mode(
    path: &Path,
    decrypt_sessions: bool,
    change: impl FnOnce(&mut Value) -> io::Result<()>,
) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("No settings directory"))?;
    fs::create_dir_all(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("prefs.lock"))?;
    lock.lock()?;
    let mut value = read_raw(path)?;
    if !value.is_object() {
        return Err(io::Error::other("Invalid settings"));
    }
    let sessions = if decrypt_sessions {
        Some(membership_sessions::Sessions::decrypt(&mut value)?)
    } else {
        None
    };
    change(&mut value)?;
    if let Some(sessions) = sessions {
        membership_sessions::migrate_legacy_room_keys(&mut value);
        sessions.encrypt(&mut value)?;
    }

    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut file, &value)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_poll_recovers_after_timeout_and_records_both_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let url = "langate://example.org/networks/1234";
        let network = serde_json::json!({"host":"example.org","id":"1234","name":"Test","node":"me",
            "session":"private-secret","own_ip":"10.1.2.3","availability":"unreachable","rows":[
                {"node":"me","nick":"A","ip":"10.1.2.3","present":true,"ping_ms":37},
                {"node":"other","nick":"B","ip":"10.1.2.4","present":false}]});
        fs::write(&path, serde_json::json!({"rooms":[url],"live":{(url):network}}).to_string()).unwrap();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        assert!(peer_poll::poll_with(&path, |_, _| {
            if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                Err(crate::transport::PingError::Send(11010))
            } else { Ok(27) }
        }).unwrap());
        let rows = &read(&path).unwrap()["live"][url]["rows"];
        assert_eq!(rows[0]["ping_ms"], 37);
        assert_eq!(rows[1]["ping_ms"], 27);
        let log = fs::read_to_string(dir.path().join("peer-ping.log")).unwrap();
        assert!(log.contains("attempt=1") && log.contains("timeout") && log.contains("11010"));
        assert!(log.contains("attempt=2") && log.contains("rtt_ms=27"));
        assert!(!log.contains("private-secret"));
        assert!(rooms(&path).unwrap()[0].participants("A")[1].online);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        assert!(peer_poll::poll_with(&path, |_, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(crate::transport::PingError::Status(11010))
        }).unwrap());
        assert_eq!(calls.into_inner(), 2);
        assert!(read(&path).unwrap()["live"][url]["rows"][1]["ping_ms"].is_null());
        assert!(!rooms(&path).unwrap()[0].participants("A")[1].online);
    }

    #[test]
    fn rooms_public_and_ui_snapshot_skip_dpapi_and_redact_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let plain_url = "langate://example.org/networks/plain";
        let dpapi_url = "langate://example.org/networks/dpapi";
        let legacy_url = "langate://example.org/networks/legacy";
        let prefs = serde_json::json!({
            "nickname": "Mira",
            "language": "en",
            "power": false,
            "rooms": [plain_url, dpapi_url, legacy_url],
            "live": {
                (plain_url): {"host":"example.org","id":"plain","name":"Plain","node":"me","session":"plain-secret","server_ms":19,"rows":[]},
                (dpapi_url): {"host":"example.org","id":"dpapi","name":"Sealed","node":"me","session":"","session_dpapi":"not-valid-dpapi","server_ms":24,"rows":[]},
                (legacy_url): {"host":"example.org","id":"legacy","name":"Envelope","node":"me","session":{"dpapi":"not-valid-dpapi"},"server_ms":31,"rows":[]},
            }
        });
        fs::write(&path, prefs.to_string()).unwrap();

        assert!(rooms(&path).is_err());

        let public = rooms_public(&path).unwrap();
        assert_eq!(public.len(), 3);
        assert_eq!(public.iter().map(|r| r.server_ms).collect::<Vec<_>>(), [Some(19), Some(24), Some(31)]);
        for room in &public {
            assert_eq!(room.live.as_ref().unwrap().session, "");
        }

        let snap = ui_snapshot(&path, "fallback").unwrap();
        assert_eq!(snap.nickname, "Mira");
        assert_eq!(snap.language, "en");
        assert!(!snap.options.enabled);
        assert_eq!(snap.rooms.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(), [plain_url, dpapi_url, legacy_url]);
        for room in &snap.rooms {
            assert_eq!(room.live.as_ref().unwrap().session, "");
        }
    }

    #[test]
    fn room_name_apply_power_and_refresh_precheck_skip_dpapi() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let dpapi_url = "langate://example.org/networks/dpapi";
        let legacy_url = "langate://example.org/networks/legacy";

        let sealed_live = serde_json::json!({
            "host": "example.org", "id": "dpapi", "name": "Sealed", "node": "me",
            "session": "", "session_dpapi": "not-valid-dpapi", "health": "critical", "rows": []
        });
        let legacy_live = serde_json::json!({
            "host": "example.org", "id": "legacy", "name": "Envelope", "node": "me",
            "session": {"dpapi": "not-valid-dpapi"}, "rows": []
        });
        fs::write(
            &path,
            serde_json::json!({
                "rooms": [dpapi_url, legacy_url],
                "live": { (dpapi_url): sealed_live, (legacy_url): legacy_live }
            })
            .to_string(),
        )
        .unwrap();
        // Невалидный DPAPI-конверт гарантирует, что любой вызов расшифровки завершится ошибкой.
        assert!(rooms(&path).is_err());
        assert_eq!(room_name(&path).unwrap(), "Sealed");

        fs::write(
            &path,
            serde_json::json!({
                "rooms": [legacy_url],
                "live": { (legacy_url): legacy_live }
            })
            .to_string(),
        )
        .unwrap();
        assert!(rooms(&path).is_err());
        assert_eq!(room_name(&path).unwrap(), "Envelope");

        fs::write(
            &path,
            serde_json::json!({
                "rooms": [crate::invite::COOP],
                "pending": { (dpapi_url): sealed_live }
            })
            .to_string(),
        )
        .unwrap();
        assert!(rooms(&path).is_err());
        assert_eq!(room_name(&path).unwrap(), "Кооп");
        assert!(!refresh_transport_with(&path, |_| unreachable!("service_power must not run")).unwrap());

        fs::write(
            &path,
            serde_json::json!({
                "power": true,
                "pending_power": false,
                "rooms": [],
                "pending": { (dpapi_url): sealed_live }
            })
            .to_string(),
        )
        .unwrap();
        assert!(rooms(&path).is_err());
        let mut saw_power = None;
        assert!(refresh_transport_with(&path, |enabled| {
            saw_power = Some(enabled);
            Ok(())
        })
        .unwrap());
        assert_eq!(saw_power, Some(false));
        assert!(!options(&path).unwrap().enabled);
        let stored = read_raw(&path).unwrap();
        assert!(stored["pending_power"].is_null());
        assert_eq!(stored["pending"][dpapi_url]["session_dpapi"], "not-valid-dpapi");

        fs::write(
            &path,
            serde_json::json!({
                "power": false,
                "pending_power": true,
                "rooms": [dpapi_url],
                "live": { (dpapi_url): sealed_live }
            })
            .to_string(),
        )
        .unwrap();
        assert!(rooms(&path).is_err());
        let deny = |enabled: bool| {
            assert!(enabled);
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        };
        assert!(refresh_transport_with(&path, deny).unwrap());
        assert_eq!(options(&path).unwrap().health, "critical");
        assert_eq!(read_raw(&path).unwrap()["live"][dpapi_url]["session_dpapi"], "not-valid-dpapi");
        assert!(!refresh_transport_with(&path, deny).unwrap());

        assert!(matches!(
            apply_power(&path, true, |enabled| {
                assert!(enabled);
                Ok(())
            })
            .unwrap(),
            PowerResult::Applied
        ));
        let after_power = read_raw(&path).unwrap();
        assert_eq!(after_power["power"], true);
        assert!(after_power["pending_power"].is_null());
        assert_eq!(after_power["live"][dpapi_url]["health"], "starting");
        assert_eq!(after_power["live"][dpapi_url]["session_dpapi"], "not-valid-dpapi");

        // Сам цикл синхронизации живых комнат по-прежнему расшифровывает токен через rooms().
        assert!(refresh_transport_with(&path, |_| unreachable!("pending_power is cleared")).is_err());

        let real_live = serde_json::json!({
            "host": "example.org", "id": "dpapi", "name": "RealSealed", "node": "me",
            "session": "private-live-token", "health": "critical", "rows": []
        });
        fs::write(
            &path,
            serde_json::json!({
                "power": false,
                "rooms": [dpapi_url],
                "live": { (dpapi_url): real_live }
            })
            .to_string(),
        )
        .unwrap();
        start_session(&path).unwrap();
        let before_dpapi = read_raw(&path).unwrap()["live"][dpapi_url]["session_dpapi"].clone();
        assert!(before_dpapi.as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(room_name(&path).unwrap(), "RealSealed");
        assert!(matches!(
            apply_power(&path, true, |_| Ok(())).unwrap(),
            PowerResult::Applied
        ));
        assert_eq!(
            read_raw(&path).unwrap()["live"][dpapi_url]["session_dpapi"],
            before_dpapi
        );
        assert_eq!(
            rooms(&path).unwrap()[0].live.as_ref().unwrap().session,
            "private-live-token"
        );
    }

    #[test]
    fn restarting_with_a_saved_network_queues_service_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        fs::write(&path, r#"{"rooms":["local"],"live":{"local":{"health":"critical"}}}"#).unwrap();
        start_session(&path).unwrap();
        assert_eq!(read(&path).unwrap()["pending_power"].as_bool(), Some(true));
        assert_eq!(options(&path).unwrap().health, "starting");
        assert_eq!(missing_ip_health(Some(100), 129), "starting");
        assert_eq!(missing_ip_health(Some(100), 130), "critical");
        assert_eq!(missing_ip_health(None, 129), "critical");
    }

    #[test]
    fn startup_service_failure_reaches_the_ui_and_keeps_the_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let url = "langate://example.org/networks/1234";
        let live = serde_json::json!({"host":"example.org","id":"1234","node":"me",
            "name":"Test","session":"private-token","health":"critical"});
        fs::write(&path, serde_json::json!({"rooms":[url],"live":{(url):live}}).to_string()).unwrap();
        start_session(&path).unwrap();
        assert_eq!(options(&path).unwrap().health, "starting");

        let deny = |enabled: bool| {
            assert!(enabled);
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "private-service-detail"))
        };
        assert!(refresh_transport_with(&path, deny).unwrap());
        assert_eq!(options(&path).unwrap().health, "critical");
        assert_eq!(read(&path).unwrap()["pending_power"], true);
        assert!(!refresh_transport_with(&path, deny).unwrap());

        let log = fs::read_to_string(dir.path().join("transport.log")).unwrap();
        assert!(log.contains("operation=service_power desired=on result=failed kind=PermissionDenied"));
        assert!(!log.contains("private-"));
    }

    #[test]
    fn a_service_retry_that_succeeds_clears_the_error_while_preserving_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        save_nickname(&path, "Mira").unwrap();
        set_option(&path, "autoconnect", false).unwrap();
        start_session_with(&path, |enabled| {
            assert!(!enabled);
            Err(io::Error::from_raw_os_error(5))
        }).unwrap();
        let prefs = options(&path).unwrap();
        assert!(prefs.enabled);
        assert_eq!(prefs.health, "critical");
        assert!(refresh_transport_with(&path, |enabled| {
            assert!(!enabled);
            Ok(())
        }).unwrap());
        let prefs = options(&path).unwrap();
        assert!(!prefs.enabled);
        assert_eq!(prefs.health, "ok");
        assert_eq!(nickname(&path, "").unwrap(), "Mira");
        let log = fs::read_to_string(dir.path().join("transport.log")).unwrap();
        assert!(log.contains("operation=service_power desired=off result=failed kind=PermissionDenied win32=5"));
        assert!(log.contains("operation=service_power desired=off result=recovered"));
    }

    #[test]
    fn legacy_membership_session_is_protected_on_startup_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let url = "langate://example.org/networks/1234";
        let live = serde_json::json!({"host":"example.org","id":"1234","node":"me",
            "name":"Test","session":"private-membership-token"});
        let prefs = serde_json::json!({"power":false,"rooms":[url],"live":{(url):live}});
        fs::write(&path, prefs.to_string()).unwrap();

        start_session(&path).unwrap();
        let stored = fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("private-membership-token"));
        assert_eq!(rooms(&path).unwrap()[0].live.as_ref().unwrap().session, "private-membership-token");

        save_nickname(&path, "Mira").unwrap();
        let before: Value = serde_json::from_str(&stored).unwrap();
        let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(before["live"][url], after["live"][url]);
        assert_eq!(rooms(&path).unwrap()[0].live.as_ref().unwrap().session, "private-membership-token");
    }

    #[test]
    fn upgrade_protects_incomplete_joins_and_keeps_the_legacy_room_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let url = "langate://example.org/networks/1234";
        let member = serde_json::json!({"host":"example.org","id":"1234","node":"me",
            "name":"Test","session":"private-saved-token"});
        let mut pending = member.clone();
        pending["session"] = "private-pending-token".into();
        let prefs = serde_json::json!({"power":false,"rooms":[url],
            "live":{(url):member},"pending":{(url):pending}});
        fs::write(&path, prefs.to_string()).unwrap();

        start_session(&path).unwrap();
        let stored = fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("private-"));
        let disk: Value = serde_json::from_str(&stored).unwrap();
        let old: crate::transport::Membership = serde_json::from_value(disk["live"][url].clone()).unwrap();
        assert_eq!(old.key(), url);
        assert!(old.session.is_empty());
        assert_eq!(read(&path).unwrap()["pending"][url]["session"], "private-pending-token");
    }

    #[test]
    fn a_copied_membership_envelope_is_not_accepted_for_another_network() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let source = "langate://example.org/networks/1234";
        let target = "langate://example.org/networks/4321";
        let live = serde_json::json!({"host":"example.org","id":"1234","node":"me",
            "name":"Test","session":"original-token"});
        let mut prefs = serde_json::json!({"power":false,"rooms":[source],"live":{(source):live}});
        fs::write(&path, prefs.to_string()).unwrap();
        start_session(&path).unwrap();

        prefs = read_raw(&path).unwrap();
        let mut copy = prefs["live"][source].clone();
        copy["id"] = "4321".into();
        prefs["live"][target] = copy;
        prefs["rooms"] = serde_json::json!([source, target]);
        let bytes = serde_json::to_vec(&prefs).unwrap();
        fs::write(&path, &bytes).unwrap();

        assert!(rooms(&path).is_err());
        assert!(save_nickname(&path, "Mira").is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn restarting_only_queues_service_start_for_enabled_saved_memberships() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        for fixture in [
            r#"{"power":false,"rooms":["local"],"live":{"local":{}}}"#,
            r#"{"rooms":[],"live":{"local":{}}}"#,
            r#"{"rooms":["local"],"live":{"local":{"availability":"deleted"}}}"#,
            r#"{"rooms":["local"],"live":{"local":{"availability":"denied"}}}"#,
        ] {
            fs::write(&path, fixture).unwrap();
            start_session(&path).unwrap();
            assert!(read(&path).unwrap()["pending_power"].is_null(), "{fixture}");
        }
        fs::write(&path, r#"{"pending_power":false,"rooms":["local"],"live":{"local":{}}}"#).unwrap();
        start_session(&path).unwrap();
        assert_eq!(read(&path).unwrap()["pending_power"].as_bool(), Some(false));
    }

    #[test]
    fn external_invitations_are_validated_deduplicated_and_taken_once_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        assert!(queue_invite(&path, "not an invitation").is_err());
        for url in [
            crate::invite::COOP,
            crate::invite::COOP,
            crate::invite::ARENA,
        ] {
            queue_invite(&path, url).unwrap();
        }
        assert_eq!(
            take_invite(&path).unwrap().as_deref(),
            Some(crate::invite::COOP)
        );
        assert_eq!(
            take_invite(&path).unwrap().as_deref(),
            Some(crate::invite::ARENA)
        );
        assert!(take_invite(&path).unwrap().is_none());
    }

    #[test]
    fn language_survives_reopen_and_unknown_choices_preserve_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        save_nickname(&path, "Mira").unwrap();
        assert_eq!(language(&path).unwrap(), "ru");
        save_language(&path, "en").unwrap();
        assert!(save_language(&path, "missing").is_err());
        assert_eq!(language(&path).unwrap(), "en");
        assert_eq!(nickname(&path, "").unwrap(), "Mira");
    }

    #[test]
    fn all_rooms_and_last_view_survive_power_cycle_and_reopen() {
        use crate::invite::{COOP, INVITATION};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        fs::write(
            &path,
            r#"{"room":"demo","demo_name":"Вечер","nickname":"Я"}"#,
        )
        .unwrap();
        join(&path, COOP).unwrap();
        join(&path, COOP).unwrap();
        set_option(&path, "power", false).unwrap();
        start_session(&path).unwrap();
        set_option(&path, "power", true).unwrap();
        let saved = rooms(&path).unwrap();
        assert_eq!(
            saved.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(),
            [COOP, INVITATION]
        );
        assert_eq!(saved[1].name, "Вечер");
        assert_ne!(saved[0].own_ip, saved[1].own_ip);
        save(&path, false).unwrap();
        assert_eq!(rooms(&path).unwrap()[0].url, INVITATION);
        assert_eq!(rooms(&path).unwrap().len(), 1);
    }

    #[test]
    fn each_rail_fixture_joins_with_its_own_server_and_roster() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        for (slug, server, ip) in [
            ("arena", "arena.example", "10.42.0.11"),
            ("pine", "pine.example", "10.64.0.11"),
            ("night", "night.example", "10.85.0.11"),
        ] {
            let url = format!("uplink://join/{slug}");
            join(&path, &url).unwrap();
            let room = &rooms(&path).unwrap()[0];
            assert_eq!((room.server.as_str(), room.own_ip.as_str()), (server, ip));
            let roster = crate::peers::room_members(&room.url, "Я");
            assert!(roster.iter().any(|p| p.own && p.ip == ip));
            assert!(roster.iter().any(|p| p.ip == room.creator_ip));
        }
    }

    #[test]
    fn power_and_startup_policy_preserve_membership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        save(&path, true).unwrap();
        assert!(options(&path).unwrap().enabled);
        set_option(&path, "power", false).unwrap();
        start_session(&path).unwrap();
        assert!(!options(&path).unwrap().enabled);
        assert!(load(&path).unwrap());
        set_option(&path, "power", true).unwrap();
        set_option(&path, "autoconnect", false).unwrap();
        assert!(options(&path).unwrap().enabled);
        start_session(&path).unwrap();
        assert!(!options(&path).unwrap().enabled);
        assert!(load(&path).unwrap());
        set_option(&path, "autoupdate", true).unwrap();
        assert!(options(&path).unwrap().autoupdate);
    }

    #[test]
    fn only_joined_creator_can_rename_the_fixture_room() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        assert_eq!(room_name(&path).unwrap(), crate::peers::ROOM_NAME);
        assert!(rename_room(&path, "Четверг").is_err());
        save(&path, true).unwrap();
        rename_room(&path, "  Четверг  ").unwrap();
        save(&path, false).unwrap();
        save(&path, true).unwrap();
        assert_eq!(room_name(&path).unwrap(), "Четверг");
        assert!(rename_room(&path, " ").is_err());
        write_field(&path, "demo_creator_ip", "192.0.2.10").unwrap();
        assert_eq!(
            rename_room(&path, "Пятница").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(room_name(&path).unwrap(), "Четверг");
    }

    #[test]
    fn opens_existing_rune_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        fs::write(&path, r#"{"room":"demo","other":42}"#).unwrap();
        assert!(load(&path).unwrap());
        save(&path, false).unwrap();
        assert!(!load(&path).unwrap());
        assert_eq!(read(&path).unwrap()["other"], 42);
        save(&path, true).unwrap();
        assert!(load(&path).unwrap());
    }

    #[test]
    fn legacy_uplink_profile_directory_migrates_atomically_to_langate() {
        let root = tempfile::tempdir().unwrap();
        let legacy_dir = root.path().join("Uplink");
        let primary_dir = root.path().join("Langate");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("prefs.json"), r#"{"nickname":"Mira"}"#).unwrap();

        assert!(migrate_legacy_prefs_dir(&legacy_dir, &primary_dir));
        assert!(!legacy_dir.exists());
        assert_eq!(
            fs::read_to_string(primary_dir.join("prefs.json")).unwrap(),
            r#"{"nickname":"Mira"}"#
        );
    }

    #[test]
    fn legacy_uplink_room_keys_and_dpapi_secrets_migrate_to_langate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let old_url = "uplink://example.org/networks/1234";
        let new_url = "langate://example.org/networks/1234";
        let old_session = password::protect(&format!("uplink-membership:{old_url}"), "tok-secret").unwrap();
        let old_pw = password::protect(old_url, "room-pass").unwrap();
        let old_vps = password::protect("uplink:vps-access:example.org", r#"{"ip":"1.2.3.4"}"#).unwrap();

        fs::write(
            &path,
            serde_json::json!({
                "rooms": [old_url],
                "live": {
                    (old_url): {
                        "host": "example.org",
                        "id": "1234",
                        "name": "LegacyRoom",
                        "node": "me",
                        "session": "",
                        "session_dpapi": old_session,
                        "own_ip": "10.1.2.3",
                        "methods": { "link": true, "qr": false, "password": true, "password_revision": "rev1" },
                        "rows": [{ "node": "me", "nick": "Ranazy", "ip": "10.1.2.3", "role": "owner", "present": true }]
                    }
                },
                "saved_passwords": {
                    (old_url): { "sealed": old_pw, "revision": "rev1" }
                },
                "vps_access": {
                    "example.org": old_vps
                }
            })
            .to_string(),
        )
        .unwrap();

        // Read-only public load succeeds BEFORE migration.
        assert_eq!(rooms_public(&path).unwrap()[0].name, "LegacyRoom");
        assert!(membership_sessions::needs_migration(&read_raw(&path).unwrap()));

        // Running update() migrates keys + re-seals all DPAPI entries under langate-* contexts!
        update(&path, |_| Ok(())).unwrap();
        let raw = read_raw(&path).unwrap();
        assert!(!membership_sessions::needs_migration(&raw));
        assert_eq!(raw["rooms"], serde_json::json!([new_url]));
        assert!(raw["live"][old_url].is_null());
        assert!(raw["live"][new_url].is_object());
        assert!(raw["saved_passwords"][old_url].is_null());
        assert!(raw["saved_passwords"][new_url].is_object());

        // Verify all secrets decrypt using ONLY the new langate contexts!
        let new_session_sealed = raw["live"][new_url]["session_dpapi"].as_str().unwrap();
        assert_eq!(
            password::unprotect(&format!("langate-membership:{new_url}"), new_session_sealed).unwrap(),
            "tok-secret"
        );
        let new_pw_sealed = raw["saved_passwords"][new_url]["sealed"].as_str().unwrap();
        assert_eq!(password::unprotect(new_url, new_pw_sealed).unwrap(), "room-pass");
        let new_vps_sealed = raw["vps_access"]["example.org"].as_str().unwrap();
        assert_eq!(
            password::unprotect("langate:vps-access:example.org", new_vps_sealed).unwrap(),
            r#"{"ip":"1.2.3.4"}"#
        );
        assert_eq!(network_password(&path, new_url).unwrap(), "room-pass");
        assert_eq!(load_vps_access(&path, "example.org").unwrap(), r#"{"ip":"1.2.3.4"}"#);
    }
}
#[cfg(test)]
mod nickname_tests {
    use super::*;

    #[test]
    fn welcome_requires_explicit_confirmation_and_keeps_an_existing_name() {
        let dir = tempfile::tempdir().unwrap();
        let prefs = dir.path().join("prefs.json");
        assert!(needs_welcome(&prefs).unwrap());
        assert!(complete_welcome(&prefs, "\n").is_err());
        assert!(needs_welcome(&prefs).unwrap());
        complete_welcome(&prefs, "  Mira  ").unwrap();
        assert!(!needs_welcome(&prefs).unwrap());
        assert_eq!(nickname(&prefs, "Windows User").unwrap(), "Mira");

        let existing = dir.path().join("existing.json");
        save_nickname(&existing, "Orbit").unwrap();
        assert!(!needs_welcome(&existing).unwrap());
    }
    #[test]
    fn nickname_survives_reopen_and_leaving_the_room() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("prefs.json");
        assert_eq!(nickname(&file, "Windows User").unwrap(), "Windows User");
        save_nickname(&file, "  Мир  ").unwrap();
        assert!(save_nickname(&file, " \n ").is_err());
        save(&file, false).unwrap();
        assert_eq!(nickname(&file, "Windows User").unwrap(), "Мир");
    }
}

pub(crate) fn creation_id(path: &Path, scope: &str) -> io::Result<String> {
    let mut result = String::new();
    update(path, |prefs| {
        result = prefs["creating"][scope]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        prefs["creating"][scope] = result.clone().into();
        Ok(())
    })?;
    Ok(result)
}

pub(crate) fn finish_creation(
    path: &Path,
    scope: &str,
    own: &crate::transport::Membership,
    sealed_access: &str,
) -> io::Result<()> {
    update(path, |prefs| {
        if let Some(live) = prefs["live"].get_mut(own.key()) {
            if live["session"] == own.session
                && let Some(rows) = live["rows"].as_array_mut()
            {
                if let Some(row) = rows.iter_mut().find(|r| r["node"] == own.node) {
                    row["role"] = "owner".into();
                }
            }
        }
        if prefs["creating"][scope] == own.id {
            prefs["creating"].as_object_mut().unwrap().remove(scope);
        }
        prefs["vps_access"][own.host.to_ascii_lowercase()] = sealed_access.into();
        select_url(prefs, &own.key(), false)
    })
}

fn vps_access_context(host: &str) -> String {
    format!("langate:vps-access:{}", host.to_ascii_lowercase())
}

fn legacy_vps_access_context(host: &str) -> String {
    format!("uplink:vps-access:{}", host.to_ascii_lowercase())
}

pub(crate) fn seal_vps_access(host: &str, access: &str) -> io::Result<String> {
    password::protect(&vps_access_context(host), access)
        .map_err(|_| io::Error::other("Could not save SSH access on this PC."))
}

pub(crate) fn load_vps_access(path: &Path, host: &str) -> io::Result<String> {
    let prefs = read_raw(path)?;
    let sealed = prefs["vps_access"][host.to_ascii_lowercase()]
        .as_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SSH access is not saved on this PC."))?;
    password::unprotect(&vps_access_context(host), sealed)
        .or_else(|_| password::unprotect(&legacy_vps_access_context(host), sealed))
        .map_err(|_| io::Error::other("Could not read SSH access saved on this PC."))
}

pub(crate) fn save_vps_access(path: &Path, host: &str, sealed: &str) -> io::Result<()> {
    update(path, |prefs| {
        prefs["vps_access"][host.to_ascii_lowercase()] = sealed.into();
        Ok(())
    })
}

pub(crate) fn remember_vps(path: &Path, endpoint: &str, fingerprint: &str) -> io::Result<()> {
    update(path, |prefs| {
        if let Some(saved) = prefs["vps_hosts"].get(endpoint) {
            if saved.as_str() != Some(fingerprint) {
                return Err(io::Error::other("The saved SSH key for this VPS has changed. Installation stopped."));
            }
            return Ok(());
        }
        prefs["vps_hosts"][endpoint] = fingerprint.into();
        Ok(())
    })
}
