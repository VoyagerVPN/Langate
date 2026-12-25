use super::{diagnostics, read, room_info, saved_urls, ssh_keys, transport_lock, update};
use crate::{
    ssh_host::{self, GrantWatch, HostSpec},
    transport::{Membership, SshGrant, SshRequest},
};
use std::{io, net::Ipv4Addr, path::Path};

pub enum Action<'a> {
    Request(&'a str),
    RequestMember(&'a str),
    Cancel(&'a str),
    Reject(&'a str),
    Revoke(&'a str),
}

fn membership(path: &Path, key: &str) -> io::Result<Membership> {
    let prefs = read(path)?;
    if !saved_urls(&prefs)?.contains(&key) || prefs["power"] == false {
        return Err(io::Error::other("The selected network has changed"));
    }
    room_info(&prefs, key)
        .live
        .filter(|live| live.ssh_supported)
        .ok_or_else(|| io::Error::other("This server does not support SSH requests."))
}

pub fn apply(path: &Path, key: &str, action: Action<'_>) -> io::Result<SshRequest> {
    let _guard = transport_lock(path)?;
    let live = membership(path, key)?;
    let request = match action {
        Action::Request(target) | Action::RequestMember(target) => {
            if !live.ssh_key_requests {
                return Err(io::Error::other(
                    "Update this Langate server to send SSH requests.",
                ));
            }
            let peer = live
                .rows
                .iter()
                .find(|peer| peer.node != live.node && match action {
                    Action::RequestMember(_) => peer.node == target,
                    _ => peer.ip == target,
                })
                .ok_or_else(|| io::Error::other("Participant is unavailable"))?;
            if let Some(previous) = live.ssh_requests.iter().find(|request| {
                request.requester == live.node
                    && request.recipient == peer.node
                    && !matches!(request.state.as_str(), "pending" | "granted")
            }) {
                clear_key(path, &live, previous);
            }
            let public_key = ssh_keys::for_request(key, &live.node, &peer.node)?;
            let reply = live.request_ssh(&peer.node, &public_key)?;
            if reply.requester != live.node
                || reply.recipient != peer.node
                || reply.state != "pending"
                || reply.public_key.as_deref() != Some(&public_key)
            {
                return Err(io::Error::other(
                    "The Langate server returned an unexpected SSH request.",
                ));
            }
            reply
        }
        Action::Cancel(id) => live.respond_ssh(id, "cancel")?,
        Action::Reject(id) => live.respond_ssh(id, "reject")?,
        Action::Revoke(id) => {
            if live
                .ssh_requests
                .iter()
                .any(|r| r.id == id && r.recipient == live.node && r.state == "granted")
            {
                update(path, |prefs| {
                    prefs["ssh_local_revocations"][id] = serde_json::Value::Bool(true);
                    Ok(())
                })?;
            }
            live.respond_ssh(id, "revoke")?
        }
    };
    store(path, key, live, request)
}

pub fn approve(
    path: &Path,
    key: &str,
    id: &str,
    administrator: bool,
    seconds: u32,
) -> io::Result<SshRequest> {
    let live = membership(path, key)?;
    if live.server_revision.unwrap_or(0) < 4 {
        return Err(io::Error::other(
            "Update this Langate server to approve SSH requests.",
        ));
    }
    let request = incoming(&live, id)?;
    let peer = live
        .rows
        .iter()
        .find(|row| row.node == request.requester)
        .ok_or_else(|| io::Error::other("Participant is unavailable"))?;
    let local: Ipv4Addr = live
        .own_ip
        .parse()
        .map_err(|_| io::Error::other("The Langate network is offline."))?;
    let spec = HostSpec {
        resume: false,
        local,
        peer: peer.ip.parse().map_err(io::Error::other)?,
        public_key: request
            .public_key
            .clone()
            .ok_or_else(|| io::Error::other("This SSH request has no public key."))?,
        seconds,
        administrator,
        watch: Some(GrantWatch {
            prefs: path.to_owned(),
            network: key.to_owned(),
            request: id.to_owned(),
            pid: crate::control::tray_pid().unwrap_or_else(std::process::id),
        }),
    };
    let (host, grant) = ssh_host::start(&spec)?;
    let _guard = transport_lock(path)?;
    let latest = membership(path, key)?;
    let pending = incoming(&latest, id)?;
    if latest.session != live.session
        || pending.public_key != request.public_key
        || pending.requester != request.requester
        || latest.own_ip != live.own_ip
    {
        return Err(io::Error::other("The selected network has changed"));
    }
    let response = latest.approve_ssh(id, &grant)?;
    let result = (|| {
        if response.id != id
            || response.state != "granted"
            || response.requester != request.requester
            || response.recipient != live.node
            || response.public_key != request.public_key
            || !response
                .grant
                .as_ref()
                .is_some_and(|approved| same_listener(approved, &grant))
        {
            return Err(io::Error::other(
                "The Langate server returned an unexpected SSH request.",
            ));
        }
        let saved = store(path, key, latest.clone(), response)?;
        host.commit()?;
        Ok(saved)
    })();
    if result.is_err() {
        let _ = latest
            .respond_ssh(id, "revoke")
            .and_then(|closed| store(path, key, latest, closed));
    }
    result
}

fn incoming<'a>(live: &'a Membership, id: &str) -> io::Result<&'a SshRequest> {
    live.ssh_requests
        .iter()
        .find(|r| r.id == id && r.recipient == live.node && r.state == "pending")
        .ok_or_else(|| io::Error::other("SSH request already closed"))
}

fn same_listener(left: &SshGrant, right: &SshGrant) -> bool {
    left.port == right.port
        && left.host_key == right.host_key
        && left.certificate == right.certificate
        && left.login == right.login
        && left.seconds == right.seconds
}

pub fn grant_is_active(watch: &GrantWatch, grant: &SshGrant, local: Ipv4Addr) -> bool {
    if super::read_raw(&watch.prefs)
        .is_ok_and(|prefs| prefs["ssh_local_revocations"][&watch.request] == true)
    {
        return false;
    }
    membership(&watch.prefs, &watch.network).is_ok_and(|live| {
        live.own_ip.parse::<Ipv4Addr>().ok() == Some(local)
            && live.ssh_requests.iter().any(|r| {
                r.id == watch.request
                    && r.recipient == live.node
                    && r.state == "granted"
                    && r.grant
                        .as_ref()
                        .is_some_and(|current| same_listener(current, grant))
            })
    })
}

pub fn grant_can_prepare(watch: &GrantWatch, spec: &HostSpec) -> bool {
    membership(&watch.prefs, &watch.network).is_ok_and(|live| {
        live.own_ip.parse::<Ipv4Addr>().ok() == Some(spec.local)
            && incoming(&live, &watch.request).is_ok_and(|request| {
                request.public_key.as_deref() == Some(spec.public_key.as_str())
                    && live.rows.iter().any(|peer| {
                        peer.node == request.requester
                            && peer.ip.parse::<Ipv4Addr>().ok() == Some(spec.peer)
                    })
            })
    })
}

pub(crate) fn confirm_restore(
    watch: &GrantWatch,
    spec: &HostSpec,
    grant: &SshGrant,
) -> io::Result<()> {
    let live = membership(&watch.prefs, &watch.network)?;
    if live.key() != watch.network && live.legacy_key() != watch.network {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let nick = live
        .rows
        .iter()
        .find(|r| r.node == live.node)
        .ok_or(io::ErrorKind::NotConnected)?
        .nick
        .clone();
    let (requests, members) = live.ssh_status(&nick)?;
    let valid = members
        .iter()
        .any(|r| r.node == live.node && r.ip.parse::<Ipv4Addr>().ok() == Some(spec.local))
        && requests.iter().any(|r| {
            r.id == watch.request
                && r.recipient == live.node
                && r.state == "granted"
                && r.grant.as_ref() == Some(grant)
                && r.public_key.as_deref() == Some(&spec.public_key)
                && members.iter().any(|row| {
                    row.node == r.requester && row.ip.parse::<Ipv4Addr>().ok() == Some(spec.peer)
                })
        });
    if valid {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

pub(crate) fn grant_closed(watch: &GrantWatch) -> bool {
    super::read_raw(&watch.prefs)
        .is_ok_and(|prefs| prefs["ssh_local_revocations"][&watch.request] == true)
        || membership(&watch.prefs, &watch.network).is_ok_and(|live| {
            live.ssh_requests.iter().any(|r| {
                r.id == watch.request
                    && matches!(
                        r.state.as_str(),
                        "revoked" | "expired" | "cancelled" | "rejected"
                    )
            })
        })
}

pub(super) fn restore_grants(path: &Path, live: &Membership) {
    use std::{
        collections::HashMap,
        sync::{LazyLock, Mutex},
        time::{Duration, Instant},
    };
    static RETRY: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);
    let Ok(ip) = live.own_ip.parse::<Ipv4Addr>() else {
        return;
    };
    let Some(pid) = crate::control::tray_pid() else {
        return;
    };
    for request in &live.ssh_requests {
        if request.recipient != live.node {
            continue;
        }
        let watch = GrantWatch {
            prefs: path.to_owned(),
            network: live.key(),
            request: request.id.clone(),
            pid,
        };
        if matches!(
            request.state.as_str(),
            "revoked" | "expired" | "cancelled" | "rejected"
        ) {
            if let Err(e) = ssh_host::clear_closed(&watch) {
                diagnostics::failure(path, "clear_ssh_approval", format_args!(""), &e);
            }
            continue;
        }
        let Some(grant) = &request.grant else {
            continue;
        };
        if request.state != "granted" || grant.seconds != 0 {
            continue;
        }
        let Some(key) = &request.public_key else {
            continue;
        };
        let Some(peer) = live
            .rows
            .iter()
            .find(|r| r.node == request.requester)
            .and_then(|r| r.ip.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        if !grant_is_active(&watch, grant, ip) {
            continue;
        }
        if RETRY
            .lock()
            .unwrap()
            .get(&request.id)
            .is_some_and(|until| *until > Instant::now())
        {
            continue;
        }
        if let Err(e) = ssh_host::restore(watch, ip, peer, key, grant) {
            RETRY
                .lock()
                .unwrap()
                .insert(request.id.clone(), Instant::now() + Duration::from_secs(60));
            diagnostics::failure(
                path,
                "restore_ssh_access",
                format_args!("port={}", grant.port),
                &e,
            );
        }
    }
}

pub(super) fn retry_revocations(path: &Path, live: &mut Membership) -> io::Result<()> {
    let prefs = super::read_raw(path)?;
    let Some(revoked) = prefs["ssh_local_revocations"].as_object() else {
        return Ok(());
    };
    let mut confirmed = Vec::new();
    for request in &mut live.ssh_requests.clone() {
        if request.recipient != live.node || !revoked.contains_key(&request.id) {
            continue;
        }
        if request.state == "granted" {
            *request = live.respond_ssh(&request.id, "revoke")?;
            if let Some(current) = live.ssh_requests.iter_mut().find(|r| r.id == request.id) {
                *current = request.clone();
            }
        }
        confirmed.push(request.id.clone());
    }
    if !confirmed.is_empty() {
        update(path, |prefs| {
            if let Some(revoked) = prefs["ssh_local_revocations"].as_object_mut() {
                for id in confirmed {
                    revoked.remove(&id);
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub struct PeerSshStatus {
    ip: Ipv4Addr,
    online: Option<bool>,
    grant_state: Option<String>,
    port: Option<u16>,
    expires_at: Option<i64>,
    port_reachable: Option<bool>,
    ssh_verified: Option<bool>,
    reason: &'static str,
}

pub fn status(path: &Path, ip: Ipv4Addr) -> io::Result<PeerSshStatus> {
    scoped_status(path, PeerTarget::Ip(ip))
}

pub fn member_status(path: &Path, room: &str, node: &str) -> io::Result<PeerSshStatus> {
    scoped_status(path, PeerTarget::Member { room, node })
}

enum PeerTarget<'a> {
    Ip(Ipv4Addr),
    Member { room: &'a str, node: &'a str },
}

fn scoped_status(path: &Path, target: PeerTarget<'_>) -> io::Result<PeerSshStatus> {
    let _guard = transport_lock(path)?;
    let prefs = super::read_raw(path)?;
    let urls = saved_urls(&prefs)?;
    let key = urls.first().ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "You are not a member of a network"))?;
    let record = &prefs["live"][*key];
    let membership: Option<Membership> = (!record.is_null())
        .then(|| super::parse_membership_public(record))
        .transpose()?;
    let ip = match target {
        PeerTarget::Ip(ip) => ip,
        PeerTarget::Member { room, node } => {
            if room != *key { return Err(io::Error::other("The selected network has changed")); }
            membership.as_ref().and_then(|live| live.rows.iter().find(|row| row.node == node))
                .ok_or_else(|| io::Error::other("Participant is unavailable"))?.ip.parse().map_err(io::Error::other)?
        }
    };
    let mut result = PeerSshStatus {
        ip, online: None, grant_state: None, port: None, expires_at: None,
        port_reachable: None, ssh_verified: None, reason: "ssh_unsupported",
    };
    let Some(live) = membership else {
        return Ok(result);
    };
    if live.key() != *key && live.legacy_key() != *key {
        return Err(io::Error::other("Invalid saved network"));
    }
    let connected = prefs["power"] != false && live.availability == crate::transport::Availability::Available
        && !matches!(live.health.as_str(), "critical" | "starting") && !live.own_ip.is_empty()
        && !(prefs["power_failure_reported"] == true && prefs["pending_power"].is_boolean());
    let Some(peer) = live.rows.iter().find(|row| row.ip.parse::<Ipv4Addr>() == Ok(ip)
        && !matches!(target, PeerTarget::Member { node, .. } if row.node != node)) else {
        result.reason = if connected { "unknown_member" } else { "network_unavailable" };
        return Ok(result);
    };
    result.online = connected.then(|| peer.online(&live.node));
    if peer.node == live.node {
        result.reason = "self";
        return Ok(result);
    }
    if !live.ssh_supported {
        return Ok(result);
    }
    let request = live.ssh_requests.iter()
        .find(|r| r.requester == live.node && r.recipient == peer.node);
    let mut state = request.map_or("none", |r| r.state.as_str());
    if state == "granted" {
        if let Some(grant) = request.and_then(|r| r.grant.as_ref()) {
            result.expires_at = grant.expires_at;
            if grant.expires_at.is_some_and(|until| until <= chrono::Utc::now().timestamp()) {
                state = "expired";
            } else {
                result.port = Some(grant.port);
            }
        }
    }
    result.grant_state = Some(state.to_owned());
    result.reason = match request {
        _ if !connected => "network_unavailable",
        Some(r) if state == "granted" && r.grant.is_none() => "grant_details_missing",
        Some(r) if state == "granted" => match ssh_keys::probe(&live, r, peer) {
            Ok(()) => {
                result.port_reachable = Some(true);
                result.ssh_verified = Some(true);
                "verified"
            }
            Err(error) => {
                result.port_reachable = error.port_reachable;
                result.ssh_verified = error.ssh_verified;
                error.reason
            }
        },
        _ => "no_grant",
    };
    Ok(result)
}

pub fn connect_command(path: &Path, key: &str, id: &str) -> io::Result<String> {
    let _guard = transport_lock(path)?;
    let live = membership(path, key)?;
    let request = live
        .ssh_requests
        .iter()
        .find(|r| r.id == id && r.requester == live.node && r.state == "granted")
        .ok_or_else(|| io::Error::other("SSH request already closed"))?;
    let peer = live
        .rows
        .iter()
        .find(|row| row.node == request.recipient)
        .ok_or_else(|| io::Error::other("Participant is unavailable"))?;
    ssh_keys::connect(&live, request, peer)
}

fn store(path: &Path, key: &str, live: Membership, request: SshRequest) -> io::Result<SshRequest> {
    clear_key(path, &live, &request);
    update(path, |prefs| {
        let record = &mut prefs["live"][key];
        if record["session"] != live.session {
            return Ok(());
        }
        let mut requests = live.ssh_requests;
        requests.retain(|existing| {
            existing.requester != request.requester || existing.recipient != request.recipient
        });
        requests.push(request.clone());
        record["ssh_requests"] = serde_json::to_value(requests)?;
        Ok(())
    })?;
    Ok(request)
}

fn clear_key(path: &Path, live: &Membership, request: &SshRequest) {
    if request.requester == live.node
        && matches!(
            request.state.as_str(),
            "cancelled" | "rejected" | "revoked" | "expired"
        )
        && let Some(public_key) = &request.public_key
        && let Err(error) = ssh_keys::forget(&live.key(), &live.node, &request.recipient, public_key)
            .and_then(|_| ssh_keys::forget(&live.legacy_key(), &live.node, &request.recipient, public_key))
    {
        diagnostics::failure(path, "remove_ssh_request_key", format_args!(""), &error);
    }
}

pub(super) fn clear_closed_keys(path: &Path, live: &Membership) {
    for request in &live.ssh_requests {
        clear_key(path, live, request);
    }
}
