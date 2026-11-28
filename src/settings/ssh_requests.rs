use super::{diagnostics, read, room_info, saved_urls, ssh_keys, transport_lock, update};
use crate::{
    ssh_host::{self, GrantWatch, HostSpec},
    transport::{Membership, SshGrant, SshRequest},
};
use std::{io, net::Ipv4Addr, path::Path};

pub enum Action<'a> {
    Request(&'a str),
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
        Action::Request(ip) => {
            if !live.ssh_key_requests {
                return Err(io::Error::other(
                    "Update this Uplink server to send SSH requests.",
                ));
            }
            let peer = live
                .rows
                .iter()
                .find(|peer| peer.ip == ip && peer.node != live.node)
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
                    "The Uplink server returned an unexpected SSH request.",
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
            "Update this Uplink server to approve SSH requests.",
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
        .map_err(|_| io::Error::other("The Uplink network is offline."))?;
    let spec = HostSpec {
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
                "The Uplink server returned an unexpected SSH request.",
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
        && let Err(error) =
            ssh_keys::forget(&live.key(), &live.node, &request.recipient, public_key)
    {
        diagnostics::failure(path, "remove_ssh_request_key", format_args!(""), &error);
    }
}

pub(super) fn clear_closed_keys(path: &Path, live: &Membership) {
    for request in &live.ssh_requests {
        clear_key(path, live, request);
    }
}
