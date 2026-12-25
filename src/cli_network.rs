use serde_json::{Value, json};
use std::{io, path::Path};
use langate::{
    changed, peers,
    settings::{
        self,
        ssh_requests::{self, Action},
    },
};

#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum JoinInput {
    Invitation {
        invite: String,
    },
    Credentials {
        server: String,
        login: String,
        password: String,
    },
}

pub fn join_from_stdin(path: &Path) -> io::Result<Value> {
    use std::io::Read;
    let mut bytes = Vec::new();
    io::stdin().lock().take(16385).read_to_end(&mut bytes)?;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected UTF-8 JSON with invite, or with server, login and password (up to 16 KiB)",
        )
    };
    if bytes.len() > 16384 {
        return Err(invalid());
    }
    let input = serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
        .map_err(|_| invalid())?;
    match input {
        JoinInput::Invitation { invite } if langate::invite::accepts_invite(&invite) => {
            settings::join_headless(path, &invite)?
        }
        JoinInput::Credentials {
            server,
            login,
            password,
        } if !login.trim().is_empty() && !password.is_empty() => {
            settings::join_on_server(path, &server, &login, &password)?;
        }
        _ => return Err(invalid()),
    }
    changed::notify()?;
    Ok(json!({"ok":true,"data":{"joined":true}}))
}

fn first_room(rooms: Vec<settings::Room>) -> io::Result<settings::Room> {
    rooms
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "No selected network"))
}

fn verify_scope(room: settings::Room, key: &str) -> io::Result<settings::Room> {
    if room.url != key {
        return Err(io::Error::other("The selected network has changed"));
    }
    Ok(room)
}

fn selected(path: &Path) -> io::Result<settings::Room> {
    first_room(settings::rooms(path)?)
}

fn selected_public(path: &Path) -> io::Result<settings::Room> {
    first_room(settings::rooms_public(path)?)
}

fn scoped(path: &Path, key: &str) -> io::Result<settings::Room> {
    verify_scope(selected(path)?, key)
}

fn scoped_public(path: &Path, key: &str) -> io::Result<settings::Room> {
    verify_scope(selected_public(path)?, key)
}

fn matches(path: &Path, name: &str) -> io::Result<Value> {
    let query = name.trim().to_lowercase();
    if query.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a nickname",
        ));
    }
    let own = settings::nickname(path, &peers::windows_name())?;
    let mut found = Vec::new();
    for (index, room) in settings::rooms_public(path)?.iter().enumerate() {
        for peer in room.participants(&own) {
            if peer.nick.to_lowercase() != query
                || room.policy.removed.iter().any(|ip| ip == peer.ip)
            {
                continue;
            }
            let member = match &room.live {
                Some(live) => live
                    .rows
                    .iter()
                    .find(|r| r.ip == peer.ip)
                    .map(|r| r.node.as_str()),
                None => Some(peer.ip),
            };
            found.push(
                json!({"network":room.name,"room":room.url,"selected":index==0,
                "nick":peer.nick,"ip":peer.ip,"member":member,"self":peer.own,
                "source":if room.live.is_some() {"easytier"} else {"local_fixture"}}),
            );
        }
    }
    Ok(json!({"matches":found}))
}

pub fn execute(path: &Path, args: &[&str]) -> io::Result<Value> {
    let data = match args {
        ["member", "find", nick] => matches(path, nick)?,
        ["member", "rename", key, node, nick] => {
            settings::rename_network_member(path, key, node, nick)?;
            changed::notify()?;
            json!({"room":key,"member":node,"nick":nick.trim()})
        }
        ["member", "remove", key, node] => {
            let room = scoped(path, key)?;
            let live = room
                .live
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            live.manage("remove", node)?;
            settings::refresh_transport(path)?;
            changed::notify()?;
            json!({"room":key,"member":node,"removed":true})
        }
        ["network", "info", key] => {
            let room = scoped_public(path, key)?;
            json!({"room":room.url,"name":room.name,"can_manage":room.manages(),
                "server_revision":room.live.as_ref().and_then(|l| l.server_revision),
                "links_enabled":!room.policy.link_disabled,"qr_enabled":room.policy.qr})
        }
        [
            "network",
            "invites",
            key,
            method @ ("link" | "qr"),
            value @ ("on" | "off"),
        ] => {
            let room = scoped(path, key)?;
            let live = room
                .live
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            live.manage(method, value)?;
            settings::refresh_transport(path)?;
            changed::notify()?;
            json!({"room":key,"method":method,"enabled":*value=="on"})
        }
        ["invite", key] => {
            let room = scoped(path, key)?;
            let live = room
                .live
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            json!({"url":live.share()?})
        }
        ["member", "role", key, node, role @ ("member" | "admin")] => {
            let room = scoped(path, key)?;
            let live = room
                .live
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            if live.server_revision.unwrap_or_default() < 5 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Explicit role assignment requires server revision 5. The network owner can use Langate's member settings on this server.",
                ));
            }
            live.manage(
                if *role == "admin" {
                    "set-admin"
                } else {
                    "set-member"
                },
                node,
            )?;
            settings::refresh_transport(path)?;
            changed::notify()?;
            json!({"room":key,"member":node,"role":role})
        }
        ["network", "rename", key, name] => {
            scoped_public(path, key)?;
            settings::rename_selected(path, Some(key), name)?;
            changed::notify()?;
            json!({"room":key,"name":name.trim()})
        }
        ["ssh", "check", key, node] => {
            serde_json::to_value(ssh_requests::member_status(path, key, node)?)?
        }
        ["ssh", "requests"] => {
            let room = selected_public(path)?;
            let live = room
                .live
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            let requests: Vec<_> = live.ssh_requests.iter().filter(|r| r.requester == live.node || r.recipient == live.node)
                .map(|r| json!({"id":r.id,"requester":r.requester,"recipient":r.recipient,
                    "direction":if r.requester==live.node {"outgoing"} else {"incoming"},"state":r.state})).collect();
            json!({"room":room.url,"requests":requests})
        }
        [
            "ssh",
            verb @ ("request" | "cancel" | "reject" | "revoke"),
            key,
            id,
        ] => {
            let room = scoped_public(path, key)?;
            let live = room
                .live
                .as_ref()
                .ok_or_else(|| io::Error::other("A live network is required"))?;
            let action = match *verb {
                "request" => {
                    if let Some(r) = live.ssh_requests.iter().find(|r| {
                        r.requester == live.node
                            && r.recipient == *id
                            && matches!(r.state.as_str(), "pending" | "granted")
                    }) {
                        return Ok(
                            json!({"ok":true,"data":{"room":key,"id":r.id,"state":r.state,"already_requested":true}}),
                        );
                    }
                    Action::RequestMember(id)
                }
                "cancel" => Action::Cancel(id),
                "reject" => Action::Reject(id),
                _ => Action::Revoke(id),
            };
            let r = ssh_requests::apply(path, key, action)?;
            changed::notify()?;
            json!({"room":key,"id":r.id,"state":r.state})
        }
        ["ssh", "review"] | ["owner", "transfer"] => {
            super::change_window(true)?;
            let instruction = if args[0] == "ssh" {
                "Open Notifications in Langate and review the incoming request on this PC."
            } else {
                "The current owner must open network settings, choose the new owner, and personally confirm the transfer."
            };
            json!({"state":"user_action_required","instruction":instruction})
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, super::USAGE)),
    };
    Ok(json!({"ok":true,"data":data}))
}
