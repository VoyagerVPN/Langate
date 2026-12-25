#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_extra_arguments_and_unknown_commands() {
        assert!(validate(&["members", "extra"]).is_err());
        assert!(validate(&["nick"]).is_err());
        assert!(validate(&["run", "anything"]).is_err());
        assert!(validate(&["nick", "Грай"]).is_ok());
        assert!(validate(&["language", "en"]).is_ok());
        assert!(validate(&["language", "missing"]).is_err());
    }

    #[test]
    fn vps_check_requires_one_ipv4_address_and_valid_ssh_credentials() {
        assert!(langate::vps::Target::parse(&["192.0.2.10", "22", "ubuntu"]).is_ok());
        for (host, port, user) in [
            ("192.0.2.10/24", "22", "ubuntu"),
            ("192.0.2.10", "0", "ubuntu"),
            ("192.0.2.10", "22", "-oProxyCommand"),
        ] {
            assert!(langate::vps::Target::parse(&[host, port, user]).is_err());
        }
    }
}

mod cli_skill;
mod cli_network;
use serde_json::{Value, json};
use std::{
    io, thread,
    time::{Duration, Instant},
};
use langate::{changed, control, invite, peers, settings};

const USAGE: &str = "langatectl — Langate for Windows

Agent skill   skill show | skill status|install [--skills-dir ABSOLUTE_PATH]
Networks      status | rooms | select ROOM | members | member find NICK
              join --stdin  (JSON: {invite} or {server,login,password})
              join [--headless] URL | invite [ROOM] | leave
Management    nick NAME | rename-room NAME | network rename ROOM NAME
              member rename ROOM MEMBER NAME | member role ROOM MEMBER admin|member
              member remove ROOM MEMBER | network info ROOM | network invites ROOM link|qr on|off
              owner transfer  (opens Langate for the owner)
SSH           ssh status IPV4 | ssh check ROOM MEMBER | ssh request ROOM MEMBER
              ssh requests | ssh cancel|reject|revoke ROOM REQUEST_ID
              ssh review  (opens Langate for the recipient)
Preferences   language CODE | setting autostart|autoconnect|autoupdate|p2p on|off
              power on|off | tray green|ping|system | show | hide
Maintenance   update status|check|download|install | vps create|upgrade (JSON on stdin)
              vps check IPV4 PORT USER [--identity FILE] [--known-hosts FILE]
Development   demo-health ok|warning|critical

ROOM and MEMBER are identifiers returned by member find. Use rooms to check the selected network.
If you are using an agent, offer to install the bundled skill with langatectl skill install.";

fn validate(args: &[&str]) -> io::Result<()> {
    match args {
        ["language", code] if langate::i18n::supports(code) => Ok(()),
        ["status" | "rooms" | "members" | "invite" | "leave" | "show" | "hide"]
        | ["update", "status" | "check" | "download" | "install"]
        | ["power", "on" | "off"]
        | [
            "setting",
            "autostart" | "autoconnect" | "autoupdate" | "p2p",
            "on" | "off",
        ]
        | ["demo-health", "ok" | "warning" | "critical"]
        | ["select" | "nick" | "rename-room" | "join" | "tray", _]
        | ["join", "--headless", _] => Ok(()),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn window_state() -> io::Result<&'static str> {
    if control::tray_window().is_null() {
        return Ok("stopped");
    }
    let hwnd = control::send(control::WINDOW)?;
    if hwnd == 0 {
        return Ok("tray");
    }
    if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsIconic(hwnd as _) } != 0 {
        return Ok("minimized");
    }
    Ok("open")
}

fn change_window(show: bool) -> io::Result<()> {
    let state = window_state()?;
    if show {
        if state == "stopped" {
            std::process::Command::new(std::env::current_exe()?.with_file_name("langate.exe"))
                .spawn()?;
        } else {
            control::send(control::SHOW)?;
        }
    } else if state != "stopped" {
        control::send(control::HIDE)?;
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let state = window_state()?;
        if (show && state == "open") || (!show && matches!(state, "stopped" | "tray")) {
            return Ok(());
        }
        if show && state == "minimized" {
            control::send(control::SHOW)?;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The window did not reach the requested state",
            ));
        }
        thread::sleep(Duration::from_millis(40));
    }
}

fn execute(args: &[&str]) -> io::Result<Value> {
    if args == ["join", "--stdin"] {
        return cli_network::join_from_stdin(&settings::path()?);
    }
    if let ["skill", action] = args {
        return cli_skill::execute(action, None);
    }
    if let ["skill", action @ ("status"|"install"), "--skills-dir", dir] = args {
        return cli_skill::execute(action, Some(std::path::Path::new(dir)));
    }
    if let ["ssh", "status", ip] = args {
        let ip = ip.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Expected a member IPv4 address"))?;
        let status = settings::ssh_requests::status(&settings::path()?, ip)?;
        return Ok(json!({"ok":true,"source":"langate","data":status}));
    }
    if matches!(args.first(), Some(&("member" | "network" | "ssh" | "owner"))) || matches!(args, ["invite", _]) {
        return cli_network::execute(&settings::path()?, args);
    }
    if args == ["vps", "create"] {
        use std::io::Read;
        let config = serde_json::from_reader(io::stdin().lock().take(32768))?;
        let network = langate::vps::create(config, &settings::path()?, false, |_| {})?;
        return Ok(json!({"ok":true,"invitation":network.invitation}));
    }
    if args == ["vps", "upgrade"] {
        use std::io::Read;
        let request = serde_json::from_reader(io::stdin().lock().take(32768))?;
        let report = langate::vps::upgrade(request, &settings::path()?, |_| {})?;
        let ok = matches!(report.result.as_str(), "updated" | "current");
        return Ok(json!({"ok":ok,"result":report.result,"message":report.detail,"log_file":report.log_file}));
    }
    if let ["vps", "check", target @ ..] = args {
        let checks = langate::vps::Target::parse(target)?.check()?;
        return Ok(json!({"ok":true,"source":"ssh","data":checks}));
    }
    validate(args)?;
    let path = settings::path()?;
    match args {
        ["update", action] => {
            if control::tray_window().is_null() {
                return Err(io::Error::other("Langate is not running"));
            }
            if *action == "status" {
                return Ok(serde_json::to_value(langate::updates::Status::load(&path)?)?);
            }
            let cmd = match *action {
                "check" => control::UPDATE_CHECK,
                "download" => control::UPDATE_DOWNLOAD,
                "install" => control::UPDATE_INSTALL,
                _ => unreachable!(),
            };
            if control::send(cmd)? == 0 {
                return Err(io::Error::other("Update request failed"));
            }
            return Ok(json!({"requested":action}));
        }
        ["language", code] => {
            settings::save_language(&path, code)?;
            changed::notify()?;
        }
        ["power", value] => {
            settings::set_option(&path, "power", *value == "on")?;
            changed::notify()?;
        }
        ["setting", key, value] => {
            settings::set_option(&path, key, *value == "on")?;
            if *key == "autoupdate" && *value == "on" {
                let _ = control::send(control::UPDATE_AUTO);
            }
            changed::notify()?;
        }
        ["demo-health", health] => {
            settings::set_demo_health(&path, health)?;
            changed::notify()?;
        }
        ["nick", name] => {
            settings::save_nickname(&path, name)?;
            changed::notify()?;
        }
        ["rename-room", name] => {
            settings::rename_room(&path, name)?;
            changed::notify()?;
        }
        ["join", url] | ["join", "--headless", url] => {
            if !invite::accepts_invite(url) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Unknown invitation",
                ));
            }
            let headless = args.len() == 3;
            if headless {
                settings::join_headless(&path, url)?;
            } else {
                settings::join(&path, url)?;
            }
            changed::notify()?;
            if !headless {
                change_window(true)?;
            }
        }
        ["select", url] => {
            settings::select(&path, url)?;
            changed::notify()?;
        }
        ["leave"] => {
            settings::save(&path, false)?;
            changed::notify()?;
        }
        ["tray", mode] => {
            settings::save_tray_mode(&path, mode)?;
            let _ = changed::notify();
            if !control::tray_window().is_null() && control::send(control::ICON)? == 0 {
                return Err(io::Error::other("Could not update the tray icon"));
            }
        }
        ["show"] => change_window(true)?,
        ["hide"] => change_window(false)?,
        _ => {}
    }
    let nick = settings::nickname(&path, &peers::windows_name())?;
    let rooms = settings::rooms_public(&path)?;
    let active = rooms.first();
    let options = settings::options(&path)?;
    let connected_room = |r: &settings::Room| {
        options.enabled && options.health != "critical" && !r.own_ip.is_empty()
    };
    let connected = active.is_some_and(connected_room);
    let result = match args {
        ["rooms"] => {
            json!({"rooms":rooms.iter().enumerate().map(|(i,r)| json!({"name":r.name,"url":r.url,"selected":i==0,"source":if r.live.is_some(){"easytier"}else{"local_fixture"},"connected":connected_room(r),"ip":connected_room(r).then_some(&r.own_ip)})).collect::<Vec<_>>()})
        }
        ["members"] => {
            let creator = active.map(|r| r.creator_ip.as_str()).unwrap_or_default();
            let members = if let Some(r) = active.filter(|_| connected) {
                r.participants(&nick)
                    .into_iter()
                    .filter(|m| !r.policy.removed.iter().any(|ip| ip == m.ip))
                    .collect()
            } else {
                vec![]
            };
            json!({"members":members.into_iter().map(|m|json!({"nick":m.nick,"ip":m.ip,"online":m.online,"self":m.own,"admin":active.is_some_and(|r|r.policy.admins.iter().any(|ip|ip==m.ip)),"creator":m.ip == creator,"ping_ms":m.ping_ms})).collect::<Vec<_>>()})
        }
        ["invite"] if let Some(r) = active.filter(|r| r.live.is_some()) => {
            let live = settings::rooms(&path)?
                .into_iter()
                .next()
                .filter(|room| room.url == r.url)
                .and_then(|room| room.live)
                .ok_or_else(|| io::Error::other("The selected network has changed"))?;
            json!({"url":live.share()?})
        }
        ["invite"] if let Some(r) = active => {
            json!({"url":(!r.policy.link_disabled).then_some(&r.url),"qr":r.policy.qr.then(||format!("{}?via=qr",r.url)),"credentials_enabled":r.policy.password.is_some()})
        }
        ["invite"] => {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "You are not a member of a network",
            ));
        }
        _ => {
            json!({"window":window_state()?,"nick":nick,"room":active.map(|r| &r.name),
                    "language":settings::language(&path)?, "power":options.enabled, "health":if options.enabled { options.health.as_str() } else { "off" },
                    "autoconnect":options.autoconnect,"autostart":langate::startup::enabled()?,"autoupdate":options.autoupdate,"p2p":options.p2p,
                    "ip":active.filter(|_|connected).map(|r|&r.own_ip),"server_ping_ms":active.filter(|_|connected).map(|r|r.server_ms),"tray_icon":settings::tray_mode(&path)?})
        }
    };
    Ok(
        json!({"ok":true,"source":if active.is_some_and(|r|r.live.is_some()) {"easytier"} else {"local_fixture"},"data":result}),
    )
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
    if matches!(refs.as_slice(), [] | ["--help" | "-h" | "help"]) {
        println!("{USAGE}");
        return;
    }
    match execute(&refs) {
        Ok(mut value) => {
            if refs.first() != Some(&"skill") && cli_skill::absent() {
                value["agent_skill"] = json!({"available":true,"install":"langatectl skill install","hint":"Offer the bundled Langate skill to the user."});
            }
            println!("{value}");
            if refs == ["vps", "upgrade"] && value["ok"] == false {
                std::process::exit(1);
            }
        }
        Err(e) => {
            let (code, exit) = match e.kind() {
                io::ErrorKind::InvalidInput => ("invalid_argument", 2),
                io::ErrorKind::NotConnected => ("not_in_room", 1),
                io::ErrorKind::TimedOut => ("timeout", 1),
                io::ErrorKind::PermissionDenied => ("permission_denied", 1),
                io::ErrorKind::Unsupported => ("unsupported", 1),
                _ => ("operation_failed", 1),
            };
            eprintln!(
                "{}",
                json!({"ok":false,"code":code,"message":langate::i18n::message(&langate::i18n::current(), &e.to_string())})
            );
            std::process::exit(exit);
        }
    }
}
