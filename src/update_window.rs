use super::{RoomWindow, UpdateFailure, UpdatePhase, UpdateUi, update_notes};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{io, os::windows::io::AsRawHandle, path::Path};
use langate::{
    changed, control, settings,
    updates::{Failure, Phase, Status, installed_notes},
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
fn apply(ui: &RoomWindow, state: Status, profile: &Path) {
    let update = ui.global::<UpdateUi>();
    let previous_revision = update.get_server_revision_offered();
    update.set_failure(match state.failure {
        None => UpdateFailure::None,
        Some(Failure::Check) => UpdateFailure::Check,
        Some(Failure::Release) => UpdateFailure::Release,
        Some(Failure::Download) => UpdateFailure::Download,
        Some(Failure::Storage) => UpdateFailure::Storage,
        Some(Failure::Package) => UpdateFailure::Package,
        Some(Failure::Permission) => UpdateFailure::Permission,
        Some(Failure::Busy) => UpdateFailure::Busy,
        Some(Failure::InstallFiles) => UpdateFailure::InstallFiles,
        Some(Failure::Installer) => UpdateFailure::Installer,
        Some(Failure::ClientFiles) => UpdateFailure::ClientFiles,
        Some(Failure::ClientStart) => UpdateFailure::ClientStart,
    });
    update.set_phase(match state.phase {
        Phase::Idle => UpdatePhase::Idle,
        Phase::Checking => UpdatePhase::Checking,
        Phase::Current => UpdatePhase::Current,
        Phase::Found => UpdatePhase::Found,
        Phase::Loading => UpdatePhase::Loading,
        Phase::Verifying => UpdatePhase::Verifying,
        Phase::Ready => UpdatePhase::Ready,
        Phase::Restarting => UpdatePhase::Restarting,
        Phase::Updated => UpdatePhase::Updated,
        Phase::Offline => UpdatePhase::Offline,
        Phase::Invalid => UpdatePhase::Invalid,
        Phase::InstallFailed => UpdatePhase::InstallFailed,
    });
    if update.get_notes_source().as_str() != state.notes {
        update.set_notes(ModelRc::new(VecModel::from(update_notes::parse(&state.notes))));
        update.set_notes_source(state.notes.into());
    }
    update.set_target_server_revision(state.target_server_revision.map_or(0, i32::from));
    update.set_target(state.target.into());
    update.set_percent(state.percent.into());
    if update.get_server_revision_offered() != previous_revision
        && let Ok(rooms) = settings::rooms_public(profile)
    {
        crate::vps_window::refresh_notices(ui, &rooms);
    }
}
pub fn bind(window: &RoomWindow, profile: &Path) -> io::Result<()> {
    let update = window.global::<UpdateUi>();
    update.set_installed_notes(ModelRc::new(VecModel::from(update_notes::parse(
        &installed_notes(env!("CARGO_PKG_VERSION")),
    ))));
    update.set_channel_available(true);
    let event = changed::listen_update()?;
    let profile = profile.to_owned();
    if !control::tray_window().is_null()
        && let Ok(state) = Status::load(&profile)
    {
        apply(window, state, &profile);
    }
    let send = |cmd| {
        let weak = window.as_weak();
        move || {
            if control::send(cmd).is_err()
                && let Some(ui) = weak.upgrade()
            {
                let update = ui.global::<UpdateUi>();
                update.set_failure(UpdateFailure::Updater);
                update.set_phase(UpdatePhase::Offline);
            }
        }
    };
    update.on_check(send(control::UPDATE_CHECK));
    update.on_download(send(control::UPDATE_DOWNLOAD));
    update.on_install(send(control::UPDATE_INSTALL));
    let weak = window.as_weak();
    std::thread::spawn(move || {
        while unsafe { WaitForSingleObject(event.as_raw_handle(), INFINITE) } == 0 {
            let Ok(state) = Status::load(&profile) else { continue };
            let event_profile = profile.clone();
            if weak.upgrade_in_event_loop(move |ui| apply(&ui, state, &event_profile)).is_err() {
                break;
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoticesUi;
    use slint::platform::{
        Platform, WindowAdapter,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    };
    use slint::Model;
    use std::rc::Rc;

    struct Screen;
    impl Platform for Screen {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn update_status_refreshes_server_notices_without_dpapi_decryption() {
        let _ = slint::platform::set_platform(Box::new(Screen));
        let prefs = tempfile::tempdir().unwrap();
        let file = prefs.path().join("prefs.json");
        let offered = langate::vps::server_revision().saturating_add(1);
        let old_url = "uplink://old.example/networks/a1";
        let guest_url = "uplink://guest.example/networks/b2";
        let fresh_url = "uplink://fresh.example/networks/c3";
        let make_live = |host, id, name, own_ip, owner_ip, revision| {
            serde_json::json!({
                "host": host,
                "id": id,
                "node": "alice",
                "name": name,
                "session": "",
                "session_dpapi": "not-valid-dpapi",
                "own_ip": own_ip,
                "availability": "available",
                "server_revision": revision,
                "rows": [
                    {"node": "owner", "nick": "Owner", "ip": owner_ip, "present": true, "role": "owner"},
                    {"node": "alice", "nick": "Alice", "ip": own_ip, "present": true, "role": if own_ip == owner_ip { "owner" } else { "member" }}
                ]
            })
        };
        std::fs::write(
            &file,
            serde_json::json!({
                "rooms": [old_url, guest_url, fresh_url],
                "live": {
                    old_url: make_live("old.example", "a1", "Old Net", "10.144.0.1", "10.144.0.1", 1),
                    guest_url: make_live("guest.example", "b2", "Guest Net", "10.144.0.2", "10.144.0.1", 1),
                    fresh_url: make_live("fresh.example", "c3", "Fresh Net", "10.144.0.1", "10.144.0.1", offered),
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(settings::rooms(&file).is_err());
        assert_eq!(settings::rooms_public(&file).unwrap().len(), 3);

        let ui = RoomWindow::new().unwrap();
        apply(
            &ui,
            Status {
                phase: Phase::Found,
                target: "9.9.9".into(),
                notes: String::new(),
                percent: 0,
                failure: None,
                target_server_revision: Some(offered),
            },
            &file,
        );
        let notices = ui.global::<NoticesUi>();
        let updates: Vec<_> = notices.get_server_updates().iter().collect();
        assert!(notices.get_server_unread());
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].server.as_str(), "old.example");
        assert_eq!(updates[0].network.as_str(), old_url);
        assert_eq!(updates[0].name.as_str(), "Old Net");
        assert_eq!(updates[0].revision, 1);

        std::fs::write(
            &file,
            serde_json::json!({
                "rooms": [old_url],
                "live": {
                    old_url: make_live("old.example", "a1", "Old Net", "10.144.0.1", "10.144.0.1", langate::vps::server_revision()),
                }
            })
            .to_string(),
        )
        .unwrap();
        apply(
            &ui,
            Status {
                phase: Phase::Current,
                target: String::new(),
                notes: String::new(),
                percent: 0,
                failure: None,
                target_server_revision: None,
            },
            &file,
        );
        assert_eq!(notices.get_server_updates().row_count(), 0);
        assert!(!notices.get_server_unread());
    }
}
