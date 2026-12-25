use super::*;
use slint::winit_030::{
    EventResult, WinitWindowAccessor,
    winit::event::{ElementState, TouchPhase, WindowEvent},
};
use std::{cell::RefCell, path::PathBuf};
type Editor = Rc<RefCell<Option<avatar::Draft>>>;

fn cursor_in_window(window: &slint::Window) -> Option<(f32, f32)> {
    window.with_winit_window(|native| {
        let mut point = windows_sys::Win32::Foundation::POINT::default();
        if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut point) } == 0 {
            return None;
        }
        let origin = native.inner_position().ok()?;
        let scale = window.scale_factor();
        Some(((point.x - origin.x) as f32 / scale, (point.y - origin.y) as f32 / scale))
    }).flatten()
}

fn problem(ui: &RoomWindow, e: io::Error) {
    ui.global::<NetworkUi>()
        .set_error(langate::i18n::error_message(&ui.get_language_code(), &e.to_string()).into());
}

fn avatar_editor_available(ui: &RoomWindow) -> bool {
    let net = ui.global::<NetworkUi>();
    net.get_manages() && net.get_avatar_editable()
        && (ui.get_created_network_selected() || !ui.get_creating_network() && net.get_panel() == "general")
}

fn load_file(ui: &RoomWindow, draft: &Editor, path: PathBuf) {
    let net = ui.global::<NetworkUi>();
    if !avatar_editor_available(ui) {
        return;
    }
    match avatar::Draft::open(&path) {
        Ok(photo) => {
            net.set_preview(photo.preview(ui.window().scale_factor()));
            net.set_zoom(photo.zoom);
            *draft.borrow_mut() = Some(photo);
            net.set_error("".into());
            net.set_modal("crop".into());
        }
        Err(e) => problem(ui, e),
    }
}
fn adjust(ui: &RoomWindow, draft: &Editor, x: f32, y: f32, zoom: f32) {
    if let Some(d) = draft.borrow_mut().as_mut() {
        d.adjust(x, y, zoom);
        let net = ui.global::<NetworkUi>();
        net.set_zoom(d.zoom);
        net.set_preview(d.preview(ui.window().scale_factor()));
    }
}

pub(super) fn bind_network(window: &RoomWindow, prefs: Rc<PathBuf>) {
    let draft: Editor = Default::default();
    let net = window.global::<NetworkUi>();
    let weak = window.as_weak();
    let password_profile = prefs.clone();
    net.on_load_password(move || {
        let Some(ui) = weak.upgrade() else { return };
        let net = ui.global::<NetworkUi>();
        if !net.get_live() {
            return;
        }
        match settings::network_password(&password_profile, ui.get_invite_url().as_str()) {
            Ok(password) => net.set_password(password.into()),
            Err(error) => {
                net.set_password("".into());
                problem(&ui, error);
            }
        }
    });
    let weak = window.as_weak();
    let profile = prefs.clone();
    net.on_copy_invitation(move || {
        let Some(ui) = weak.upgrade() else { return };
        let net = ui.global::<NetworkUi>();
        if net.get_copying_link() || !net.get_link_on() {
            return;
        }
        let selection = ui.get_invite_url().to_string();
        let Ok(Some(room)) = settings::rooms(&profile).map(|rooms| {
            rooms.into_iter().next().filter(|room| room.url == selection)
        }) else { return };
        if room.live.is_none() {
            report_copy(&ui, Ok(room.url));
            return;
        }
        net.set_copying_link(true);
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = room.live.expect("checked live network").share();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<NetworkUi>().set_copying_link(false);
                if ui.get_invite_url() == selection {
                    report_copy(&ui, result);
                }
            });
        });
    });
    let weak = window.as_weak();
    let profile = prefs.clone();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    net.on_request_link(move || {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(rooms) = settings::rooms(&profile) else {
            return;
        };
        let Some(live) = rooms.into_iter().next().and_then(|r| r.live) else {
            return;
        };
        let net = ui.global::<NetworkUi>();
        net.set_error("".into());
        net.set_link("".into());
        net.set_qr_image(Default::default());
        let generation = generation.clone();
        let request = generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if !net.get_link_on() && !net.get_qr_on() {
            return;
        }
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = live.share();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let net = ui.global::<NetworkUi>();
                if generation.load(std::sync::atomic::Ordering::Relaxed) != request
                    || net.get_modal() != "invite"
                    || (ui.get_invite_url().as_str() != live.key()
                        && ui.get_invite_url().as_str() != live.legacy_key())
                {
                    return;
                }
                match result {
                    Ok(link) => {
                        net.set_qr_image(avatar::invitation_qr(&link));
                        net.set_link(link.into());
                    }
                    Err(e) => problem(&ui, e),
                }
            });
        });
    });
    let weak = window.as_weak();
    let d = draft.clone();
    let profile = prefs.clone();
    net.on_action(move |action, value| {
        let Some(ui) = weak.upgrade() else { return };
        let net = ui.global::<NetworkUi>();
        if !net.get_manages() || net.get_saving() {
            return;
        }
        net.set_error("".into());
        if action == "password-mode" && net.get_live() && !net.get_password_on() {
            net.set_setting_password(!net.get_setting_password());
            return;
        }
        if action == "pick" {
            if net.get_avatar_editable()
                && let Some(path) = avatar::pick()
            {
                load_file(&ui, &d, path);
            }
            return;
        }
        let url = ui.get_invite_url();
        let (action, value) = if action == "save-avatar" {
            if !net.get_avatar_editable() {
                return;
            }
            let result = d
                .borrow()
                .as_ref()
                .ok_or_else(|| io::Error::other("Select an image"))
                .and_then(|p| p.encode(net.get_live()));
            match result {
                Ok(photo) => ("avatar".into(), slint::SharedString::from(photo)),
                Err(e) => {
                    problem(&ui, e);
                    return;
                }
            }
        } else {
            (action, value)
        };
        if net.get_live() {
            net.set_saving(true);
            let (action, value, url) = (action.to_string(), value.to_string(), url.to_string());
            let path = profile.as_ref().clone();
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let result = settings::network_action(&path, &url, &action, &value);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    let net = ui.global::<NetworkUi>();
                    net.set_saving(false);
                    if ui.get_invite_url().as_str() != url {
                        return;
                    }
                    match result.and_then(|_| settings::rooms_public(&path)) {
                        Ok(rooms) => {
                            if matches!(action.as_str(), "transfer" | "remove")
                                || action == "avatar" && net.get_modal() == "crop"
                            {
                                net.invoke_close_modal();
                            }
                            if action == "password" {
                                net.set_password_revision(
                                    net.get_password_revision().wrapping_add(1),
                                );
                            }
                            net.set_setting_password(false);
                            net.set_error("".into());
                            apply_rooms(&ui, rooms);
                        }
                        Err(error) => problem(&ui, error),
                    }
                });
            });
            return;
        }
        let result = settings::network_action(&profile, &url, &action, &value);
        match result.and_then(|()| settings::rooms_public(&profile)) {
            Ok(rooms) => {
                if matches!(action.as_str(), "avatar" | "transfer" | "remove") {
                    net.invoke_close_modal();
                }
                net.set_setting_password(false);
                net.set_error("".into());
                apply_rooms(&ui, rooms);
            }
            Err(e) => problem(&ui, e),
        }
    });
    let weak = window.as_weak();
    net.on_login(move |host, name, pass| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let net = ui.global::<NetworkUi>();
        if net.get_joining() || host.trim().is_empty() || name.trim().is_empty() || pass.is_empty()
        {
            return;
        }
        let (host, name, pass) = (host.to_string(), name.to_string(), pass.to_string());
        start_join(&ui, &prefs, move |path, progress| {
            settings::join_on_server_with_progress(path, &host, &name, &pass, progress)
        });
    });
    net.on_clipboard(|s| clipboard_win::set_clipboard_string(&s).is_ok());
    let d = draft.clone();
    let weak = window.as_weak();
    net.on_clear_draft(move || {
        d.borrow_mut().take();
        if let Some(ui) = weak.upgrade() {
            ui.global::<NetworkUi>().set_preview(Default::default());
        }
    });
    let d = draft.clone();
    let weak = window.as_weak();
    net.on_pan(move |x, y| {
        if let Some(ui) = weak.upgrade() {
            let z = ui.global::<NetworkUi>().get_zoom();
            adjust(&ui, &d, x, y, z);
        }
    });
    let d = draft.clone();
    let weak = window.as_weak();
    net.on_scale(move |z| {
        if let Some(ui) = weak.upgrade() {
            adjust(&ui, &d, 0., 0., z);
        }
    });
    let weak = window.as_weak();
    window.window().on_winit_window_event(move |win, event| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_version_tip_visible() {
                let press = match event {
                    WindowEvent::MouseInput { state: ElementState::Pressed, .. } => cursor_in_window(win),
                    WindowEvent::Touch(touch) if touch.phase == TouchPhase::Started => {
                        let position = touch.location.to_logical::<f32>(win.scale_factor().into());
                        Some((position.x, position.y))
                    }
                    _ => None,
                };
                if let Some((x, y)) = press {
                    ui.invoke_dismiss_version_tip_at(x, y);
                }
            }
            let net = ui.global::<NetworkUi>();
            if let WindowEvent::ScaleFactorChanged { scale_factor, .. } = event
                && net.get_modal() == "crop"
                && let Some(photo) = draft.borrow().as_ref()
            {
                net.set_preview(photo.preview(*scale_factor as f32));
            }
            if avatar_editor_available(&ui) && net.get_modal().is_empty()
            {
                match event {
                    WindowEvent::HoveredFile(_) => net.set_dragging_file(true),
                    WindowEvent::HoveredFileCancelled => net.set_dragging_file(false),
                    WindowEvent::DroppedFile(path) => {
                        net.set_dragging_file(false);
                        let bounds = net.get_drop_bounds();
                        let on_tile = cursor_in_window(win).is_some_and(|(x, y)| {
                            (bounds.x..bounds.x + bounds.w).contains(&x)
                                && (bounds.y..bounds.y + bounds.h).contains(&y)
                        });
                        if on_tile {
                            load_file(&ui, &draft, path.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        EventResult::Propagate
    });
}

fn report_copy(ui: &RoomWindow, result: io::Result<String>) {
    let net = ui.global::<NetworkUi>();
    let copied = match result {
        Ok(link) => ui.invoke_copy(link.into()),
        Err(error) => {
            show_error(ui, error);
            false
        }
    };
    net.set_copied_link(copied);
    net.set_copy_result(net.get_copy_result().wrapping_add(1));
}
