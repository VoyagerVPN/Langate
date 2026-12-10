use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{self, Platform, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, PhysicalSize, Rgb8Pixel};
use std::{cell::Cell, rc::Rc, time::Duration};

slint::include_modules!();
#[path = "../src/update_notes.rs"]
mod update_notes;

struct TestDesktop {
    surface: Rc<MinimalSoftwareWindow>,
    time_ms: Rc<Cell<u64>>,
}

#[test]
fn redesign_reference_frames() {
    let Ok(out) = std::env::var("UPLINK_REDESIGN_OUTPUT") else { return };
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(10)),
    })).unwrap();
    let ui = RoomWindow::new().unwrap();
    slint::select_bundled_translation("ru").unwrap();
    ui.global::<UpdateUi>().set_version("0.3.0".into());
    ui.set_nickname("Ranazy".into());
    ui.set_joined(true);
    ui.set_invite_url("fixture".into());
    ui.set_room_name("После работы".into());
    ui.set_room_server("after-hours.example".into());
    ui.set_password_shareable(true);
    let net = ui.global::<NetworkUi>();
    net.set_manages(true);
    net.set_link_on(true);
    net.set_password_on(true);
    net.set_qr_on(true);
    ui.set_rooms(slint::ModelRc::new(slint::VecModel::from(
        [("После работы", "ПР", "fixture"), ("Кооп", "К", "coop"), ("Арена", "А", "arena"),
            ("Еловый бор", "Ел", "pine"), ("Ночная смена", "НС", "night")]
            .into_iter().map(|(name, initials, url)| SavedRoom {
                name: name.into(), initials: initials.into(), url: url.into(),
                server: format!("{url}.example").into(), ..Default::default()
            }).collect::<Vec<_>>()
    )));
    ui.set_members(slint::ModelRc::new(slint::VecModel::from(
        [("Bishop", 17, 0), ("Kaiser", 15, 0), ("Mira", 10, 24), ("Orbit", 12, 93), ("Ranazy", 11, 38),
            ("Базальт", 13, 186), ("Грай", 16, 0), ("Еловый", 14, 0)]
            .into_iter().map(|(nick, ip, ms)| Member {
                nick: nick.into(), ip: format!("192.0.2.{ip}").into(), own: ip == 11, creator: ip == 11,
                admin: ip == 12, ping: PingReading { bars: langate::peers::signal_bars((ms > 0).then_some(ms)), ms: ms as i32 },
                ..Default::default()
            }).collect::<Vec<_>>()
    )));
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let capture = |name| {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        platform::update_timers_and_animations();
        surface.request_redraw();
        assert!(surface.draw_if_needed(|r| { r.render(&mut pixels, 388); }));
        let bytes = pixels.into_iter().flat_map(|p| [p.r, p.g, p.b]).collect::<Vec<_>>();
        image::save_buffer(std::path::Path::new(&out).join(format!("{name}.png")), &bytes,
            388, 540, image::ColorType::Rgb8).unwrap();
    };
    let click = |x, y| {
        use slint::platform::PointerEventButton;
        let position = LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        ui.window().dispatch_event(WindowEvent::PointerMoved { position });
        ui.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window().dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    capture("rust-roster");
    click(355., 74.);
    capture("rust-network-menu");
    click(10., 480.);
    ui.global::<UpdateUi>().set_phase(UpdatePhase::Found);
    ui.global::<UpdateUi>().set_target("0.3.1".into());
    click(248., 31.);
    capture("rust-notifications");
    click(10., 480.);
    ui.set_settings_open(true);
    ui.set_language_name("Русский".into());
    capture("rust-settings");
    ui.set_settings_open(false);
    ui.set_welcome_open(true);
    capture("rust-welcome");
    ui.set_welcome_open(false);
    let ssh = ui.global::<SshUi>();
    ssh.set_requester("Orbit".into());
    ssh.set_network_name("После работы".into());
    ssh.set_initials("ПР".into());
    ssh.set_active_id("fixture".into());
    capture("rust-ssh-request");
    ssh.set_active_id("".into());
    ui.set_adding_network(true);
    capture("rust-join");
    net.set_credentials(true);
    capture("rust-join-password");
}
impl Platform for TestDesktop {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.surface.clone())
    }
    fn duration_since_start(&self) -> Duration {
        Duration::from_millis(self.time_ms.get())
    }
}

#[test]
fn a_timed_ssh_badge_counts_down_while_its_tooltip_is_open() {
    const EPOCH: i64 = 2_500_000_000_000;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time_ms = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: time_ms.clone(),
    })).unwrap();
    let ui = RoomWindow::new().unwrap();
    slint::select_bundled_translation("ru").unwrap();
    ui.set_joined(true);
    ui.set_room_name("После работы".into());
    ui.global::<UpdateUi>().set_version("0.3.7".into());
    let clock = time_ms.clone();
    ui.global::<SshUi>().on_clock(move || EPOCH + clock.get() as i64);
    let member = |until| Member {
        nick: "Mira".into(),
        ip: "192.0.2.10".into(),
        ssh_outbound_access: true,
        ssh_outbound_until: until,
        ..Default::default()
    };
    ui.set_members(slint::ModelRc::from([member(EPOCH + 901_500)]));
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = |now| {
        time_ms.set(now);
        platform::update_timers_and_animations();
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|renderer| { renderer.render(&mut pixels, 388); });
        pixels
    };
    let initial = render(10);
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(96., 140.),
    });
    let first = render(1500);
    let next = render(2500);
    assert!(first != initial, "Hovering over the SSH icon shows its tooltip");
    assert!(first != next, "The remaining time changes without moving the pointer");
    if let Some(out) = std::env::var_os("UPLINK_SETTINGS_QA_OUTPUT") {
        let path = std::path::Path::new(&out).join("ssh-time-remaining.png");
        let bytes: Vec<_> = next.iter().flat_map(|p| [p.r,p.g,p.b]).collect();
        image::save_buffer(path, &bytes, 388, 540, image::ColorType::Rgb8).unwrap();
    }
    for (left, top) in [(96, 148), (248, 148), (96, 184), (248, 184)] {
        for y in top..top + 6 {
            for x in left..left + 6 {
                let pixel = next[y * 388 + x];
                assert!(pixel.r <= 73 && pixel.g <= 78 && pixel.b <= 84,
                    "The rounded corner is no brighter than the tooltip border at {x},{y}: {pixel:?}");
            }
        }
    }
    ui.window().dispatch_event(WindowEvent::PointerExited);
    ui.set_members(slint::ModelRc::from([member(0)]));
    let without_hover = render(3000);
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(96., 140.),
    });
    let without_expiry = render(4500);
    assert!(without_expiry != without_hover, "The unlimited grant still shows its status");
    assert!(without_expiry == render(5500), "The unlimited grant has no countdown");
}

#[test]
fn hovering_server_signal_displays_and_dismisses_custom_tooltip() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time_ms = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: time_ms.clone(),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.set_members(slint::ModelRc::new(slint::VecModel::from(vec![
        Member {
            own: true,
            ping: PingReading { bars: 3, ms: 38 },
            ..Default::default()
        },
        Member {
            nick: "Bishop".into(),
            ..Default::default()
        },
    ])));
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        pixels
    };
    let before = render();
    // У второй строки нет замера. Все три полоски серые, место для числа свободно.
    for x in [177, 182, 187] {
        assert!(
            (155..183).any(|y| {
                let p = before[y * 388 + x];
                (p.r, p.g, p.b) == (82, 86, 92)
            }),
            "Нет серой полоски при x={x}"
        );
    }
    assert!((155..183).all(|y| (195..238).all(|x| before[y * 388 + x].r < 80)));

    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(184., 141.),
    });
    time_ms.set(1500);
    platform::update_timers_and_animations();
    let shown = render();
    // Фон всплывающей карточки занимает заметную область за пределами самого индикатора.
    let card_pixels = |pixels: &[Rgb8Pixel]| {
        pixels
            .iter()
            .filter(|p| (p.r, p.g, p.b) == (48, 51, 56))
            .count()
    };
    assert!(
        card_pixels(&shown) > card_pixels(&before) + 500,
        "Подсказка не появилась"
    );
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(5., 5.),
    });
    time_ms.set(3000);
    platform::update_timers_and_animations();
    assert_eq!(card_pixels(&render()), card_pixels(&before));
}

#[test]
fn an_owner_can_rename_an_offline_member_while_the_roster_refreshes() {
    use slint::platform::PointerEventButton;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(10)),
    })).unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.set_invite_url("fixture".into());
    ui.set_room_name("После работы".into());
    ui.global::<UpdateUi>().set_version("0.3.2".into());
    let net = ui.global::<NetworkUi>();
    net.set_live(true);
    net.set_owner(true);
    net.set_manages(true);
    net.set_network_nickname_supported(true);
    net.set_ssh_request_supported(true);
    let refresh = || ui.set_members(slint::ModelRc::new(slint::VecModel::from(vec![Member {
        nick: "Mira".into(), ip: "192.0.2.10".into(), node: "fe123abc45".into(), ..Default::default()
    }])));
    refresh();
    let renamed = Rc::new(Cell::new(false));
    let received = renamed.clone();
    ui.on_rename_member(move |participant, name| {
        assert_eq!(participant, "fe123abc45");
        assert_eq!(name, "Mira LAN");
        received.set(true);
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let click = |x, y| {
        let position = LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        ui.window().dispatch_event(WindowEvent::PointerMoved { position });
        ui.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window().dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    let capture = |name: &str| {
        if let Some(directory) = std::env::var_os("UPLINK_SETTINGS_QA_OUTPUT") {
            let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
            surface.request_redraw();
            surface.draw_if_needed(|renderer| { renderer.render(&mut pixels, 388); });
            let bytes: Vec<_> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
            image::save_buffer(std::path::Path::new(&directory).join(name), &bytes, 388, 540, image::ColorType::Rgb8).unwrap();
        }
    };
    click(355., 148.);
    capture("offline-menu.png");
    refresh();
    capture("offline-menu-refreshed.png");
    click(245., 209.);
    capture("offline-nickname.png");
    assert!(!ui.get_can_prompt_ssh(), "The nickname dialog should be open");
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: " LAN".into() });
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: slint::platform::Key::Return.into() });
    assert!(renamed.get(), "The editor should submit the selected member and nickname");
}

#[test]
fn an_unsupported_member_action_shows_the_server_update_hint_on_hover() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time_ms = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: time_ms.clone(),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.set_room_name("Legacy network".into());
    ui.global::<NetworkUi>().set_live(true);
    ui.set_members(slint::ModelRc::new(slint::VecModel::from(vec![Member {
        nick: "Mira".into(),
        ip: "192.0.2.10".into(),
        ..Default::default()
    }])));
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let more = LogicalPosition::new(355., 148.);
    for event in [
        WindowEvent::PointerPressed { position: more, button: slint::platform::PointerEventButton::Left },
        WindowEvent::PointerReleased { position: more, button: slint::platform::PointerEventButton::Left },
    ] {
        ui.window().dispatch_event(event);
    }
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|renderer| { renderer.render(&mut pixels, 388); });
        pixels
    };
    let hint_pixels = |pixels: &[Rgb8Pixel]| {
        pixels.iter().filter(|p| (p.r, p.g, p.b) == (48, 51, 56)).count()
    };
    let before = hint_pixels(&render());
    ui.window().dispatch_event(WindowEvent::PointerMoved { position: LogicalPosition::new(250., 180.) });
    time_ms.set(1500);
    platform::update_timers_and_animations();
    let shown = render();
    assert!(hint_pixels(&shown) > before + 500, "The disabled action still explains how to enable it");
    if let Some(directory) = std::env::var_os("UPLINK_SETTINGS_QA_OUTPUT") {
        let bytes: Vec<_> = shown.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
        let output = std::path::Path::new(&directory).join("server-update-hint.png");
        image::save_buffer(output, &bytes, 388, 540, image::ColorType::Rgb8).unwrap();
    }
}

#[test]
fn invitation_copy_shows_a_check_for_two_seconds() {
    use slint::platform::PointerEventButton;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clock = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: clock.clone(),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    let net = ui.global::<NetworkUi>();
    net.set_modal("invite".into());
    net.set_method("link".into());
    net.set_link_on(true);
    net.set_link("uplink://join/after-hours".into());
    let calls = Rc::new(Cell::new(0));
    let count = calls.clone();
    net.on_clipboard(move |text| {
        assert_eq!(text, "uplink://join/after-hours");
        count.set(count.get() + 1);
        true
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let check_visible = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        (290..326).any(|y| {
            (318..350).any(|x| {
                let p = pixels[y * 388 + x];
                p.g > 140 && p.g > p.b.saturating_add(45)
            })
        })
    };
    let position = LogicalPosition::new(334., 308.);
    let button = PointerEventButton::Left;
    assert!(!check_visible());
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
    platform::update_timers_and_animations();
    assert_eq!(calls.get(), 1);
    assert!(check_visible());
    clock.set(2011);
    platform::update_timers_and_animations();
    assert!(!check_visible());
}

#[test]
fn address_shows_copy_on_hover_then_acknowledges_each_click_for_two_seconds() {
    verify_address_copy(false);
}

#[test]
fn confirmed_ping_shows_a_spinner_until_the_virtual_address_can_be_copied() {
    use slint::platform::PointerEventButton;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(100)),
    })).unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.set_room_name("Minecraft508".into());
    ui.set_own_ip_pending(true);
    let set_own_ping = |bars| {
        ui.set_members(slint::ModelRc::new(slint::VecModel::from(vec![Member {
            nick: "You".into(), own: true, ip: "192.0.2.11".into(),
            ping: PingReading { bars, ms: 38 }, ..Default::default()
        }])));
    };
    let copies = Rc::new(Cell::new(0));
    let copied = copies.clone();
    ui.on_copy(move |address| {
        assert_eq!(address, "192.0.2.11");
        copied.set(copied.get() + 1);
        true
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        assert!(surface.draw_if_needed(|r| { r.render(&mut pixels, 388); }));
        pixels
    };
    let position = LogicalPosition::new(262., 141.);
    let click = || {
        let button = PointerEventButton::Left;
        ui.window().dispatch_event(WindowEvent::PointerMoved { position });
        ui.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window().dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    set_own_ping(0);
    let no_ping = render();
    set_own_ping(3);
    let pending = render();
    let center = |pixels: &[Rgb8Pixel]| {
        let mut columns = (238..292).filter(|&x| {
            (131..152).any(|y| pixels[y * 388 + x] != no_ping[y * 388 + x])
        });
        let left = columns.next().expect("В ячейке IP должен появиться индикатор или текст");
        (left + columns.last().unwrap_or(left)) as f32 / 2.
    };
    let spinner_center = center(&pending);
    click();
    assert_eq!(copies.get(), 0);
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(10., 400.),
    });
    ui.set_own_ip_pending(false);
    let ip_center = center(&render());
    assert!((spinner_center - ip_center).abs() <= 2., "Центры спиннера и адреса: {spinner_center} и {ip_center}");
    ui.window().dispatch_event(WindowEvent::PointerMoved { position });
    let ready = render();
    click();
    assert_eq!(copies.get(), 1);
    if let Some(directory) = std::env::var_os("UPLINK_IP_CELL_QA_OUTPUT") {
        for (name, pixels) in [("ip-pending.png", pending), ("ip-ready.png", ready)] {
            let bytes = pixels.into_iter().flat_map(|p| [p.r, p.g, p.b]).collect::<Vec<_>>();
            image::save_buffer(std::path::Path::new(&directory).join(name), &bytes,
                388, 540, image::ColorType::Rgb8).unwrap();
        }
    }
}

#[test]
fn copying_the_server_address_inside_network_actions_shows_a_receipt() {
    verify_address_copy(true);
}

fn verify_address_copy(server: bool) {
    use slint::platform::PointerEventButton;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: time.clone(),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.set_members(slint::ModelRc::new(slint::VecModel::from(vec![Member {
        own: true,
        ip: "192.0.2.11".into(),
        ..Default::default()
    }])));
    ui.set_room_server("lan".into());
    let calls = Rc::new(Cell::new(0));
    let copied = calls.clone();
    ui.on_copy(move |address| {
        assert_eq!(address, if server { "lan" } else { "192.0.2.11" });
        copied.set(copied.get() + 1);
        true
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        pixels
    };
    let click_at = |at| {
        let button = PointerEventButton::Left;
        ui.window().dispatch_event(WindowEvent::PointerMoved { position: at });
        ui.window().dispatch_event(WindowEvent::PointerPressed { position: at, button });
        ui.window().dispatch_event(WindowEvent::PointerReleased { position: at, button });
        platform::update_timers_and_animations();
    };
    if server {
        click_at(LogicalPosition::new(355., 77.));
        click_at(LogicalPosition::new(215., 110.));
        assert_eq!(calls.get(), 1);
        let receipt = |pixels: &[Rgb8Pixel]| {
            (102..120).any(|y| (122..145).any(|x| {
                let p = pixels[y * 388 + x];
                p.g > 140 && p.g > p.b.saturating_add(40)
            }))
        };
        assert!(receipt(&render()));
        time.set(2020);
        platform::update_timers_and_animations();
        assert!(!receipt(&render()));
        return;
    }
    let at = LogicalPosition::new(262., 141.);
    let hover = |pos| {
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: pos })
    };
    let click = || click_at(at);
    let advance = |t| {
        time.set(t);
        platform::update_timers_and_animations();
    };
    let icon_pixels = |pixels: &[Rgb8Pixel], green| {
        let (xs, ys) = (292..313, 131..153);
        ys.flat_map(|y| xs.clone().map(move |x| y * 388 + x))
            .filter(|&i| {
                let p = pixels[i];
                if green {
                    p.g > 140 && p.g > p.b.saturating_add(40)
                } else {
                    p.r > 90
                }
            })
            .count()
    };
    let before = render();
    assert_eq!(icon_pixels(&before, false), 0);
    hover(at);
    assert!(icon_pixels(&render(), false) > 4);
    click();
    let receipt = render();
    assert!(icon_pixels(&receipt, true) > 4);
    let text_right = (238..292).rev().find(|&x| {
        (131..153).any(|y| before[y * 388 + x].r > 90)
    }).unwrap();
    let icon_left = (238..313).find(|&x| {
        (131..153).any(|y| {
            let pixel = receipt[y * 388 + x];
            pixel.g > 140 && pixel.g > pixel.b.saturating_add(40)
        })
    }).unwrap();
    assert!((1..=9).contains(&(icon_left as i32 - text_right as i32)),
        "Правый край IP и начало иконки: {text_right} и {icon_left}");
    advance(1010);
    click();
    hover(LogicalPosition::new(10., 400.));
    advance(2500);
    assert!(icon_pixels(&render(), true) > 4);
    advance(3015);
    assert_eq!(icon_pixels(&render(), false), 0);
    hover(at);
    assert!(icon_pixels(&render(), false) > 4);
    assert_eq!(icon_pixels(&render(), true), 0);
}

#[test]
fn hovering_sort_headings_brightens_only_the_text() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(0)),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        pixels
    };
    let before = render();
    for (left, right) in [(64, 173), (173, 237)] {
        ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(left as f32 + 10., 115.),
        });
        let after = render();
        let mut lighter = 0;
        for y in 107..126 {
            for x in left..right {
                let i = y * 388 + x;
                if x >= right - 12 {
                    assert_eq!(before[i], after[i], "Фон заголовка при x={x}, y={y}");
                } else if after[i].r > before[i].r {
                    lighter += 1;
                }
            }
        }
        assert!(
            lighter > 10,
            "Текст заголовка должен светлеть при наведении"
        );
    }
}

#[test]
fn title_bar_power_reflects_health_and_can_turn_the_client_back_on() {
    use slint::platform::PointerEventButton;
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(0)),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    let weak = ui.as_weak();
    ui.on_change_option(move |name, value| {
        assert_eq!(name, "power");
        weak.unwrap().set_power_on(value);
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let verify_color = |color| {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        assert!(
            (17..44)
                .flat_map(|y| (202..229).map(move |x| y * 388 + x))
                .any(|i| {
                    let p = pixels[i];
                    (p.r, p.g, p.b) == color
                }),
            "Цвет кнопки {color:?}"
        );
        assert!(!(10..42).any(|y| (198..235).any(|x| {
            let p = pixels[y * 388 + x];
            (p.r, p.g, p.b) == (140, 146, 154)
        })), "Кнопка питания не получает рамку после клика мышью");
    };
    let click = |x, y| {
        let button = PointerEventButton::Left;
        let position = LogicalPosition::new(x, y);
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        platform::update_timers_and_animations();
    };
    verify_color((191, 236, 112));
    ui.set_health("warning".into());
    verify_color((242, 169, 78));
    ui.set_health("critical".into());
    verify_color((240, 116, 116));
    click(215., 29.);
    assert!(!ui.get_power_on());
    verify_color((145, 150, 159));
    click(215., 29.);
    assert!(ui.get_power_on());
    ui.set_power_on(false);
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(194., 301.),
    });
    let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
    surface.request_redraw();
    surface.draw_if_needed(|r| {
        r.render(&mut pixels, 388);
    });
    assert_eq!(pixels[302 * 388 + 120], pixels[302 * 388 + 90]);
    for y in [294., 332.] {
        ui.set_power_on(false);
        click(194., y);
        assert!(ui.get_power_on(), "Клик по значку или подписи при y={y}");
    }
}

#[test]
fn settings_switch_highlights_on_hover_and_toggles_once_per_activation() {
    use slint::platform::{Key, PointerEventButton};
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(0)),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_settings_open(true);
    let calls = Rc::new(Cell::new(0));
    let count = calls.clone();
    let weak = ui.as_weak();
    ui.on_change_option(move |name, value| {
        assert_eq!(name, "autoconnect");
        count.set(count.get() + 1);
        weak.unwrap().set_autoconnect(value);
    });
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    ui.window()
        .dispatch_event(WindowEvent::WindowActiveChanged(true));
    let rail_color = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        let color = pixels[296 * 388 + 348];
        (color.r, color.g, color.b)
    };
    let idle = rail_color();
    let position = LogicalPosition::new(334., 296.);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    assert_ne!(rail_color(), idle);
    let button = PointerEventButton::Left;
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
    assert!(ui.get_autoconnect());
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Space.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Space.into(),
    });
    assert!(!ui.get_autoconnect());
    assert_eq!(calls.get(), 2);
}

#[test]
fn room_buttons_show_background_only_while_hovered() {
    use slint::platform::{Key, PointerEventButton};
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(0)),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.set_joined(true);
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    ui.window()
        .dispatch_event(WindowEvent::WindowActiveChanged(true));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|r| {
            r.render(&mut pixels, 388);
        });
        pixels
    };
    let header = |pixels: &[Rgb8Pixel]| {
        (10..40)
            .flat_map(|y| {
                pixels[y * 388 + 270..y * 388 + 300]
                    .iter()
                    .map(|p| (p.r, p.g, p.b))
            })
            .collect::<Vec<_>>()
    };
    let before = render();
    for (x, y, background) in [
        (208, 21, (21, 22, 24)),
        (241, 21, (21, 22, 24)),
        (340, 21, (21, 22, 24)),
    ] {
        let p = before[y * 388 + x];
        assert_eq!((p.r, p.g, p.b), background, "Фон кнопки в {x},{y}");
        ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(x as f32, y as f32),
        });
        let p = render()[y * 388 + x];
        assert_eq!((p.r, p.g, p.b), (56, 59, 64), "Наведение в {x},{y}");
    }
    let position = LogicalPosition::new(285., 24.);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    let p = render()[16 * 388 + 273];
    assert_eq!((p.r, p.g, p.b), (56, 59, 64));
    let button = PointerEventButton::Left;
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
    let p = render()[16 * 388 + 273];
    assert_eq!((p.r, p.g, p.b), (21, 22, 24), "Открытые настройки выделяются только цветом иконки");
    ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(8., 430.),
    });
    assert!(ui.get_settings_open());
    let settings = render();
    assert!(!header(&settings).contains(&(140, 146, 154)), "После клика у настроек нет рамки");
    assert!(
        header(&settings).contains(&(191, 236, 112)),
        "Открытый раздел подсвечен"
    );
    let p = settings[67 * 388 + 200];
    assert_eq!((p.r, p.g, p.b), (21, 22, 24), "Панель профиля скрыта");

    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    let keyboard = render();
    assert!(
        (9..43).any(|y| (302..336).any(|x| {
            let p = keyboard[y * 388 + x];
            (p.r, p.g, p.b) == (75, 81, 91)
        })),
        "Tab подсвечивает следующую кнопку цветом"
    );
    let back = LogicalPosition::new(35., 77.);
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: back,
        button,
    });
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: back,
        button,
    });
    assert!(!ui.get_settings_open());
    let main = render();
    assert_eq!(header(&main), header(&before));
    let p = main[67 * 388 + 200];
    assert_eq!((p.r, p.g, p.b), (21, 22, 24), "На главном экране нет панели профиля");
}

#[test]
fn the_first_run_history_tip_expires_after_ten_seconds() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time_ms = Rc::new(Cell::new(10));
    platform::set_platform(Box::new(TestDesktop { surface: surface.clone(), time_ms: time_ms.clone() })).unwrap();
    let ui = RoomWindow::new().unwrap();
    ui.global::<UpdateUi>().set_version("0.3.6".into());
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let tip_visible = || {
        platform::update_timers_and_animations();
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 388);
        });
        let pixel = pixels[55 * 388 + 346];
        (pixel.r, pixel.g, pixel.b) == (48, 51, 56)
    };
    ui.set_welcome_open(true);
    assert!(!tip_visible());
    ui.set_welcome_open(false);
    assert!(tip_visible());
    time_ms.set(10_009);
    assert!(tip_visible());
    time_ms.set(10_011);
    assert!(!tip_visible());
}

#[test]
fn update_ring_renders_intermediate_frames_and_stops_at_the_reported_progress() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let time_ms = Rc::new(Cell::new(10u64));
    platform::set_platform(Box::new(TestDesktop { surface: surface.clone(), time_ms: time_ms.clone() })).unwrap();
    let ui = RoomWindow::new().unwrap();
    let update = ui.global::<UpdateUi>();
    update.set_version("0.1.0".into());
    update.set_phase(UpdatePhase::Loading);
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let frame = |time| {
        time_ms.set(time);
        platform::update_timers_and_animations();
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|renderer| { renderer.render(&mut pixels, 388); });
        (18..40).flat_map(|y| pixels[y*388+139..y*388+165].iter().map(|p| (p.r,p.g,p.b))).collect::<Vec<_>>()
    };
    let empty = frame(20);
    update.set_percent(70);
    let frames: Vec<_> = (0..=12).map(|i| frame(21+i*16)).collect();
    let full = frame(330);
    assert_ne!(empty, full);
    assert!(frames.windows(2).filter(|w| w[0]!=w[1]).count() >= 8, "Загрузка перескочила через промежуточные кадры");
    assert_eq!(full, frame(410));
    update.set_phase(UpdatePhase::Verifying);
    let rotating: Vec<_> = (0..12).map(|i| frame(430+i*16)).collect();
    assert!(rotating.windows(2).all(|w| w[0]!=w[1]), "Дуга проверки перестала вращаться");
}

#[test]
fn long_release_notes_scroll_beside_the_text() {
    use slint::platform::PointerEventButton;

    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(TestDesktop {
        surface: surface.clone(),
        time_ms: Rc::new(Cell::new(10)),
    }))
    .unwrap();
    let ui = RoomWindow::new().unwrap();
    slint::select_bundled_translation("ru").unwrap();
    let update = ui.global::<UpdateUi>();
    update.set_phase(UpdatePhase::Ready);
    update.set_version("0.3.1".into());
    update.set_target("0.3.5".into());
    let notes = update_notes::parse(concat!(
        "# 0.3.5\n", include_str!("../release/notes/v0.3.5.md"),
        "\n# 0.3.4\n", include_str!("../release/notes/v0.3.4.md"),
        "\n# 0.3.3\n", include_str!("../release/notes/v0.3.3.md"),
        "\n# 0.3.2\n", include_str!("../release/notes/v0.3.2.md"),
    ));
    update.set_notes(slint::ModelRc::new(slint::VecModel::from(notes)));
    update.set_dialog_open(true);
    ui.show().unwrap();
    surface.set_size(PhysicalSize::new(388, 540));
    let render = || {
        let mut pixels = vec![Rgb8Pixel::default(); 388 * 540];
        surface.request_redraw();
        surface.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 388);
        });
        pixels
    };
    let thumb = |image: &[Rgb8Pixel]| {
        (135..405).find(|&y| {
            (330..348).any(|x| {
                let p = image[y * 388 + x];
                (p.r, p.g, p.b) == (104, 110, 118)
            })
        })
    };
    let transition = |pixels: &[Rgb8Pixel]| {
        pixels.iter().enumerate().filter_map(|(i, p)| {
            ((100..175).contains(&(i / 388)) && (40..270).contains(&(i % 388))
                && p.g > p.r.saturating_add(27) && p.r > 120).then_some(i)
        }).collect::<Vec<_>>()
    };
    let capture = |name, pixels: &[Rgb8Pixel]| {
        if let Some(output) = std::env::var_os("UPLINK_SETTINGS_QA_OUTPUT") {
            let bytes: Vec<_> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
            image::save_buffer(std::path::Path::new(&output).join(name), &bytes, 388, 540, image::ColorType::Rgb8).unwrap();
        }
    };
    let top = render();
    capture("update-history.png", &top);
    let pinned_version = transition(&top);
    assert!(!pinned_version.is_empty(), "The destination version is highlighted above the history");
    assert!((140..420).filter(|&y| (40..320).all(|x| {
        let p = top[y * 388 + x];
        (p.r, p.g, p.b) == (56, 59, 64)
    })).count() >= 2, "Dividers frame the history and separate releases");
    let y = thumb(&top).expect("Long notes should have a thumb");
    let x = (330..348)
        .find(|&x| {
            let p = top[(y + 3) * 388 + x];
            (p.r, p.g, p.b) == (104, 110, 118)
        })
        .unwrap();
    for line in y..y + 250 {
        for col in x - 7..x - 2 {
            let p = top[line * 388 + col];
            assert_eq!(
                (p.r, p.g, p.b),
                (32, 34, 37),
                "Text overlaps the scrollbar gutter"
            );
        }
    }
    ui.window().dispatch_event(WindowEvent::PointerScrolled {
        position: LogicalPosition::new(120., 200.),
        delta_x: 0.,
        delta_y: -52.,
    });
    let after_wheel = render();
    capture("update-history-scrolled.png", &after_wheel);
    assert_eq!(transition(&after_wheel), pinned_version, "Version transition stays visible during scroll");
    assert!(thumb(&after_wheel).unwrap() > y);
    let button = PointerEventButton::Left;
    let start = LogicalPosition::new(x as f32, (thumb(&after_wheel).unwrap() + 5) as f32);
    let end = LogicalPosition::new(x as f32, 120.);
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button,
    });
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: end });
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: end,
        button,
    });
    ui.window().dispatch_event(WindowEvent::PointerExited);
    assert_eq!(
        thumb(&render()),
        Some(y),
        "Dragging the handle back to the top"
    );
    update.set_notes(slint::ModelRc::new(slint::VecModel::from(vec![
        ReleaseNote {
            text: "Short note".into(),
            ..Default::default()
        },
    ])));
    assert!(thumb(&render()).is_none());
    let note = ReleaseNote {
        text: "New — Create a network.".into(),
        new_entry: true,
        ..Default::default()
    };
    update.set_notes(slint::ModelRc::from([note.clone()]));
    let starred = render();
    update.set_notes(slint::ModelRc::from([ReleaseNote {
        text: "\u{2003}New — Create a network.".into(),
        new_entry: false,
        ..note
    }]));
    let unmarked = render();
    assert!((160..360).any(|y| (42..52).any(|x| {
        let i = y * 388 + x;
        starred[i].r > 140 && unmarked[i].r < 70
    })), "The New marker should be visible before the text");
}
