use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::System::Threading::*;

pub fn listen() -> io::Result<OwnedHandle> {
    named("Local\\Langate.Room.Changed.v2")
}
// Отдельное auto-reset событие не даёт окну комнаты и меню трея перехватывать пробуждение друг у друга.
pub fn listen_tray_menu() -> io::Result<OwnedHandle> {
    named("Local\\Langate.TrayMenu.Changed.v1")
}
pub fn listen_update() -> io::Result<OwnedHandle> {
    named("Local\\Langate.Update.Changed.v1")
}
pub fn notify_update() -> io::Result<()> {
    signal(&listen_update()?)
}
fn named(name: &str) -> io::Result<OwnedHandle> {
    let h = unsafe {
        CreateEventW(
            std::ptr::null(),
            0,
            0,
            event_name(name).as_ptr(),
        )
    };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn event_name(name: &str) -> Vec<u16> {
    #[cfg(test)]
    if let Some(scoped) = tests::scoped_test_name(name) {
        return crate::control::scoped_name(&scoped);
    }
    crate::control::scoped_name(name)
}

fn signal(event: &OwnedHandle) -> io::Result<()> {
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn notify() -> io::Result<()> {
    let room = listen().and_then(|event| signal(&event));
    let tray_menu = listen_tray_menu().and_then(|event| signal(&event));
    room?;
    tray_menu?;
    crate::control::refresh_tray_icon();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};

    static NEXT_SCOPE_ID: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        static TEST_SCOPE: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(super) fn scoped_test_name(name: &str) -> Option<String> {
        TEST_SCOPE.with(|scope| {
            scope
                .borrow()
                .as_ref()
                .map(|suffix| format!("{name}.{suffix}"))
        })
    }

    // Изолирует именованные Win32-события теста от живого процесса Langate и параллельных прогонов.
    struct ScopeGuard;

    impl ScopeGuard {
        fn enter() -> Self {
            let id = NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed);
            let suffix = format!("test.{}.{id}", std::process::id());
            TEST_SCOPE.with(|scope| *scope.borrow_mut() = Some(suffix));
            Self
        }
    }

    impl Drop for ScopeGuard {
        fn drop(&mut self) {
            TEST_SCOPE.with(|scope| *scope.borrow_mut() = None);
        }
    }

    fn poll(handle: &OwnedHandle) -> u32 {
        unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) }
    }

    #[test]
    fn notify_wakes_both_room_and_tray_menu_listeners_without_stealing() {
        let _scope = ScopeGuard::enter();
        let room = listen().unwrap();
        let room_peer = listen().unwrap();
        let tray_menu = listen_tray_menu().unwrap();
        let update = listen_update().unwrap();

        assert_eq!(poll(&room), WAIT_TIMEOUT);
        assert_eq!(poll(&tray_menu), WAIT_TIMEOUT);
        assert_eq!(poll(&update), WAIT_TIMEOUT);

        // Один notify() пробуждает и окно комнаты, и меню трея при чтении room -> tray_menu.
        notify().unwrap();
        assert_eq!(poll(&room), WAIT_OBJECT_0);
        // Второй хэндл того же имени подтверждает реальное разделяемое auto-reset событие Win32.
        assert_eq!(poll(&room_peer), WAIT_TIMEOUT);
        assert_eq!(poll(&tray_menu), WAIT_OBJECT_0);
        assert_eq!(poll(&update), WAIT_TIMEOUT);
        assert_eq!(poll(&room), WAIT_TIMEOUT);
        assert_eq!(poll(&tray_menu), WAIT_TIMEOUT);

        // В обратном порядке tray_menu -> room пробуждение также не перехватывается.
        notify().unwrap();
        assert_eq!(poll(&tray_menu), WAIT_OBJECT_0);
        assert_eq!(poll(&room), WAIT_OBJECT_0);
        assert_eq!(poll(&room), WAIT_TIMEOUT);
        assert_eq!(poll(&tray_menu), WAIT_TIMEOUT);

        // Канал обновлений изолирован от событий комнаты и меню трея.
        notify_update().unwrap();
        assert_eq!(poll(&update), WAIT_OBJECT_0);
        assert_eq!(poll(&room), WAIT_TIMEOUT);
        assert_eq!(poll(&tray_menu), WAIT_TIMEOUT);
    }
}
