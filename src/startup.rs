use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*};
use windows_sys::core::{PCWSTR, w};

const RUN: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const NAME: PCWSTR = w!("Langate");
const LEGACY_NAME: PCWSTR = w!("Uplink");

pub fn enabled() -> io::Result<bool> {
    let read = |name| {
        let mut size = 0;
        unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                RUN,
                name,
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        }
    };
    match read(NAME) {
        0 => Ok(true),
        ERROR_FILE_NOT_FOUND => match read(LEGACY_NAME) {
            0 => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            result => Err(io::Error::from_raw_os_error(result as i32)),
        },
        result => Err(io::Error::from_raw_os_error(result as i32)),
    }
}

pub fn set(enable: bool) -> io::Result<()> {
    let result = if enable {
        let exe = std::env::current_exe()?.with_file_name("langate.exe");
        if !exe.is_file() {
            return Err(io::Error::other("Cannot find langate.exe for startup"));
        }
        let command: Vec<u16> = std::iter::once(34)
            .chain(exe.as_os_str().encode_wide())
            .chain("\" --background\0".encode_utf16())
            .collect();
        let status = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                RUN,
                NAME,
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        };
        if status == 0 {
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, LEGACY_NAME) };
        }
        status
    } else {
        let status = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, NAME) };
        let legacy = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, LEGACY_NAME) };
        if status == 0 || legacy == 0 { 0 } else { status }
    };
    if result == 0 || (!enable && result == ERROR_FILE_NOT_FOUND) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}
