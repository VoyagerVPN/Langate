use std::{
    io, ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE},
    System::Services::*,
};

pub const NAME: &str = "LangateNetwork";
pub const RESTORE_SSH: u32 = 128;

pub fn request_ssh_restore() -> io::Result<()> {
    let name: Vec<u16> = format!("{}Network", product()?)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let scm =
            ServiceHandle::checked(OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT))?;
        let service = ServiceHandle::checked(OpenServiceW(
            scm.0,
            name.as_ptr(),
            SERVICE_USER_DEFINED_CONTROL,
        ))?;
        let mut status = SERVICE_STATUS::default();
        if ControlService(service.0, RESTORE_SSH, &mut status) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn product() -> io::Result<String> {
    let exe = std::env::current_exe()?;
    let package = exe.with_file_name("package.id");
    let marker = match std::fs::read_to_string(package) {
        Ok(marker) => marker,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("Langate".into()),
        Err(e) => return Err(e),
    };
    let (product, _) = marker.split_once('|').ok_or(io::ErrorKind::InvalidData)?;
    if matches!(product, "Langate" | "Uplink") {
        return Ok(product.to_owned());
    }
    if let Some(suffix) = product
        .strip_prefix("Langate-QA-")
        .or_else(|| product.strip_prefix("Uplink-QA-"))
        && !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Ok(product.to_owned());
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

pub fn machine_package() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramFiles, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath},
    };
    let marker = std::fs::read_to_string(std::env::current_exe()?.with_file_name("package.id"))?;
    let (_, tag) = marker.trim().split_once('|').ok_or(io::ErrorKind::InvalidData)?;
    if tag.len() != 20 || !tag.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let root = unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KNOWN_FOLDER_FLAG(0), None)
            .map_err(io::Error::other)?;
        let root = std::ffi::OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.0.cast()));
        std::path::PathBuf::from(root)
    };
    Ok(root.join(product()?).join("packages").join(tag))
}

pub fn power(enabled: bool) -> io::Result<()> {
    set_running(&format!("{}Network", product()?), enabled)
}

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    fn checked(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub fn set_running(name: &str, enabled: bool) -> io::Result<()> {
    if name.contains('\0') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let manager = ServiceHandle::checked(unsafe {
        OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT)
    })?;
    let access = SERVICE_QUERY_STATUS | if enabled { SERVICE_START } else { SERVICE_STOP };
    let service =
        ServiceHandle::checked(unsafe { OpenServiceW(manager.0, name.as_ptr(), access) })?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let target = if enabled {
        SERVICE_RUNNING
    } else {
        SERVICE_STOPPED
    };
    let mut requested = false;
    loop {
        let mut status = SERVICE_STATUS::default();
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState == target {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        if requested
            && enabled
            && status.dwCurrentState == SERVICE_STOPPED
            && status.dwWin32ExitCode != 0
        {
            return Err(io::Error::from_raw_os_error(status.dwWin32ExitCode as i32));
        }
        if !requested && matches!(status.dwCurrentState, SERVICE_RUNNING | SERVICE_STOPPED) {
            let ok = unsafe {
                if enabled {
                    StartServiceW(service.0, 0, ptr::null())
                } else {
                    ControlService(service.0, SERVICE_CONTROL_STOP, &mut status)
                }
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                let concurrent = if enabled {
                    ERROR_SERVICE_ALREADY_RUNNING
                } else {
                    ERROR_SERVICE_NOT_ACTIVE
                };
                if error.raw_os_error() != Some(concurrent as i32) {
                    return Err(error);
                }
            }
            requested = true;
        }
        thread::sleep(Duration::from_millis(100));
    }
}
