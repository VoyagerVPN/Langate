use super::{GrantWatch, SavedListener};
use crate::{service_control, settings::password};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
    System::Registry::*,
};

struct Location {
    hive: HKEY,
    subkey: Vec<u16>,
    name: Vec<u16>,
    context: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    sid: String,
    prefs: std::path::PathBuf,
    network: String,
    request: String,
    sealed: String,
}

impl Location {
    fn new(watch: &GrantWatch, elevated: bool) -> io::Result<Self> {
        let context = serde_json::to_string(&(
            service_control::product()?,
            &watch.network,
            &watch.request,
            elevated,
        ))?;
        let id = format!("{:x}", Sha256::digest(context.as_bytes()));
        Ok(Self {
            hive: if elevated {
                HKEY_LOCAL_MACHINE
            } else {
                HKEY_CURRENT_USER
            },
            subkey: super::wide(format!(
                "Software\\{}\\SSH approvals",
                service_control::product()?
            )),
            name: super::wide(id),
            context,
        })
    }

    fn bytes(&self) -> io::Result<Option<Vec<u8>>> {
        let mut data = vec![0u8; 16384];
        let mut len = data.len() as u32;
        let code = unsafe {
            RegGetValueW(
                self.hive,
                self.subkey.as_ptr(),
                self.name.as_ptr(),
                RRF_RT_REG_BINARY,
                ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut len,
            )
        };
        match code {
            0 => {
                data.truncate(len as usize);
                Ok(Some(data))
            }
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            _ => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

pub(super) fn save(watch: &GrantWatch, saved: &SavedListener) -> io::Result<()> {
    let dest = Location::new(watch, saved.administrator)?;
    let sealed = password::protect(&dest.context, &serde_json::to_string(saved)?)?;
    let data = serde_json::to_vec(&Record {
        sid: super::ssh_keys::current_sid()?,
        prefs: watch.prefs.clone(),
        network: watch.network.clone(),
        request: watch.request.clone(),
        sealed,
    })?;
    let code = unsafe {
        RegSetKeyValueW(
            dest.hive,
            dest.subkey.as_ptr(),
            dest.name.as_ptr(),
            REG_BINARY,
            data.as_ptr().cast(),
            data.len() as u32,
        )
    };
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(super) fn load(watch: &GrantWatch, elevated: bool) -> io::Result<Option<SavedListener>> {
    let src = Location::new(watch, elevated)?;
    let Some(bytes) = src.bytes()? else {
        return Ok(None);
    };
    let record: Record = serde_json::from_slice(&bytes)?;
    if record.sid != super::ssh_keys::current_sid()?
        || record.network != watch.network
        || record.request != watch.request
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let saved: SavedListener =
        serde_json::from_str(&password::unprotect(&src.context, &record.sealed)?)?;
    if saved.administrator != elevated {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(saved))
}

pub(super) fn wake_service(watch: &GrantWatch) -> io::Result<()> {
    let dest = Location::new(watch, true)?;
    let subkey = super::wide(format!(
        "Software\\{}\\SSH resume",
        service_control::product()?
    ));
    let now = chrono::Utc::now().timestamp();
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            dest.name.as_ptr(),
            REG_QWORD,
            (&now as *const i64).cast(),
            8,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    service_control::request_ssh_restore()
}

pub(super) fn approved_watch(id: &str) -> io::Result<GrantWatch> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let src = Location {
        hive: HKEY_LOCAL_MACHINE,
        subkey: super::wide(format!(
            "Software\\{}\\SSH approvals",
            service_control::product()?
        )),
        name: super::wide(id),
        context: String::new(),
    };
    let record: Record = serde_json::from_slice(&src.bytes()?.ok_or(io::ErrorKind::NotFound)?)?;
    let pid = crate::control::tray_pid_at(&record.prefs).ok_or(io::ErrorKind::NotConnected)?;
    let watch = GrantWatch {
        prefs: record.prefs,
        network: record.network,
        request: record.request,
        pid,
    };
    if record.sid != super::ssh_keys::current_sid()?
        || Location::new(&watch, true)?.name != src.name
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(watch)
}

pub(super) fn remove(watch: &GrantWatch, elevated: bool) -> io::Result<()> {
    let dest = Location::new(watch, elevated)?;
    let code = unsafe { RegDeleteKeyValueW(dest.hive, dest.subkey.as_ptr(), dest.name.as_ptr()) };
    match code {
        0 | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        _ => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

pub(crate) fn clear_closed(watch: &GrantWatch) -> io::Result<()> {
    let standard = Location::new(watch, false)?;
    if standard.bytes()?.is_some() {
        remove(watch, false)?;
    }
    let machine = Location::new(watch, true)?;
    if machine.bytes()?.is_some() {
        return wake_service(watch);
    }
    let subkey = super::wide(format!(
        "Software\\{}\\SSH resume",
        service_control::product()?
    ));
    let code =
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, subkey.as_ptr(), machine.name.as_ptr()) };
    match code {
        0 | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        _ => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
