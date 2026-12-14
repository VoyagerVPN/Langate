#![windows_subsystem = "windows"]

mod discovery;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    io::{self, Write},
    mem,
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE},
    System::{JobObjects::*, Services::*, Threading::CREATE_NO_WINDOW},
};

static STOP: AtomicBool = AtomicBool::new(false);
static RESTORE_SSH: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => (),
        langate::service_control::RESTORE_SSH => RESTORE_SSH.store(true, Ordering::Release),
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> io::Result<()> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwWaitHint: if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) {
            5000
        } else {
            0
        },
        ..Default::default()
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Engine {
    process: Child,
    _job: OwnedHandle,
}

impl Engine {
    fn start(directory: &Path) -> io::Result<Self> {
        let job = unsafe {
            let handle = CreateJobObjectW(ptr::null(), ptr::null());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            OwnedHandle::from_raw_handle(handle)
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            if SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                mem::size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let mut process = Command::new(directory.join("langate-engine.exe"))
            .current_dir(directory)
            .env_clear()
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?,
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            let _ = process.kill();
            let _ = process.wait();
            return Err(error);
        }
        Ok(Self { process, _job: job })
    }

    fn stop(mut self) -> io::Result<()> {
        drop(self.process.stdin.take());
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if self.process.try_wait()?.is_some() {
                drop(self._job);
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        drop(self._job);
        self.process.wait()?;
        Ok(())
    }
}

fn serve(handle: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    report(handle, SERVICE_START_PENDING, 0)?;
    let executable = std::env::current_exe()?;
    let directory = executable.parent().ok_or(io::ErrorKind::NotFound)?;
    let mut discovery = None;
    let mut next_discovery = std::time::Instant::now();
    let mut previous = BTreeMap::new();
    let mut engine: Option<Engine> = None;
    let mut next_ssh = std::time::Instant::now();
    let mut dispatcher: Option<Child> = None;
    report(handle, SERVICE_RUNNING, 0)?;
    while !STOP.load(Ordering::Acquire) {
        if next_ssh <= std::time::Instant::now() && RESTORE_SSH.swap(false, Ordering::AcqRel) {
            next_ssh = std::time::Instant::now() + Duration::from_secs(8);
            if dispatcher
                .as_mut()
                .is_none_or(|child| child.try_wait().ok().flatten().is_some())
            {
                let ps = Path::new(&std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?)
                    .join("System32/WindowsPowerShell/v1.0/powershell.exe");
                let script = include_str!("ssh_host/dispatch.ps1")
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>();
                dispatcher = Command::new(ps)
                    .args([
                        "-NoLogo",
                        "-NoProfile",
                        "-NonInteractive",
                        "-EncodedCommand",
                    ])
                    .arg(STANDARD.encode(script))
                    .env(
                        "UPLINK_SERVICE_PRODUCT",
                        langate::service_control::product()?,
                    )
                    .env("UPLINK_SERVICE_BINARY", &executable)
                    .current_dir(directory)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .ok();
            }
        }
        let desired = langate::tunnel_profile::loaded()?;
        if previous != desired {
            if engine.is_none() {
                engine = Some(Engine::start(directory)?);
            }
            let pipe = engine
                .as_mut()
                .and_then(|e| e.process.stdin.as_mut())
                .ok_or(io::ErrorKind::BrokenPipe)?;
            let configs = desired
                .iter()
                .map(|(id, p)| Ok((id, p.config()?)))
                .collect::<io::Result<BTreeMap<_, _>>>()?;
            let mut snapshot = serde_json::to_vec(&configs)?;
            snapshot.push(b'\n');
            pipe.write_all(&snapshot)?;
            next_discovery = std::time::Instant::now();
            previous = desired;
        }
        if std::time::Instant::now() >= next_discovery {
            let result = discovery::Discovery::refresh(
                &mut discovery,
                directory,
                previous.values().map(|p| p.ip).collect(),
            );
            next_discovery = std::time::Instant::now()
                + Duration::from_secs(if result.is_err() { 15 } else { 1 });
            if result.is_err() {
                discovery.take();
            }
        }
        if let Some(child) = &mut engine {
            if child.process.try_wait()?.is_some() {
                return Err(io::Error::other("Network engine stopped"));
            }
        }
        thread::sleep(Duration::from_millis(350));
    }
    report(handle, SERVICE_STOP_PENDING, 0)?;
    if let Some(engine) = engine {
        engine.stop()?;
    }
    Ok(())
}

unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    if argc == 0 || argv.is_null() {
        return;
    }
    let handle = unsafe { RegisterServiceCtrlHandlerExW(*argv, Some(control), ptr::null()) };
    if handle.is_null() {
        return;
    }
    let error = serve(handle)
        .err()
        .map(|e| {
            e.raw_os_error()
                .map(|n| n as u32)
                .unwrap_or(ERROR_GEN_FAILURE)
        })
        .unwrap_or(0);
    let _ = report(handle, SERVICE_STOPPED, error);
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, id] = args.as_slice() && flag == "--restore-approved-ssh" {
        std::process::exit(i32::from(langate::ssh_host::serve_restored_admin(id).is_err()));
    }
    if let [flag, port, nonce, spec] = args.as_slice()
        && flag == "--ssh-host"
    {
        let result = langate::ssh_host::serve(port, nonce, spec);
        std::process::exit(i32::from(result.is_err()));
    }
    let mut name: Vec<u16> = langate::service_control::NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let services = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(services.as_ptr()) } == 0 {
        std::process::exit(1);
    }
}
