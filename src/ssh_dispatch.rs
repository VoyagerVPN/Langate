use serde::Deserialize;
use std::{
    ffi::OsStr,
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::VARIANT_FALSE,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            TaskScheduler::{
                IExecAction, ITaskDefinition, ITaskFolder, ITaskService, TASK_ACTION_EXEC,
                TASK_CREATE, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST,
                TASK_STATE_QUEUED, TaskScheduler,
            },
            Variant::VARIANT,
        },
    },
    core::{BSTR, Interface},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
        ERROR_PATH_NOT_FOUND,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE, REG_BINARY, RRF_RT_REG_BINARY,
        RRF_RT_REG_QWORD, RegCloseKey, RegEnumValueW, RegGetValueW, RegOpenKeyExW,
    },
};

const MAX_RESUME_AGE_SECS: i64 = 30;
const APPROVAL_RECORD_LIMIT: usize = 16384;
const TASK_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

#[derive(Deserialize)]
struct ApprovalRecord {
    sid: String,
}

#[derive(Debug, PartialEq, Eq)]
struct PendingRestore {
    id: String,
    sid: String,
}

struct RegistryPaths<'a> {
    approvals_hive: HKEY,
    approvals_subkey: &'a str,
    resume_hive: HKEY,
    resume_prefix: &'a str,
    product: &'a str,
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

struct ComGuard;

impl ComGuard {
    fn init() -> windows::core::Result<Self> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        }
        Ok(Self)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

struct TaskGuard<'a> {
    folder: &'a ITaskFolder,
    name: BSTR,
}

impl Drop for TaskGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = self.folder.DeleteTask(&self.name, 0);
        }
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

fn bstr_os(value: &OsStr) -> BSTR {
    let utf16: Vec<u16> = value.encode_wide().collect();
    BSTR::from_wide(&utf16)
}

fn valid_approval_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_sid(sid: &str) -> bool {
    let Some(rest) = sid
        .strip_prefix("S-1-5-21-")
        .or_else(|| sid.strip_prefix("S-1-12-1-"))
    else {
        return false;
    };
    let mut count = 0;
    for part in rest.split('-') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn parse_approval_sid(bytes: &[u8]) -> Option<String> {
    let record: ApprovalRecord = serde_json::from_slice(bytes).ok()?;
    valid_sid(&record.sid).then_some(record.sid)
}

fn is_fresh(stamp: i64, now: i64) -> bool {
    now.checked_sub(stamp)
        .is_some_and(|age| (0..=MAX_RESUME_AGE_SECS).contains(&age))
}

fn read_resume_stamp(paths: &RegistryPaths<'_>, sid: &str, id: &str) -> Option<i64> {
    let subkey = wide(format!(
        "{}{sid}\\Software\\{}\\SSH resume",
        paths.resume_prefix, paths.product
    ));
    let name = wide(id);
    let mut stamp = 0i64;
    let mut len = size_of::<i64>() as u32;
    let code = unsafe {
        RegGetValueW(
            paths.resume_hive,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_QWORD,
            ptr::null_mut(),
            (&mut stamp as *mut i64).cast(),
            &mut len,
        )
    };
    (code == 0 && len == size_of::<i64>() as u32).then_some(stamp)
}

fn collect_pending_at(paths: &RegistryPaths<'_>, now: i64) -> io::Result<Vec<PendingRestore>> {
    let subkey = wide(paths.approvals_subkey);
    let mut raw = ptr::null_mut();
    let code = unsafe {
        RegOpenKeyExW(
            paths.approvals_hive,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut raw,
        )
    };
    if matches!(
        code,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_KEY_DELETED
    ) {
        return Ok(Vec::new());
    }
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let key = RegKey(raw);
    let mut pending = Vec::new();
    let mut buffer = vec![0u8; APPROVAL_RECORD_LIMIT];
    let mut index = 0u32;
    loop {
        let mut name = [0u16; 128];
        let mut name_len = name.len() as u32;
        let mut ty = 0u32;
        let code = unsafe {
            RegEnumValueW(
                key.0,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                &mut ty,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let Some(next) = index.checked_add(1) else {
            break;
        };
        index = next;
        match code {
            0 => (),
            ERROR_NO_MORE_ITEMS | ERROR_KEY_DELETED => break,
            ERROR_MORE_DATA => continue,
            _ => break,
        }
        if ty != REG_BINARY {
            continue;
        }
        let Ok(id) = String::from_utf16(&name[..name_len as usize]) else {
            continue;
        };
        if !valid_approval_id(&id) {
            continue;
        }
        let value_name = wide(&id);
        let mut len = buffer.len() as u32;
        let read_code = unsafe {
            RegGetValueW(
                key.0,
                ptr::null(),
                value_name.as_ptr(),
                RRF_RT_REG_BINARY,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if read_code != 0 {
            continue;
        }
        let Some(sid) = parse_approval_sid(&buffer[..len as usize]) else {
            continue;
        };
        let Some(stamp) = read_resume_stamp(paths, &sid, &id) else {
            continue;
        };
        if is_fresh(stamp, now) {
            pending.push(PendingRestore { id, sid });
        }
    }
    Ok(pending)
}

fn collect_pending(product: &str, now: i64) -> io::Result<Vec<PendingRestore>> {
    let approvals_subkey = format!("Software\\{product}\\SSH approvals");
    collect_pending_at(
        &RegistryPaths {
            approvals_hive: HKEY_LOCAL_MACHINE,
            approvals_subkey: &approvals_subkey,
            resume_hive: HKEY_USERS,
            resume_prefix: "",
            product,
        },
        now,
    )
}

fn build_task_definition(
    service: &ITaskService,
    product: &str,
    binary: &Path,
    directory: &Path,
    request: &PendingRestore,
) -> windows::core::Result<ITaskDefinition> {
    // Учётная запись берётся из разрешения в HKLM. Клиент передаёт только сигнал о восстановлении.
    let task = unsafe { service.NewTask(0)? };
    let description = BSTR::from(format!("{product} SSH — restore an approved connection"));
    unsafe { task.RegistrationInfo()?.SetDescription(&description)? };

    let sid_bstr = BSTR::from(request.sid.as_str());
    let principal = unsafe { task.Principal()? };
    unsafe {
        principal.SetUserId(&sid_bstr)?;
        principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)?;
        principal.SetRunLevel(TASK_RUNLEVEL_HIGHEST)?;
    }

    let settings = unsafe { task.Settings()? };
    let no_limit = BSTR::from("PT0S");
    unsafe {
        settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE)?;
        settings.SetStopIfGoingOnBatteries(VARIANT_FALSE)?;
        settings.SetExecutionTimeLimit(&no_limit)?;
    }

    let action: IExecAction = unsafe { task.Actions()?.Create(TASK_ACTION_EXEC)?.cast()? };
    let executable = bstr_os(binary.as_os_str());
    let working_dir = bstr_os(directory.as_os_str());
    let args = BSTR::from(format!("--restore-approved-ssh {}", request.id));
    unsafe {
        action.SetPath(&executable)?;
        action.SetWorkingDirectory(&working_dir)?;
        action.SetArguments(&args)?;
    }

    Ok(task)
}

fn wait_while_queued(run: &windows::Win32::System::TaskScheduler::IRunningTask, stop: &AtomicBool) -> windows::core::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !stop.load(Ordering::Acquire)
        && Instant::now() < deadline
        && unsafe { run.State()? } == TASK_STATE_QUEUED
    {
        for _ in 0..4 {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(25));
        }
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        unsafe { run.Refresh()? };
    }
    Ok(())
}

fn launch_task(
    service: &ITaskService,
    folder: &ITaskFolder,
    product: &str,
    binary: &Path,
    directory: &Path,
    request: &PendingRestore,
    stop: &AtomicBool,
) -> windows::core::Result<()> {
    let task = build_task_definition(service, product, binary, directory, request)?;
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }

    let task_name = BSTR::from(format!("{product} SSH {}", uuid::Uuid::new_v4().simple()));
    let user_id = VARIANT::from(request.sid.as_str());
    let sddl = VARIANT::from(TASK_SDDL);
    let empty = VARIANT::default();

    let registered = unsafe {
        folder.RegisterTaskDefinition(
            &task_name,
            &task,
            TASK_CREATE.0,
            &user_id,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &sddl,
        )?
    };
    let cleanup = TaskGuard {
        folder,
        name: task_name,
    };
    let result = (|| -> windows::core::Result<()> {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let run = unsafe { registered.Run(&empty)? };
        wait_while_queued(&run, stop)
    })();
    drop(registered);
    drop(cleanup);
    result
}

fn run_scheduler(
    product: &str,
    binary: &Path,
    directory: &Path,
    pending: &[PendingRestore],
    stop: &AtomicBool,
) -> windows::core::Result<()> {
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)? };
    let empty = VARIANT::default();
    unsafe { service.Connect(&empty, &empty, &empty, &empty)? };
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    let root = BSTR::from("\\");
    let folder = unsafe { service.GetFolder(&root)? };
    let mut last_error = None;
    for request in pending {
        if stop.load(Ordering::Acquire) {
            break;
        }
        if let Err(err) =
            launch_task(&service, &folder, product, binary, directory, request, stop)
        {
            last_error = Some(err);
        }
    }
    match last_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub fn dispatch(
    product: &str,
    binary: &Path,
    directory: &Path,
    stop: &AtomicBool,
) -> io::Result<()> {
    let pending = collect_pending(product, chrono::Utc::now().timestamp())?;
    if pending.is_empty() || stop.load(Ordering::Acquire) {
        return Ok(());
    }
    let com = ComGuard::init().map_err(io::Error::other)?;
    let result =
        run_scheduler(product, binary, directory, &pending, stop).map_err(io::Error::other);
    drop(com);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_QWORD, REG_SZ, RegCreateKeyExW, RegDeleteTreeW,
        RegSetValueExW,
    };

    struct TempRegTree(String);

    impl Drop for TempRegTree {
        fn drop(&mut self) {
            unsafe {
                RegDeleteTreeW(HKEY_CURRENT_USER, wide(&self.0).as_ptr());
            }
        }
    }

    fn create_reg_key(subkey: &str) -> RegKey {
        let mut raw = ptr::null_mut();
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(subkey).as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                ptr::null(),
                &mut raw,
                ptr::null_mut(),
            )
        };
        assert_eq!(code, 0, "RegCreateKeyExW failed for {subkey}: {code}");
        RegKey(raw)
    }

    fn set_reg_value(key: &RegKey, name: &str, ty: u32, data: &[u8]) {
        let code = unsafe {
            RegSetValueExW(
                key.0,
                wide(name).as_ptr(),
                0,
                ty,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        assert_eq!(code, 0, "RegSetValueExW failed for {name}: {code}");
    }

    #[test]
    fn valid_approval_id_requires_64_lowercase_hex_chars() {
        assert!(valid_approval_id(&"a".repeat(64)));
        assert!(valid_approval_id(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!valid_approval_id(""));
        assert!(!valid_approval_id(&"a".repeat(63)));
        assert!(!valid_approval_id(&"a".repeat(65)));
        assert!(!valid_approval_id(&format!("A{}", "a".repeat(63))));
        assert!(!valid_approval_id(&format!("g{}", "0".repeat(63))));
        assert!(!valid_approval_id(&format!(" {}", "0".repeat(63))));
        assert!(!valid_approval_id(&format!("{}\n", "0".repeat(63))));
    }

    #[test]
    fn valid_sid_accepts_only_domain_and_entra_four_subauthority_sids() {
        assert!(valid_sid("S-1-5-21-1-2-3-4"));
        assert!(valid_sid("S-1-5-21-3623811015-3361044348-30300820-1013"));
        assert!(valid_sid("S-1-12-1-1000-2000-3000-4000"));
        assert!(!valid_sid(""));
        assert!(!valid_sid("S-1-5-18"));
        assert!(!valid_sid("S-1-5-32-544"));
        assert!(!valid_sid("S-1-5-20-1-2-3-4"));
        assert!(!valid_sid("S-1-12-2-1-2-3-4"));
        assert!(!valid_sid("s-1-5-21-1-2-3-4"));
        assert!(!valid_sid("S-1-5-21-1-2-3"));
        assert!(!valid_sid("S-1-5-21-1-2-3-4-5"));
        assert!(!valid_sid("S-1-5-21--2-3-4"));
        assert!(!valid_sid("S-1-5-21-1-2-3-"));
        assert!(!valid_sid("S-1-5-21-1-2-3-4a"));
        assert!(!valid_sid("S-1-5-21-1-2-3-4\n"));
        assert!(!valid_sid("S-1-5-21-1-2-3-٤"));
    }

    #[test]
    fn is_fresh_enforces_inclusive_30_second_window_without_overflow() {
        let now = 1_766_653_200;
        assert!(is_fresh(now, now));
        assert!(is_fresh(now - 1, now));
        assert!(is_fresh(now - 30, now));
        assert!(!is_fresh(now - 31, now));
        assert!(!is_fresh(now + 1, now));
        assert!(!is_fresh(i64::MIN, 0));
        assert!(!is_fresh(i64::MIN, i64::MAX));
        assert!(!is_fresh(i64::MAX, -1));
        assert!(!is_fresh(-1, i64::MAX));
    }

    #[test]
    fn parse_approval_sid_validates_json_shape_and_sid_format() {
        let valid = serde_json::json!({
            "sid": "S-1-5-21-111-222-333-1001",
            "prefs": "C:\\Users\\alice\\prefs.json",
            "network": "net-1",
            "request": "req-1",
            "sealed": "dpapi-blob"
        })
        .to_string();
        assert_eq!(
            parse_approval_sid(valid.as_bytes()).as_deref(),
            Some("S-1-5-21-111-222-333-1001")
        );

        let entra = br#"{"sid":"S-1-12-1-10-20-30-40"}"#;
        assert_eq!(
            parse_approval_sid(entra).as_deref(),
            Some("S-1-12-1-10-20-30-40")
        );

        assert_eq!(parse_approval_sid(br#"{"sid":"S-1-5-18"}"#), None);
        assert_eq!(parse_approval_sid(br#"{"sid":"S-1-5-21-1-2-3"}"#), None);
        assert_eq!(parse_approval_sid(br#"{"sid":123}"#), None);
        assert_eq!(parse_approval_sid(br#"{"sid":null}"#), None);
        assert_eq!(parse_approval_sid(br#"{}"#), None);
        assert_eq!(parse_approval_sid(b"not-json"), None);
        assert_eq!(parse_approval_sid(&[0x7b, 0x22, 0xff, 0x7d]), None);
        assert_eq!(
            parse_approval_sid(br#"{"sid":"S-1-5-21-1-2-3-4"} trailing"#),
            None
        );
    }

    #[test]
    fn build_task_definition_emits_expected_task_scheduler_xml() {
        let _com = ComGuard::init().unwrap();
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).unwrap() };
        let empty = VARIANT::default();
        unsafe { service.Connect(&empty, &empty, &empty, &empty).unwrap() };
        let _folder = unsafe { service.GetFolder(&BSTR::from("\\")).unwrap() };

        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sid = "S-1-5-21-111-222-333-1001";
        let request = PendingRestore {
            id: id.into(),
            sid: sid.into(),
        };
        let binary = Path::new(r"C:\Program Files\Langate\langate-network-service.exe");
        let directory = Path::new(r"C:\Program Files\Langate");
        let task = build_task_definition(&service, "Langate", binary, directory, &request).unwrap();

        let mut xml = BSTR::new();
        unsafe { task.XmlText(&mut xml).unwrap() };
        let xml = xml.to_string();

        assert!(xml.contains(&format!("<UserId>{sid}</UserId>")), "{xml}");
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"), "{xml}");
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"), "{xml}");
        assert!(
            xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"),
            "{xml}"
        );
        assert!(
            xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"),
            "{xml}"
        );
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"), "{xml}");
        assert!(
            xml.contains(r"<Command>C:\Program Files\Langate\langate-network-service.exe</Command>"),
            "{xml}"
        );
        assert!(
            xml.contains(&format!("<Arguments>--restore-approved-ssh {id}</Arguments>")),
            "{xml}"
        );
        assert!(
            xml.contains(r"<WorkingDirectory>C:\Program Files\Langate</WorkingDirectory>"),
            "{xml}"
        );
        assert!(
            xml.contains("Langate SSH — restore an approved connection"),
            "{xml}"
        );
    }

    #[test]
    fn collect_pending_at_filters_real_registry_entries_and_handles_more_data() {
        let root = format!("Software\\Langate-Test-{}", uuid::Uuid::new_v4().simple());
        let _cleanup = TempRegTree(root.clone());
        let approvals_subkey = format!("{root}\\SSH approvals");
        let resume_prefix = format!("{root}\\Users\\");
        let product = "Langate";
        let paths = RegistryPaths {
            approvals_hive: HKEY_CURRENT_USER,
            approvals_subkey: &approvals_subkey,
            resume_hive: HKEY_CURRENT_USER,
            resume_prefix: &resume_prefix,
            product,
        };
        let now = 1_766_653_200i64;

        assert!(collect_pending_at(&paths, now).unwrap().is_empty());

        let approvals = create_reg_key(&approvals_subkey);
        let sid_a = "S-1-5-21-111-222-333-1001";
        let sid_b = "S-1-12-1-444-555-666-1002";
        let valid_json_a = serde_json::json!({ "sid": sid_a }).to_string();
        let valid_json_b = serde_json::json!({ "sid": sid_b }).to_string();

        let id_fresh = format!("{:0>64}", "1a");
        let id_edge_zero = format!("{:0>64}", "2b");
        let id_edge_thirty = format!("{:0>64}", "3c");
        let id_non_binary = format!("{:0>64}", "4d");
        let id_upper = format!("{:0>64}", "5E");
        let id_bad_json = format!("{:0>64}", "6f");
        let id_bad_sid = format!("{:0>64}", "7a");
        let id_binary_stamp = format!("{:0>64}", "8b");
        let id_stale = format!("{:0>64}", "9c");
        let id_future = format!("{:0>64}", "ad");
        let id_missing_resume = format!("{:0>64}", "be");
        let long_name = "x".repeat(160);

        set_reg_value(&approvals, &id_fresh, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_edge_zero, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_edge_thirty, REG_BINARY, valid_json_b.as_bytes());
        set_reg_value(&approvals, &id_non_binary, REG_SZ, &wide(&valid_json_a).into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        set_reg_value(&approvals, &long_name, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_upper, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, "short-id", REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_bad_json, REG_BINARY, b"{not-json");
        set_reg_value(&approvals, &id_bad_sid, REG_BINARY, br#"{"sid":"S-1-5-18"}"#);
        set_reg_value(&approvals, &id_binary_stamp, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_stale, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_future, REG_BINARY, valid_json_a.as_bytes());
        set_reg_value(&approvals, &id_missing_resume, REG_BINARY, br#"{"sid":"S-1-5-21-9-8-7-6"}"#);

        let resume_a = create_reg_key(&format!("{resume_prefix}{sid_a}\\Software\\{product}\\SSH resume"));
        let resume_b = create_reg_key(&format!("{resume_prefix}{sid_b}\\Software\\{product}\\SSH resume"));
        set_reg_value(&resume_a, &id_fresh, REG_QWORD, &(now - 5).to_le_bytes());
        set_reg_value(&resume_a, &id_edge_zero, REG_QWORD, &now.to_le_bytes());
        set_reg_value(&resume_b, &id_edge_thirty, REG_QWORD, &(now - 30).to_le_bytes());
        set_reg_value(&resume_a, &id_non_binary, REG_QWORD, &now.to_le_bytes());
        set_reg_value(&resume_a, &id_upper, REG_QWORD, &now.to_le_bytes());
        set_reg_value(&resume_a, &id_binary_stamp, REG_BINARY, &now.to_le_bytes());
        set_reg_value(&resume_a, &id_stale, REG_QWORD, &(now - 31).to_le_bytes());
        set_reg_value(&resume_a, &id_future, REG_QWORD, &(now + 1).to_le_bytes());

        let actual: BTreeMap<String, String> = collect_pending_at(&paths, now)
            .unwrap()
            .into_iter()
            .map(|item| (item.id, item.sid))
            .collect();
        let expected = BTreeMap::from([
            (id_fresh, sid_a.to_owned()),
            (id_edge_zero, sid_a.to_owned()),
            (id_edge_thirty, sid_b.to_owned()),
        ]);
        assert_eq!(actual, expected);
    }
}
