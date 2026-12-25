use crate::{service_control, settings::ssh_keys, transport::SshGrant};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
mod receipt;
pub(crate) use receipt::clear_closed;
use std::{
    ffi::OsStr,
    fs, io,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree, WAIT_TIMEOUT},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, SDDL_REVISION_1,
        },
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetLengthSid, GetSecurityDescriptorDacl,
        GetTokenInformation, PSID, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ALL_ACCESS,
        TOKEN_DEFAULT_DACL, TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_USER, TokenDefaultDacl,
        TokenIntegrityLevel, TokenOwner, TokenUser,
    },
    System::{
        JobObjects::*,
        SystemServices::SE_GROUP_INTEGRITY,
        Threading::{
            CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess,
            OpenProcess, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
        },
        WindowsProgramming::GetUserNameW,
    },
    UI::{
        Shell::{IsUserAnAdmin, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_HIDE,
    },
};

#[derive(Serialize, Deserialize)]
pub struct HostSpec {
    #[serde(default)]
    pub resume: bool,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub public_key: String,
    pub seconds: u32,
    pub administrator: bool,
    pub watch: Option<GrantWatch>,
}

#[derive(Serialize, Deserialize)]
pub struct GrantWatch {
    pub prefs: PathBuf,
    pub network: String,
    pub request: String,
    pub pid: u32,
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

pub(crate) fn admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

fn token_error(operation: &str) -> io::Error {
    io::Error::other(format!("{operation}: {}", io::Error::last_os_error()))
}

fn restrict_default_acl(token: HANDLE, user: PSID) -> io::Result<()> {
    unsafe {
        let mut sid = ptr::null_mut();
        if ConvertSidToStringSidW(user, &mut sid) == 0 {
            return Err(token_error("ConvertSidToStringSidW"));
        }
        let user = windows::core::PCWSTR(sid).to_string();
        LocalFree(sid.cast());
        let descriptor = wide(format!(
            "D:(A;;GA;;;SY)(A;;GA;;;{})",
            user.map_err(io::Error::other)?
        ));
        let mut security = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut security,
            ptr::null_mut(),
        ) == 0
        {
            return Err(token_error("Create SSH token descriptor"));
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl = ptr::null_mut();
        let result = if GetSecurityDescriptorDacl(security, &mut present, &mut acl, &mut defaulted)
            != 0
            && present != 0
            && !acl.is_null()
        {
            let defaults = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
            if SetTokenInformation(
                token,
                TokenDefaultDacl,
                (&defaults as *const TOKEN_DEFAULT_DACL).cast(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            ) != 0
            {
                Ok(())
            } else {
                Err(token_error("SetTokenDefaultDacl"))
            }
        } else {
            Err(token_error("GetSecurityDescriptorDacl"))
        };
        LocalFree(security);
        result
    }
}

fn restricted_helper(binary: &Path, args: &[&str], creation_flags: u32) -> io::Result<()> {
    let mut token = ptr::null_mut();
    let mut stripped = ptr::null_mut();
    let binary_path = wide(binary);
    let mut command = wide(format!("\"{}\" {}", binary.display(), args.join(" ")));
    let mut info = PROCESS_INFORMATION::default();
    let start = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) == 0 {
            return Err(token_error("OpenProcessToken"));
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut administrator = ptr::null_mut();
        if ConvertStringSidToSidW(wide("S-1-5-32-544").as_ptr(), &mut administrator) == 0 {
            return Err(io::Error::last_os_error());
        }
        let deny = SID_AND_ATTRIBUTES {
            Sid: administrator,
            Attributes: 0,
        };
        let created = CreateRestrictedToken(
            token.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            1,
            &deny,
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut stripped,
        );
        let error = token_error("CreateRestrictedToken");
        LocalFree(administrator);
        if created == 0 {
            return Err(error);
        }
        let stripped = OwnedHandle::from_raw_handle(stripped);
        let mut needed = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return Err(token_error("GetTokenInformation"));
        }
        let mut user_buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user_buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(token_error("GetTokenInformation"));
        }
        let user = &*user_buf.as_ptr().cast::<TOKEN_USER>();
        restrict_default_acl(stripped.as_raw_handle(), user.User.Sid)?;
        let owner = TOKEN_OWNER {
            Owner: user.User.Sid,
        };
        if SetTokenInformation(
            stripped.as_raw_handle(),
            TokenOwner,
            (&owner as *const TOKEN_OWNER).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        ) == 0
        {
            return Err(token_error("SetTokenOwner"));
        }
        let mut medium = ptr::null_mut();
        if ConvertStringSidToSidW(wide("S-1-16-8192").as_ptr(), &mut medium) == 0 {
            return Err(io::Error::last_os_error());
        }
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: medium,
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        let adjusted = SetTokenInformation(
            stripped.as_raw_handle(),
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(medium),
        );
        let error = token_error("SetTokenInformation");
        LocalFree(medium);
        if adjusted == 0 {
            return Err(error);
        }
        if CreateProcessAsUserW(
            stripped.as_raw_handle(),
            binary_path.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            creation_flags,
            ptr::null(),
            ptr::null(),
            &start,
            &mut info,
        ) == 0
        {
            return Err(token_error("CreateProcessAsUserW"));
        }
        drop(OwnedHandle::from_raw_handle(info.hThread));
        drop(OwnedHandle::from_raw_handle(info.hProcess));
    }
    Ok(())
}

fn spawn_helper(
    binary: &Path,
    args: &[&str],
    administrator: bool,
    breakaway: bool,
) -> io::Result<()> {
    let creation_flags = CREATE_NO_WINDOW
        | if breakaway {
            CREATE_BREAKAWAY_FROM_JOB
        } else {
            0
        };
    match (admin(), administrator) {
        (true, false) => restricted_helper(binary, args, creation_flags),
        (false, true) => {
            let filename = wide(binary);
            let parameters = wide(args.join(" "));
            let verb = wide("runas");
            let mut launch = SHELLEXECUTEINFOW {
                cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_NOCLOSEPROCESS,
                lpVerb: verb.as_ptr(),
                lpFile: filename.as_ptr(),
                lpParameters: parameters.as_ptr(),
                nShow: SW_HIDE,
                ..Default::default()
            };
            unsafe {
                if ShellExecuteExW(&mut launch) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if !launch.hProcess.is_null() {
                    drop(OwnedHandle::from_raw_handle(launch.hProcess));
                }
            }
            Ok(())
        }
        _ => {
            Command::new(binary)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(creation_flags)
                .spawn()?;
            Ok(())
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Ready {
    nonce: String,
    outcome: Result<SshGrant, String>,
}

pub struct Host(TcpStream);
impl Host {
    pub fn commit(mut self) -> io::Result<()> {
        self.0.write_all(&[1])
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

pub fn start(spec: &HostSpec) -> io::Result<(Host, SshGrant)> {
    start_with(&service_control::machine_package()?, spec)
}

pub(crate) fn restore(
    watch: GrantWatch,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    key: &str,
    grant: &SshGrant,
) -> io::Result<()> {
    if grant.seconds != 0 || grant.expires_at.is_some() {
        return Ok(());
    }
    // Проверка привязки не создаёт соединений и записей preauth в журнале sshd.
    let probe = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    match probe.bind(&SocketAddrV4::new(local, grant.port).into()) {
        Ok(()) => drop(probe),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => return Ok(()),
        Err(e) => return Err(e),
    }
    for administrator in [false, true] {
        let Some(saved) = receipt::load(&watch, administrator)? else {
            continue;
        };
        if saved.grant != *grant
            || saved.public_key != key
            || saved.local != local
            || saved.peer != peer
        {
            continue;
        }
        if administrator {
            return receipt::wake_service(&watch);
        }
        let spec = HostSpec {
            resume: true,
            local,
            peer,
            seconds: 0,
            administrator,
            public_key: key.to_owned(),
            watch: Some(watch),
        };
        let (host, current) = start(&spec)?;
        if current != *grant {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return host.commit();
    }
    Ok(())
}

pub fn serve_restored_admin(id: &str) -> io::Result<()> {
    if !admin() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let watch = receipt::approved_watch(id)?;
    let saved = receipt::load(&watch, true)?.ok_or(io::ErrorKind::NotFound)?;
    let spec = HostSpec {
        local: saved.local,
        peer: saved.peer,
        public_key: saved.public_key.clone(),
        seconds: 0,
        administrator: true,
        resume: true,
        watch: None,
    };
    use crate::settings::ssh_requests::{confirm_restore, grant_closed, grant_is_active};
    if grant_closed(&watch) {
        return receipt::remove(&watch, true);
    }
    if !grant_is_active(&watch, &saved.grant, saved.local) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    confirm_restore(&watch, &spec, &saved.grant)?;
    let pkg = service_control::machine_package()?;
    let (mut listener, grant) = listen_with(&spec, &pkg, Some(&saved))?;
    let mut verified = Instant::now();
    while crate::control::tray_pid_at(&watch.prefs) == Some(watch.pid)
        && grant_is_active(&watch, &grant, spec.local)
        && listener.process.try_wait()?.is_none()
    {
        if verified.elapsed() >= Duration::from_secs(30) {
            confirm_restore(&watch, &spec, &grant)?;
            verified = Instant::now();
        }
        thread::sleep(Duration::from_millis(400));
    }
    drop(listener);
    if grant_closed(&watch) {
        receipt::remove(&watch, true)?;
    }
    Ok(())
}

fn start_with(package: &Path, spec: &HostSpec) -> io::Result<(Host, SshGrant)> {
    let accept = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    accept.set_nonblocking(true)?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(spec)?);
    let port = accept.local_addr()?.port().to_string();
    let breakaway = spec
        .watch
        .as_ref()
        .is_some_and(|watch| watch.pid != std::process::id());
    step(
        "start SSH grant helper",
        spawn_helper(
            &package.join("langate-network-service.exe"),
            &["--ssh-host", &port, &nonce, &payload],
            spec.administrator,
            breakaway,
        ),
    )?;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        match accept.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                let mut response = String::new();
                BufReader::new(&stream)
                    .take(8192)
                    .read_line(&mut response)?;
                if let Ok(ready) = serde_json::from_str::<Ready>(&response)
                    && ready.nonce == nonce
                {
                    return Ok((Host(stream), ready.outcome.map_err(io::Error::other)?));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("Langate could not start the SSH listener."))
}

fn ssh_command(openssh: &Path, executable: &str) -> Command {
    let mut cmd = Command::new(openssh.join(executable));
    cmd.current_dir(openssh).creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn key(openssh: &Path, destination: &Path) -> io::Result<String> {
    let result = step(
        "execute ssh-keygen",
        ssh_command(openssh, "ssh-keygen.exe")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(destination)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )?;
    if !result.status.success() {
        let reason = String::from_utf8_lossy(&result.stderr);
        return Err(io::Error::other(format!(
            "Could not generate an OpenSSH key ({}): {}",
            result.status,
            reason.trim()
        )));
    }
    step(
        "read generated public key",
        key_line(&destination.with_extension("pub")),
    )
}

fn key_line(path: &Path) -> io::Result<String> {
    let text = fs::read_to_string(path)?;
    let mut fields = text.split_ascii_whitespace();
    let kind = fields.next().ok_or(io::ErrorKind::InvalidData)?;
    let data = fields.next().ok_or(io::ErrorKind::InvalidData)?;
    Ok(format!("{kind} {data}"))
}

pub(crate) fn valid_login(login: &str) -> bool {
    let len = login.chars().count();
    (1..=64).contains(&len)
        && !login.starts_with(' ')
        && !login.ends_with(' ')
        && login
            .chars()
            .all(|c| c.is_alphanumeric() || "_-. ".contains(c))
}

fn own_login() -> io::Result<String> {
    let mut buffer = [0u16; 256];
    let mut length = buffer.len() as u32;
    if unsafe { GetUserNameW(buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err(io::Error::other(format!(
            "read the Windows SSH account: {}",
            io::Error::last_os_error()
        )));
    }
    let login = String::from_utf16(&buffer[..length as usize - 1])
        .map_err(|error| io::Error::other(format!("read the Windows SSH account: {error}")))?
        .to_lowercase();
    if !valid_login(&login) {
        return Err(io::Error::other(
            "This Windows account name is unsupported for SSH.",
        ));
    }
    Ok(login)
}

#[derive(Serialize, Deserialize)]
struct SavedListener {
    grant: SshGrant,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    public_key: String,
    administrator: bool,
    host_identity: String,
    authority: String,
}

impl SavedListener {
    fn capture(spec: &HostSpec, listener: &Listener, grant: &SshGrant) -> io::Result<Self> {
        let dir = listener._folder.path();
        Ok(Self {
            grant: grant.clone(),
            local: spec.local,
            peer: spec.peer,
            public_key: spec.public_key.clone(),
            administrator: spec.administrator,
            host_identity: fs::read_to_string(dir.join("host"))?,
            authority: key_line(&dir.join("ca.pub"))?,
        })
    }

    fn restore(&self, spec: &HostSpec, directory: &Path) -> io::Result<SshGrant> {
        if spec.seconds != 0
            || self.grant.seconds != 0
            || self.grant.expires_at.is_some()
            || self.administrator != spec.administrator
            || self.peer != spec.peer
            || self.local != spec.local
            || self.public_key != spec.public_key
            || self.grant.login != own_login()?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::write(directory.join("host"), &self.host_identity)?;
        fs::write(directory.join("ca.pub"), format!("{}\n", self.authority))?;
        Ok(self.grant.clone())
    }
}

struct Listener {
    job: Option<OwnedHandle>,
    process: Child,
    _folder: tempfile::TempDir,
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.job.take();
        let _ = self.process.wait();
    }
}

fn job() -> io::Result<OwnedHandle> {
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }
}

fn config_path(path: &Path) -> io::Result<String> {
    let path = path
        .to_str()
        .ok_or(io::ErrorKind::InvalidData)?
        .replace('\\', "/");
    if path.contains(['"', '\n', '\r']) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(format!("\"{path}\""))
}

fn step<T>(name: &str, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{name}: {error}")))
}

fn listen(spec: &HostSpec, package: &Path) -> io::Result<(Listener, SshGrant)> {
    listen_with(spec, package, None)
}

fn listen_with(
    spec: &HostSpec,
    package: &Path,
    saved: Option<&SavedListener>,
) -> io::Result<(Listener, SshGrant)> {
    let Some(encoded) = spec.public_key.strip_prefix("ssh-ed25519 ") else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let decoded = STANDARD.decode(encoded).map_err(io::Error::other)?;
    if admin() != spec.administrator
        || !matches!(spec.seconds, 0 | 900 | 3600 | 10800 | 86400)
        || spec.local == spec.peer
        || spec.local.octets()[..3] != spec.peer.octets()[..3]
        || !(spec.local.is_private() || cfg!(debug_assertions) && spec.local.is_loopback())
        || decoded.len() != 51
        || !decoded.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
        || STANDARD.encode(decoded) != encoded
    {
        return Err(io::Error::other(
            "Langate refused an invalid local SSH grant.",
        ));
    }
    let openssh = package.join("openssh");
    let folder = if spec.administrator {
        step(
            "prepare protected SSH folder",
            tempfile::Builder::new().prefix("ssh-").tempdir_in(package),
        )?
    } else {
        step(
            "prepare user SSH folder",
            tempfile::Builder::new().prefix("langate-ssh-").tempdir(),
        )?
    };
    step(
        "protect SSH folder",
        ssh_keys::restrict_for(folder.path(), true, spec.administrator),
    )?;
    let grant = match saved {
        Some(saved) => saved.restore(spec, folder.path())?,
        None => issue_grant(spec, &openssh, folder.path())?,
    };
    let port = grant.port;
    let login = &grant.login;
    let host = folder.path().join("host");
    let authority = folder.path().join("ca");
    let config = folder.path().join("sshd.conf");
    let address = SocketAddrV4::new(spec.local, port);
    step(
        "write the SSH listener configuration",
        fs::write(
            &config,
            format!(
                "ListenAddress {address}\nHostKey {}\nPidFile none\nAuthorizedKeysFile none\n\
         TrustedUserCAKeys {}\nAllowUsers \"{login}@{}\"\nAuthenticationMethods publickey\n\
         PasswordAuthentication no\nDisableForwarding yes\nPermitUserEnvironment no\nSubsystem sftp internal-sftp\n",
                config_path(&host)?,
                config_path(&authority.with_extension("pub"))?,
                spec.peer
            ),
        ),
    )?;
    let job = step("create an SSH process group", job())?;
    let log = fs::File::create(folder.path().join("sshd.log"))?;
    let mut process = step(
        "launch OpenSSH for the confirmed user",
        ssh_command(&openssh, "sshd.exe")
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn(),
    )?;
    process.stdin.take();
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        let error = token_error("AssignProcessToJobObject");
        let _ = process.kill();
        let _ = process.wait();
        return Err(error);
    }
    let mut listener = Listener {
        job: Some(job),
        process,
        _folder: folder,
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)).is_err() {
        if listener.process.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(io::Error::other("Langate could not start the SSH listener."));
        }
        thread::sleep(Duration::from_millis(60));
    }
    Ok((listener, grant))
}

fn issue_grant(spec: &HostSpec, openssh: &Path, directory: &Path) -> io::Result<SshGrant> {
    let host = directory.join("host");
    let authority = directory.join("ca");
    let identity = directory.join("peer.pub");
    let host_key = step("create OpenSSH host identity", key(openssh, &host))?;
    step(
        "create OpenSSH certificate authority",
        key(openssh, &authority),
    )?;
    step(
        "save SSH request key",
        fs::write(&identity, format!("{}\n", spec.public_key)),
    )?;
    let login = own_login()?;
    let mut sign = ssh_command(openssh, "ssh-keygen.exe");
    sign.args(["-q", "-s"])
        .arg(&authority)
        .args(["-I", "Langate", "-n", &login]);
    if spec.seconds != 0 {
        sign.args(["-V", &format!("-30s:+{}s", spec.seconds)]);
    }
    let signed = step(
        "launch OpenSSH certificate signing",
        sign.arg(&identity).stdin(Stdio::piped()).output(),
    )?;
    if !signed.status.success() {
        return Err(io::Error::other(
            "Langate could not certify the SSH request key.",
        ));
    }
    step("remove the SSH signing key", fs::remove_file(&authority))?;
    let certificate = step(
        "read the signed SSH certificate",
        key_line(&identity.with_file_name("peer-cert.pub")),
    )?;
    let port = step(
        "reserve an SSH port",
        TcpListener::bind(SocketAddrV4::new(spec.local, 0)),
    )?
    .local_addr()?
    .port();
    Ok(SshGrant {
        login,
        host_key,
        port,
        certificate,
        seconds: spec.seconds,
        expires_at: None,
    })
}

pub fn serve(port: &str, nonce: &str, spec: &str) -> io::Result<()> {
    let port = port.parse::<u16>().map_err(io::Error::other)?;
    let spec: HostSpec =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(spec).map_err(io::Error::other)?)?;
    let own = std::env::current_exe()?;
    let package = own.parent().ok_or(io::ErrorKind::NotFound)?;
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    let owner = spec
        .watch
        .as_ref()
        .map(|watch| unsafe {
            let process = OpenProcess(0x0010_0000, 0, watch.pid);
            if process.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(OwnedHandle::from_raw_handle(process))
            }
        })
        .transpose()?;
    let approved_profile = match &spec.watch {
        Some(watch) => crate::settings::ssh_requests::grant_can_prepare(watch, &spec),
        None => cfg!(debug_assertions),
    };
    let result = if !spec.resume && approved_profile {
        listen(&spec, package).and_then(|(listener, grant)| {
            if let Some(watch) = &spec.watch
                && spec.seconds == 0
            {
                receipt::save(watch, &SavedListener::capture(&spec, &listener, &grant)?)?;
            }
            Ok((listener, grant))
        })
    } else if spec.resume
        && !spec.administrator
        && let Some(watch) = &spec.watch
        && spec.seconds == 0
    {
        (|| {
            let saved =
                receipt::load(watch, spec.administrator)?.ok_or(io::ErrorKind::PermissionDenied)?;
            if !crate::settings::ssh_requests::grant_is_active(watch, &saved.grant, spec.local) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            crate::settings::ssh_requests::confirm_restore(watch, &spec, &saved.grant)?;
            listen_with(&spec, package, Some(&saved))
        })()
    } else {
        Err(io::Error::other(
            "The SSH request does not belong to this Windows profile.",
        ))
    };
    let reply = Ready {
        nonce: nonce.to_owned(),
        outcome: result
            .as_ref()
            .map(|(_, grant)| grant.clone())
            .map_err(ToString::to_string),
    };
    serde_json::to_writer(&control, &reply)?;
    control.write_all(b"\n")?;
    let (mut listener, grant) = result?;
    let mut committed = [0];
    if let Some((watch, owner)) = spec.watch.zip(owner) {
        control.set_read_timeout(Some(Duration::from_secs(30)))?;
        control.read_exact(&mut committed)?;
        if committed != [1] {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(spec.seconds.into());
        while (spec.seconds == 0 || Instant::now() < deadline)
            && unsafe { WaitForSingleObject(owner.as_raw_handle(), 400) } == WAIT_TIMEOUT
            && listener.process.try_wait()?.is_none()
            && crate::settings::ssh_requests::grant_is_active(&watch, &grant, spec.local)
        {}
        if spec.seconds == 0 && crate::settings::ssh_requests::grant_closed(&watch) {
            receipt::remove(&watch, spec.administrator)?;
        }
    } else {
        control.set_read_timeout(
            (spec.seconds != 0).then(|| Duration::from_secs(spec.seconds.into())),
        )?;
        let _ = control.read(&mut committed);
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires packaged OpenSSH in UPLINK_SSH_TEST_PACKAGE"]
fn restored_listener_uses_the_same_host_key_certificate_port_and_rights() {
    let package = PathBuf::from(std::env::var_os("UPLINK_SSH_TEST_PACKAGE").unwrap());
    let temp = tempfile::tempdir().unwrap();
    let spec = HostSpec {
        resume: false,
        local: Ipv4Addr::new(127, 0, 0, 3),
        peer: Ipv4Addr::new(127, 0, 0, 2),
        seconds: 0,
        administrator: admin(),
        public_key: key(&package.join("openssh"), &temp.path().join("peer")).unwrap(),
        watch: None,
    };
    let (listener, grant) = listen(&spec, &package).unwrap();
    let watch = GrantWatch {
        prefs: temp.path().join("prefs.json"),
        network: "test".into(),
        request: uuid::Uuid::new_v4().simple().to_string(),
        pid: std::process::id(),
    };
    receipt::save(
        &watch,
        &SavedListener::capture(&spec, &listener, &grant).unwrap(),
    )
    .unwrap();
    drop(listener);
    let saved = receipt::load(&watch, spec.administrator).unwrap().unwrap();
    receipt::remove(&watch, spec.administrator).unwrap();
    assert!(receipt::load(&watch, spec.administrator).unwrap().is_none());
    let (restored, actual) = listen_with(&spec, &package, Some(&saved)).unwrap();
    assert!(actual == grant);
    let pins_dir = tempfile::Builder::new().prefix("probe-").tempdir_in(temp.path()).unwrap();
    let pins = pins_dir.path().join("peer");
    let cert = pins.with_extension("cert.pub");
    let hosts = pins.with_extension("known");
    fs::write(&cert, format!("{}\n", grant.certificate)).unwrap();
    fs::write(
        &hosts,
        format!("[{}]:{} {}\n", spec.local, grant.port, grant.host_key),
    )
    .unwrap();
    let output = ssh_command(&package.join("openssh"), "ssh.exe")
        .args([
            "-T",
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=3",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
        ])
        .arg(format!("CertificateFile=\"{}\"", cert.display()))
        .arg("-o")
        .arg(format!("UserKnownHostsFile=\"{}\"", hosts.display()))
        .arg("-i")
        .arg(temp.path().join("peer"))
        .args([
            "-b",
            &spec.peer.to_string(),
            "-l",
            &grant.login,
            "-p",
            &grant.port.to_string(),
            &spec.local.to_string(),
            "whoami.exe /groups",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(if spec.administrator {
            "S-1-16-12288"
        } else {
            "S-1-16-8192"
        })
    );
    let config = pins_dir.path().join("peer.conf");
    ssh_keys::write_client_config(
        &config,
        &temp.path().join("peer").to_string_lossy().replace('\\', "/"),
        &pins.to_string_lossy().replace('\\', "/"),
        &grant.login, spec.peer, grant.port,
    ).unwrap();
    let ssh = package.join("openssh/ssh.exe");
    ssh_keys::verify_identity(&ssh, &config, spec.local).unwrap();
    fs::write(&hosts, "").unwrap();
    assert!(ssh_keys::verify_identity(&ssh, &config, spec.local).is_err());
    drop(restored);
    let changed = HostSpec {
        peer: Ipv4Addr::new(127, 0, 0, 4),
        ..spec
    };
    assert!(listen_with(&changed, &package, Some(&saved)).is_err());
}

#[cfg(test)]
#[test]
fn valid_login_accepts_internal_spaces_and_rejects_unsafe_characters() {
    assert!(valid_login("user"));
    assert!(valid_login("droid 1652"));
    assert!(valid_login("ivan.petrov_01-pc"));
    assert!(!valid_login(""));
    assert!(!valid_login(" "));
    assert!(!valid_login(" droid"));
    assert!(!valid_login("droid "));
    assert!(!valid_login("droid\"1652"));
    assert!(!valid_login("droid\n1652"));
    assert!(!valid_login("droid\t1652"));
    assert!(!valid_login("droid@1652"));
    assert!(!valid_login(&"a".repeat(65)));
}

#[cfg(test)]
#[test]
#[ignore = "requires the built Windows helper and packaged OpenSSH in UPLINK_SSH_TEST_PACKAGE"]
fn two_clients_open_separate_ssh_sessions_with_the_confirmed_windows_privileges() {
    use crate::transport::https_tests::{ssh_test_server, ssh_test_status};
    let (_server, clients) = ssh_test_server();
    let package = PathBuf::from(std::env::var_os("UPLINK_SSH_TEST_PACKAGE").unwrap());
    let openssh = package.join("openssh");
    let temp = tempfile::tempdir().unwrap();
    ssh_keys::restrict(temp.path(), true).unwrap();
    let a = Ipv4Addr::new(127, 0, 0, 2);
    let b = Ipv4Addr::new(127, 0, 0, 3);
    let addresses = [a, b];
    let profiles = [temp.path().join("alice.json"), temp.path().join("bob.json")];
    let sync_profiles = || {
        for (index, client) in clients.iter().enumerate() {
            let mut live = client.clone();
            live.own_ip = addresses[index].to_string();
            live.ssh_supported = true;
            live.rows = clients
                .iter()
                .zip(addresses)
                .map(|(member, address)| crate::transport::Participant {
                    node: member.node.clone(),
                    nick: member.name.clone(),
                    ip: address.to_string(),
                    present: true,
                    role: "member".into(),
                    ping_ms: None,
                })
                .collect();
            live.ssh_requests = ssh_test_status(&live);
            let key = live.key();
            let prefs = serde_json::json!({"rooms": [&key], "live": { (key): live }});
            let mut file = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
            serde_json::to_writer(&mut file, &prefs).unwrap();
            file.persist(&profiles[index]).unwrap();
        }
    };
    let identities = [temp.path().join("alice"), temp.path().join("bob")];
    let mut specs = [(b, a, true), (a, b, false)]
        .into_iter()
        .zip(&identities)
        .map(|((local, peer, administrator), identity)| HostSpec {
            resume: false,
            local,
            peer,
            administrator,
            seconds: 900,
            watch: None,
            public_key: key(&openssh, identity).unwrap(),
        })
        .collect::<Vec<_>>();
    let requests = specs
        .iter()
        .enumerate()
        .map(|(sender, spec)| {
            clients[sender]
                .request_ssh(&clients[1 - sender].node, &spec.public_key)
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_ne!(requests[0].id, requests[1].id);
    for client in &clients {
        let status = ssh_test_status(client);
        assert_eq!(status.len(), 2);
        assert!(status.iter().all(|r| r.state == "pending"));
    }
    sync_profiles();
    for (sender, spec) in specs.iter_mut().enumerate() {
        spec.watch = Some(GrantWatch {
            prefs: profiles[1 - sender].clone(),
            network: clients[1 - sender].key(),
            request: requests[sender].id.clone(),
            pid: std::process::id(),
        });
    }
    let grants = specs
        .iter()
        .enumerate()
        .map(|(sender, spec)| {
            let (host, grant) = start_with(&package, spec)
                .unwrap_or_else(|error| panic!("administrator={}: {error}", spec.administrator));
            let approved = clients[1 - sender]
                .approve_ssh(&requests[sender].id, &grant)
                .unwrap();
            assert_eq!(approved.state, "granted");
            sync_profiles();
            host.commit().unwrap();
            approved.grant.unwrap()
        })
        .collect::<Vec<_>>();
    assert!(
        ssh_test_status(&clients[0])
            .iter()
            .all(|r| r.state == "granted")
    );
    for (index, (grant, spec)) in grants.into_iter().zip(&specs).enumerate() {
        let known = temp.path().join(format!("known-{index}"));
        let cert = temp.path().join(format!("cert-{index}.pub"));
        fs::write(
            &known,
            format!("[{}]:{} {}\n", spec.local, grant.port, grant.host_key),
        )
        .unwrap();
        fs::write(&cert, format!("{}\n", grant.certificate)).unwrap();
        let run = |source: Ipv4Addr, identity: &Path| {
            Command::new(openssh.join("ssh.exe"))
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .args([
                    "-F",
                    "none",
                    "-T",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=2",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "GlobalKnownHostsFile=none",
                    "-o",
                ])
                .arg(format!("UserKnownHostsFile=\"{}\"", known.display()))
                .arg("-o")
                .arg(format!("CertificateFile=\"{}\"", cert.display()))
                .arg("-i")
                .arg(identity)
                .args([
                    "-b",
                    &source.to_string(),
                    "-l",
                    &grant.login,
                    "-p",
                    &grant.port.to_string(),
                    &spec.local.to_string(),
                    "whoami.exe /groups",
                ])
                .output()
                .unwrap()
        };
        let correct = run(spec.peer, &identities[index]);
        assert!(
            correct.status.success(),
            "{}",
            String::from_utf8_lossy(&correct.stderr)
        );
        let output = String::from_utf8_lossy(&correct.stdout);
        let integrity = if spec.administrator {
            "S-1-16-12288"
        } else {
            "S-1-16-8192"
        };
        assert!(output.contains(integrity), "{output}");
        assert!(!run(spec.peer, &identities[1 - index]).status.success());
        if index == 0 {
            let closed = clients[1].respond_ssh(&requests[0].id, "revoke").unwrap();
            assert_eq!(closed.state, "revoked");
            sync_profiles();
            thread::sleep(Duration::from_millis(850));
            assert!(!run(spec.peer, &identities[index]).status.success());
            assert!(
                ssh_test_status(&clients[0])
                    .iter()
                    .any(|r| r.id == requests[1].id && r.state == "granted")
            );
        }
    }
    clients[0].respond_ssh(&requests[1].id, "revoke").unwrap();
    sync_profiles();
}
