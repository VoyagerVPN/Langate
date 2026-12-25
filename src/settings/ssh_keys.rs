use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddrV4},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
        SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess, OpenProcessToken},
};

fn profile() -> io::Result<PathBuf> {
    use windows::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_Profile, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath},
    };
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_Profile, KNOWN_FOLDER_FLAG(0), None)
            .map_err(io::Error::other)?;
        let value = std::ffi::OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.0.cast()));
        Ok(PathBuf::from(value))
    }
}

fn regular(path: &Path, directory: bool) -> io::Result<bool> {
    const REPARSE_POINT: u32 = 0x400;
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.file_attributes() & REPARSE_POINT == 0
                && (if directory {
                    meta.is_dir()
                } else {
                    meta.is_file()
                }) =>
        {
            Ok(true)
        }
        Ok(_) => Err(io::Error::other(
            "Unexpected redirected Langate SSH directory or key.",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn create_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    if regular(path, true)? {
        Ok(())
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

pub(crate) fn current_sid() -> io::Result<String> {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut size = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        );
        if size == 0
            || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        let mut sid = ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let current_user = windows::core::PCWSTR(sid).to_string();
        LocalFree(sid.cast());
        current_user.map_err(io::Error::other)
    }
}

pub(crate) fn restrict(path: &Path, directory: bool) -> io::Result<()> {
    restrict_for(path, directory, false)
}

pub(crate) fn restrict_for(path: &Path, directory: bool, elevated: bool) -> io::Result<()> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let principal = if elevated {
        String::from("BA")
    } else {
        current_sid()?
    };
    let owner = if elevated { "O:BA" } else { "" };
    unsafe {
        let inherit = if directory { "OICI" } else { "" };
        let descriptor: Vec<u16> =
            format!("{owner}D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;{principal})")
                .encode_utf16()
                .chain(Some(0))
                .collect();
        let mut acl = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut acl,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let saved = SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | if elevated {
                    windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                } else {
                    0
                },
            acl,
        );
        let error = if saved == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        LocalFree(acl);
        error
    }
}

fn key_command() -> io::Result<Command> {
    let binary = std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?;
    let binary = crate::service_control::machine_package().ok()
        .map(|package| package.join("openssh/ssh-keygen.exe"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(binary).join("System32/OpenSSH/ssh-keygen.exe"));
    if !binary.is_file() {
        return Err(io::Error::other(
            "Install Windows OpenSSH Client to create Langate SSH keys.",
        ));
    }
    let mut command = Command::new(binary);
    command
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn public_key(path: &Path) -> io::Result<String> {
    let output = key_command()?.args(["-y", "-f"]).arg(path).output()?;
    if !output.status.success() {
        return Err(io::Error::other("Could not read the Langate SSH key."));
    }
    let line = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    let mut parts = line.split_ascii_whitespace();
    let kind = parts
        .next()
        .filter(|kind| *kind == "ssh-ed25519")
        .ok_or(io::ErrorKind::InvalidData)?;
    let encoded = parts.next().ok_or(io::ErrorKind::InvalidData)?;
    let blob = STANDARD.decode(encoded).map_err(io::Error::other)?;
    if blob.len() != 51 || !blob.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(format!("{kind} {encoded}"))
}

fn location(home: &Path) -> io::Result<PathBuf> {
    if !home.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(home
        .join(".ssh")
        .join(crate::service_control::product()?.to_ascii_lowercase()))
}

fn filename(network: &str, own: &str, peer: &str) -> String {
    let mut hash = Sha256::new();
    for part in [network, own, peer] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{:x}.key", hash.finalize())
}

fn ensure(root: &Path, file: &str) -> io::Result<String> {
    create_dir(root.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    create_dir(root)?;
    restrict(root, true)?;
    let destination = root.join(file);
    if !regular(&destination, false)? {
        let staged = tempfile::Builder::new()
            .prefix(".key-")
            .rand_bytes(16)
            .tempdir_in(root)?;
        let identity = staged.path().join("identity");
        let key = key_command()?
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "Langate", "-f"])
            .arg(&identity)
            .output()?;
        if !key.status.success() {
            return Err(io::Error::other("Could not create a Langate SSH key."));
        }
        restrict(&identity, false)?;
        match fs::hard_link(&identity, &destination) {
            Ok(()) => (),
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && regular(&destination, false)? =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
    }
    public_key(&destination)
}

fn migrate_legacy_key_from(root: &Path, source: &Path, destination: &Path) -> io::Result<()> {
    create_dir(root.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    create_dir(root)?;
    restrict(root, true)?;
    let staged = tempfile::Builder::new()
        .prefix(".key-")
        .rand_bytes(16)
        .tempdir_in(root)?;
    let identity = staged.path().join("identity");
    fs::copy(source, &identity)?;
    restrict(&identity, false)?;
    match fs::hard_link(&identity, destination) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists && regular(destination, false)? =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn migrate_legacy_key_at(home: &Path, root: &Path, file: &str) -> io::Result<()> {
    if !root
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("langate"))
    {
        return Ok(());
    }
    let destination = root.join(file);
    if regular(&destination, false)? {
        return Ok(());
    }
    let legacy_root = home.join(".ssh").join("uplink");
    let legacy = legacy_root.join(file);
    if !regular(&legacy_root, true).unwrap_or(false) || !regular(&legacy, false).unwrap_or(false) {
        return Ok(());
    }
    migrate_legacy_key_from(root, &legacy, &destination)
}

fn migrate_legacy_network_key(home: &Path, root: &Path, network: &str, own: &str, peer: &str) -> io::Result<String> {
    let slot = filename(network, own, peer);
    migrate_legacy_key_at(home, root, &slot)?;
    let destination = root.join(&slot);
    if !regular(&destination, false)?
        && let Some(rest) = network.strip_prefix("langate://")
    {
        let legacy_slot = filename(&format!("uplink://{rest}"), own, peer);
        let candidates = [
            root.join(&legacy_slot),
            home.join(".ssh").join("uplink").join(&legacy_slot),
        ];
        for candidate in candidates {
            if let Some(parent) = candidate.parent()
                && regular(parent, true).unwrap_or(false)
                && regular(&candidate, false).unwrap_or(false)
            {
                migrate_legacy_key_from(root, &candidate, &destination)?;
                break;
            }
        }
    }
    Ok(slot)
}

pub(super) fn for_request(network: &str, own: &str, peer: &str) -> io::Result<String> {
    let home = profile()?;
    let root = location(&home)?;
    let slot = migrate_legacy_network_key(&home, &root, network, own, peer)?;
    ensure(&root, &slot)
}

pub(super) fn forget(network: &str, own: &str, peer: &str, expected: &str) -> io::Result<()> {
    let home = profile()?;
    let root = location(&home)?;
    let slot = filename(network, own, peer);
    forget_at(&root, &slot, expected)?;
    if crate::service_control::product()? == "Langate" {
        let _ = forget_at(&home.join(".ssh").join("uplink"), &slot, expected);
    }
    Ok(())
}

pub(super) fn connect(
    live: &crate::transport::Membership,
    request: &crate::transport::SshRequest,
    peer: &crate::transport::Participant,
) -> io::Result<String> {
    let (ssh, config) = checked_connection(live, request, peer, false).map_err(|e| e.error)?;
    let quoted = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "''"));
    Ok(format!("& {} -F {} {}", quoted(&ssh), quoted(&config), peer.ip))
}

#[derive(Debug)]
pub(super) struct ProbeError {
    pub reason: &'static str,
    pub port_reachable: Option<bool>,
    pub ssh_verified: Option<bool>,
    error: io::Error,
}

impl From<io::Error> for ProbeError {
    fn from(error: io::Error) -> Self {
        Self { reason: "local_setup_failed", port_reachable: None, ssh_verified: None, error }
    }
}

impl From<io::ErrorKind> for ProbeError {
    fn from(kind: io::ErrorKind) -> Self {
        Self::from(io::Error::from(kind))
    }
}

pub(super) fn probe(
    live: &crate::transport::Membership,
    request: &crate::transport::SshRequest,
    peer: &crate::transport::Participant,
) -> Result<(), ProbeError> {
    checked_connection(live, request, peer, true).map(|_| ())
}

fn checked_connection(
    live: &crate::transport::Membership,
    request: &crate::transport::SshRequest,
    peer: &crate::transport::Participant,
    temporary: bool,
) -> Result<(PathBuf, PathBuf), ProbeError> {
    let grant = request.grant.as_ref().ok_or(io::ErrorKind::InvalidData)?;
    let home = profile()?;
    let root = location(&home)?;
    let slot = migrate_legacy_network_key(&home, &root, &live.key(), &live.node, &peer.node)?;
    let key = root.join(&slot);
    let public = request.public_key.as_deref().ok_or(io::ErrorKind::InvalidData)?;
    if !regular(&root, true)? || !regular(&key, false)? || public_key(&key)? != public {
        return Err(ProbeError { reason: "key_unavailable", ..io::Error::other("The key for this SSH request is unavailable.").into() });
    }
    let own: std::net::Ipv4Addr = live.own_ip.parse().map_err(io::Error::other)?;
    let target: std::net::Ipv4Addr = peer.ip.parse().map_err(io::Error::other)?;
    if !target.is_private() || !own.is_private() || own.octets()[..3] != target.octets()[..3]
        || !crate::ssh_host::valid_login(&grant.login)
        || grant.port < 1024
        || grant.expires_at.is_some_and(|until| until <= chrono::Utc::now().timestamp())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let key_data = grant.host_key.strip_prefix("ssh-ed25519 ").ok_or(io::ErrorKind::InvalidData)?;
    let cert_data = grant.certificate.strip_prefix("ssh-ed25519-cert-v01@openssh.com ")
        .ok_or(io::ErrorKind::InvalidData)?;
    if !STANDARD.decode(key_data).is_ok_and(|bytes| bytes.len() == 51)
        || !STANDARD.decode(cert_data).is_ok_and(|bytes| (100..1024).contains(&bytes.len()))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    verify_port(own, target, grant.port)?;
    let after_port = |error| ProbeError { reason: "local_setup_failed", port_reachable: Some(true), ssh_verified: None, error };
    let scratch = temporary.then(|| tempfile::Builder::new().prefix("probe-").tempdir_in(&root))
        .transpose().map_err(after_port)?;
    let dir = scratch.as_ref().map_or(root.as_path(), |temp| temp.path());
    let certificate = dir.join(format!("{slot}.cert.pub"));
    let known = dir.join(format!("{slot}.known"));
    let address = format!("[{}]:{}", target, grant.port);
    write_connection_file(&certificate, &format!("{}\n", grant.certificate)).map_err(after_port)?;
    write_connection_file(&known, &format!("{address} {}\n", grant.host_key)).map_err(after_port)?;
    let ssh = crate::service_control::machine_package().map_err(after_port)?.join("openssh/ssh.exe");
    let config = dir.join(format!("{slot}.conf"));
    let product = crate::service_control::product().map_err(after_port)?.to_ascii_lowercase();
    let id = format!("~/.ssh/{product}/{slot}");
    let pins = match &scratch {
        Some(temp) => format!("~/.ssh/{product}/{}/{slot}", temp.path().file_name().unwrap().to_string_lossy()),
        None => id.clone(),
    };
    write_client_config(&config, &id, &pins, &grant.login, own, grant.port).map_err(after_port)?;
    verify_identity(&ssh, &config, target).map_err(|error| match error.kind() {
        io::ErrorKind::Other | io::ErrorKind::TimedOut => ProbeError {
            reason: "ssh_verification_failed", port_reachable: Some(true), ssh_verified: Some(false), error,
        },
        _ => after_port(error),
    })?;
    Ok((ssh, config))
}

pub(crate) fn verify_identity(ssh: &Path, config: &Path, target: Ipv4Addr) -> io::Result<()> {
    use std::time::{Duration, Instant};
    let mut probe = Command::new(ssh)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-n", "-T", "-F"])
        .arg(config)
        .arg(target.to_string())
        .arg("exit")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        if let Some(status) = probe.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(
                    "Could not verify this SSH connection with the approved keys.",
                ))
            };
        }
        if Instant::now() >= deadline {
            let _ = probe.kill();
            let _ = probe.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The SSH verification timed out.",
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

pub(crate) fn write_client_config(
    file: &Path,
    id: &str,
    pins: &str,
    login: &str,
    own: Ipv4Addr,
    port: u16,
) -> io::Result<()> {
    write_connection_file(
        file,
        &format!(
            "User \"{login}\"\nPort {port}\nBindAddress {own}\nIdentityFile \"{id}\"\nCertificateFile \"{pins}.cert.pub\"\n\
         UserKnownHostsFile \"{pins}.known\"\nGlobalKnownHostsFile none\nStrictHostKeyChecking yes\n\
         IdentitiesOnly yes\nBatchMode yes\nConnectTimeout 5\n"
        ),
    )
}

fn verify_port(own: Ipv4Addr, target: Ipv4Addr, port: u16) -> Result<(), ProbeError> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&SocketAddrV4::new(own, 0).into())?;
    socket.connect_timeout(&SocketAddrV4::new(target, port).into(), std::time::Duration::from_secs(3))
        .map_err(|error| ProbeError {
            reason: "port_unreachable", port_reachable: Some(false), ssh_verified: None,
            error: io::Error::new(error.kind(), "The approved SSH port is unreachable. Check that Langate is running on the other PC."),
        })
}

fn write_connection_file(path: &Path, content: &str) -> io::Result<()> {
    use std::io::Write;
    if regular(path, false)? && fs::read_to_string(path)? == content { return Ok(()); }
    let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    file.write_all(content.as_bytes())?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn forget_at(root: &Path, file: &str, expected: &str) -> io::Result<()> {
    if !regular(root.parent().ok_or(io::ErrorKind::InvalidInput)?, true)? || !regular(root, true)? {
        return Ok(());
    }
    let path = root.join(file);
    if regular(&path, false)? && public_key(&path)? == expected {
        fs::remove_file(path)?;
        for suffix in [".cert.pub", ".known", ".conf"] {
            let accessory = root.join(format!("{file}{suffix}"));
            if regular(&accessory, false)? { fs::remove_file(accessory)?; }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn copied_profile_keeps_peer_identity_and_ignores_global_ssh_settings() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("peer config");
    let ip = Ipv4Addr::new(10, 4, 5, 6);
    write_client_config(
        &config,
        "~/.ssh/uplink/fixed.key",
        "~/.ssh/uplink/fixed.key",
        "user",
        Ipv4Addr::new(10, 4, 5, 2),
        54321,
    )
    .unwrap();
    let output = Command::new("ssh.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-G", "-F"])
        .arg(config)
        .arg(ip.to_string())
        .output()
        .unwrap();
    assert!(output.status.success());
    let settings = String::from_utf8(output.stdout)
        .unwrap()
        .to_ascii_lowercase();
    for line in [
        "port 54321",
        "user user",
        "bindaddress 10.4.5.2",
        "identitiesonly yes",
        "stricthostkeychecking true",
        "identityfile ~/.ssh/uplink/fixed.key",
        "certificatefile ~/.ssh/uplink/fixed.key.cert.pub",
        "globalknownhostsfile none",
    ] {
        assert!(
            settings.lines().any(|entry| entry == line),
            "missing {line}"
        );
    }
}

#[cfg(test)]
#[test]
fn client_config_preserves_windows_login_with_spaces() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("space.conf");
    let ip = Ipv4Addr::new(10, 4, 5, 7);
    write_client_config(
        &config,
        "~/.ssh/langate/fixed.key",
        "~/.ssh/langate/fixed.key",
        "droid 1652",
        Ipv4Addr::new(10, 4, 5, 2),
        54321,
    )
    .unwrap();
    let output = Command::new("ssh.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-G", "-F"])
        .arg(config)
        .arg(ip.to_string())
        .output()
        .unwrap();
    assert!(output.status.success());
    let settings = String::from_utf8(output.stdout)
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        settings.lines().any(|entry| entry == "user droid 1652"),
        "unexpected ssh -G output: {settings}"
    );
}

#[cfg(test)]
#[test]
fn copying_a_command_checks_the_confirmed_endpoint() {
    use std::net::{Ipv4Addr, TcpListener};
    let local = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind((local, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    verify_port(local, local, port).unwrap();
    let (connection, source) = listener.accept().unwrap();
    assert_eq!(source.ip(), local);
    drop((connection, listener));
    assert!(verify_port(local, local, port).is_err());
}

#[cfg(test)]
#[test]
fn separate_peer_keys_survive_retry_and_rotate_after_the_matching_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join(".ssh/uplink");
    let slot = filename("network-a", "self", "friend");
    let other_slot = filename("network-b", "self", "friend");
    let first = ensure(&store, &slot).unwrap();
    let other = ensure(&store, &other_slot).unwrap();
    assert!(first.starts_with("ssh-ed25519 "));
    assert_ne!(first, other);
    assert_eq!(ensure(&store, &slot).unwrap(), first);
    forget_at(&store, &slot, &other).unwrap();
    assert_eq!(ensure(&store, &slot).unwrap(), first);
    forget_at(&store, &slot, &first).unwrap();
    assert!(!store.join(&slot).exists());
    let fresh = ensure(&store, &slot).unwrap();
    assert_ne!(fresh, first);
    forget_at(&store, &slot, &first).unwrap();
    assert_eq!(ensure(&store, &slot).unwrap(), fresh);
    assert_eq!(ensure(&store, &other_slot).unwrap(), other);
}

#[cfg(test)]
#[test]
fn legacy_uplink_ssh_key_migrates_without_overwriting_existing_langate_key() {
    let temp = tempfile::tempdir().unwrap();
    let legacy_store = temp.path().join(".ssh").join("uplink");
    let langate_store = temp.path().join(".ssh").join("langate");
    let slot = filename("network-a", "self", "friend");
    let legacy_pub = ensure(&legacy_store, &slot).unwrap();
    migrate_legacy_key_at(temp.path(), &langate_store, &slot).unwrap();
    assert_eq!(public_key(&langate_store.join(&slot)).unwrap(), legacy_pub);

    let other_slot = filename("network-b", "self", "friend");
    let existing_pub = ensure(&langate_store, &other_slot).unwrap();
    let other_legacy_pub = ensure(&legacy_store, &other_slot).unwrap();
    assert_ne!(existing_pub, other_legacy_pub);
    migrate_legacy_key_at(temp.path(), &langate_store, &other_slot).unwrap();
    assert_eq!(public_key(&langate_store.join(&other_slot)).unwrap(), existing_pub);
}
