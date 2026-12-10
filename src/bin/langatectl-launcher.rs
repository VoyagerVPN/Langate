use std::{env, io, process};

fn run() -> io::Result<i32> {
    let exe = env::current_exe()?;
    let product = exe
        .parent()
        .and_then(|bin| bin.parent())
        .and_then(|root| root.file_name())
        .and_then(|name| name.to_str())
        .ok_or(io::ErrorKind::InvalidData)?;
    let target = langate::updates::installed_client(product)?.with_file_name("langatectl.exe");
    let status = process::Command::new(target)
        .args(env::args_os().skip(1))
        .status()?;
    Ok(status.code().unwrap_or(1))
}

fn main() {
    process::exit(run().unwrap_or_else(|error| {
        eprintln!("Could not launch the installed Langate CLI: {error}");
        1
    }));
}
