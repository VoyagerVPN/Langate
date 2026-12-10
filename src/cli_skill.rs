use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const SKILL: &str = include_str!("../skills/langate/SKILL.md");

fn file(skills_dir: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(dir) = skills_dir {
        return if dir.is_absolute() {
            Ok(dir.join("langate/SKILL.md"))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected an absolute skills directory",
            ))
        };
    }
    let home = env::var_os("CODEX_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|p| p.join(".codex")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("Cannot locate the active Codex profile"))?;
    Ok(home.join("skills/langate/SKILL.md"))
}

pub fn absent() -> bool {
    file(None).is_ok_and(|p| p.try_exists().is_ok_and(|exists| !exists))
}

pub fn execute(action: &str, skills_dir: Option<&Path>) -> io::Result<Value> {
    if action == "show" {
        return Ok(json!({"ok":true,"data":{"markdown":SKILL}}));
    }
    if !matches!(action, "install" | "status") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Use skill status, show or install",
        ));
    }
    let path = file(skills_dir)?;
    let dir = path.parent().unwrap();
    if action == "install" {
        fs::create_dir_all(dir)?;
        use std::os::windows::fs::MetadataExt;
        if fs::symlink_metadata(dir)?.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other("The langate skill directory is redirected"));
        }
        if !path.try_exists()? {
            let mut staging = tempfile::NamedTempFile::new_in(dir)?;
            staging.write_all(SKILL.as_bytes())?;
            staging.as_file().sync_all()?;
            if let Err(e) = staging.persist_noclobber(&path)
                && e.error.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(e.error);
            }
        }
    }
    let installed = path.try_exists()?;
    let current = installed && fs::read_to_string(&path)?.lines().eq(SKILL.lines());
    if action == "install" && !current {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "A different Langate skill already exists. Your file was preserved.",
        ));
    }
    Ok(json!({"ok":true,"data":{"installed":installed,"matches_bundle":current,"path":path}}))
}
