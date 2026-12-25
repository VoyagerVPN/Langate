#!/usr/bin/env python3
"""Download, verify, extract, and patch EasyTier v2.7.2 into .cache/easytier-272."""
from __future__ import annotations

import hashlib
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

EASYTIER_VERSION = "2.7.2"
TARBALL_URL = f"https://github.com/EasyTier/EasyTier/archive/refs/tags/v{EASYTIER_VERSION}.tar.gz"
TARBALL_SHA256 = "0c8140d17cee4ffdba84b944219fd892f8883b460b01f5d40cd11811691efdc4"

STUN_BUG_OLD = "if tid.as_bytes()[0..4] != [0xde, 0xad, 0xbe, 0xef] {"
STUN_BUG_NEW = (
    "if req_msg.class() != MessageClass::Request || tid.as_bytes()[0..4] != [0xde, 0xad, 0xbe, 0xef] {"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_stun_responder(src_root: Path) -> bool:
    responder = src_root / "easytier-core" / "src" / "connectivity" / "stun" / "responder.rs"
    if not responder.is_file():
        raise FileNotFoundError(f"Missing EasyTier STUN responder at {responder}")
    text = responder.read_text(encoding="utf-8")
    if STUN_BUG_NEW in text:
        return False
    if STUN_BUG_OLD not in text:
        raise RuntimeError(f"Expected STUN responder guard not found in {responder}")
    patched = text.replace(STUN_BUG_OLD, STUN_BUG_NEW, 1)
    responder.write_text(patched, encoding="utf-8")
    return True


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    cache_dir = repo_root / ".cache" / "easytier-272"
    tarball = cache_dir / "repo.tar.gz"
    extract_dir = cache_dir / "engine-src"
    src_root = extract_dir / f"EasyTier-{EASYTIER_VERSION}"

    cache_dir.mkdir(parents=True, exist_ok=True)
    if not tarball.is_file() or sha256_file(tarball) != TARBALL_SHA256:
        print(f"Downloading EasyTier v{EASYTIER_VERSION} source tarball...", flush=True)
        tmp = cache_dir / "repo.tar.gz.part"
        with urllib.request.urlopen(TARBALL_URL, timeout=120) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
        digest = sha256_file(tmp)
        if digest != TARBALL_SHA256:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"EasyTier tarball SHA-256 mismatch: got {digest}, expected {TARBALL_SHA256}")
        tmp.replace(tarball)

    if not (src_root / "Cargo.toml").is_file():
        print(f"Extracting EasyTier v{EASYTIER_VERSION} into {extract_dir}...", flush=True)
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(extract_dir)

    changed = patch_stun_responder(src_root)
    state = "patched" if changed else "already patched"
    print(f"EasyTier v{EASYTIER_VERSION} ready at {src_root} (0x0101 STUN guard: {state})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
