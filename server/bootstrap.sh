#!/bin/sh
# POSIX bootstrapper for langate-server (zero Python required on the VPS).
set -eu

fail() {
    msg=$(printf '%s' "$1" | tr '\r\n"' '   ')
    printf '{"error":"%s"}\n' "$msg"
    exit 1
}

if [ "$(id -u)" != "0" ]; then
    fail "Administrator access is required on the VPS."
fi

os=$(uname -s 2>/dev/null || printf unknown)
arch=$(uname -m 2>/dev/null || printf unknown)
if [ "$os" != "Linux" ]; then
    fail "Expected Linux on x86_64 or aarch64"
fi
case "$arch" in
    x86_64|aarch64) ;;
    *) fail "Expected Linux on x86_64 or aarch64" ;;
esac

if [ "$(cat /proc/1/comm 2>/dev/null || true)" != "systemd" ]; then
    fail "The VPS requires systemd"
fi

work=$(mktemp -d /run/langate-boot.XXXXXX) || fail "Could not create temporary directory in /run"
chmod 0700 "$work"
cleanup() {
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

printf '{"stage":"authenticated","arch":"%s"}\n' "$arch"

IFS=' ' read -r op force_upload expected_sha url || fail "Unexpected end of SSH stream"
IFS= read -r req_json || fail "Missing request payload"

case "$op" in
    install|upgrade) ;;
    *) fail "Unsupported operation" ;;
esac

req_file="$work/request.json"
printf '%s\n' "$req_json" > "$req_file"
chmod 0600 "$req_file"

staged="$work/langate-server"

sha256_of() {
    sha256sum "$1" | awk '{print $1}'
}

have_binary=0

# Reuse already-installed binary if its SHA-256 matches the pinned target digest.
if [ "$expected_sha" != "-" ]; then
    for existing_bin in /opt/langate/bin/langate-server /opt/uplink/bin/langate-server; do
        if [ -f "$existing_bin" ] && [ ! -L "$existing_bin" ]; then
            if [ "$(sha256_of "$existing_bin" 2>/dev/null || true)" = "$expected_sha" ]; then
                cp -p "$existing_bin" "$staged"
                have_binary=1
                break
            fi
        fi
    done
fi

# Primary path: download langate-server-linux-<arch> directly on the VPS.
if [ "$have_binary" = "0" ] && [ "$force_upload" != "1" ] && [ "$url" != "-" ] && [ "$expected_sha" != "-" ]; then
    dl_ok=0
    if command -v curl >/dev/null 2>&1; then
        if curl -fsSL --connect-timeout 15 --max-time 120 -o "$staged" "$url" >/dev/null 2>&1; then
            dl_ok=1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -q --timeout=20 -O "$staged" "$url" >/dev/null 2>&1; then
            dl_ok=1
        fi
    fi
    if [ "$dl_ok" = "1" ] && [ -f "$staged" ]; then
        got_sha=$(sha256_of "$staged" 2>/dev/null || true)
        if [ "$got_sha" = "$expected_sha" ]; then
            have_binary=1
        else
            rm -f "$staged"
        fi
    fi
fi

# Fallback path: stream gzipped base64 binary from the Windows client over SSH stdin.
if [ "$have_binary" = "0" ]; then
    printf '{"stage":"need_binary","arch":"%s"}\n' "$arch"
    IFS=' ' read -r b64_lines upload_sha || fail "Binary upload header missing"
    case "$b64_lines" in
        ''|*[!0-9]*) fail "Invalid binary upload frame" ;;
    esac
    b64_file="$work/binary.gz.b64"
    i=0
    while [ "$i" -lt "$b64_lines" ]; do
        IFS= read -r chunk || fail "Binary upload interrupted"
        printf '%s\n' "$chunk"
        i=$((i + 1))
    done > "$b64_file"
    base64 -d < "$b64_file" | gzip -dc > "$staged" 2>/dev/null || fail "Could not decode uploaded server binary"
    rm -f "$b64_file"
    got_sha=$(sha256_of "$staged" 2>/dev/null || true)
    if [ "$got_sha" != "$upload_sha" ]; then
        fail "Uploaded server binary checksum mismatch"
    fi
    if [ "$expected_sha" != "-" ] && [ "$got_sha" != "$expected_sha" ]; then
        fail "Server binary does not match pinned release checksum"
    fi
fi

chmod 0755 "$staged"

# Hand off to the native static Rust binary (runs with our SSH stdin/stdout intact).
"$staged" "$op" "$req_file"
