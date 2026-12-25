# Langate Server (`langate-server`)

Langate private network servers run as a single static Rust binary (`langate-server`, Linux `x86_64` and `aarch64`) with zero runtime dependencies (no Python, no nginx, no certbot, no nftables rules).

## Layout on the VPS

| Path / Unit | Role |
| --- | --- |
| `/opt/langate/bin/langate-server` | Static `musl` binary embedding patched EasyTier `v2.7.2`, HTTPS/ACME client API, owner Unix API, and 2nd UDP STUN responder |
| `/opt/langate/.public-host`, `.setup.json`, `revision.txt` | Public endpoint, setup metadata, and active server revision |
| `/etc/langate-network.env` | Runtime environment (`LANGATE_*`, with read fallback to legacy `UPLINK_*`) |
| `/var/lib/langate-members/networks.db` | SQLite membership, invitations, aliases, and SSH access state (owned by `langate-net`) |
| `/var/lib/langate-engine/` | EasyTier secrets, credentials, per-room configs, and ACME IP certificate cache (owned by `langate-net`) |
| `/var/lib/langate-upgrade/` | Detached upgrade job state and rollback backups |
| `/run/langate-owner.sock` (`langate-owner.socket`) | Root-only systemd socket-activated owner control API |
| `langate-server.service` | Single systemd service running as `langate-net` |

## Network Modes

1. **Direct public IP (`LANGATE_EXTERNAL_TLS=false`):** `langate-server` serves HTTP-01 on TCP `80`, automatically issues and renews 6-day Let's Encrypt IP certificates (`shortlived` profile + ARI) with No-SNI TLS on TCP `443`, listens for EasyTier traffic on UDP `9993`, and runs the built-in 2nd UDP STUN responder on UDP `9994` for P2P NAT discovery.
2. **External TLS / NAT proxy (`LANGATE_EXTERNAL_TLS=true`):** `langate-server` binds plain HTTP on the private interface (`LANGATE_BIND:8930`) behind the host's HTTPS reverse proxy, serves EasyTier on UDP `9993`, and enables the 2nd UDP STUN responder on UDP `9994` whenever a distinct secondary external UDP port is configured.

## Delivery & Migration

- `server/bootstrap.sh` is a minimal POSIX `/bin/sh` bootstrapper streamed over SSH (no Python required on the VPS). It downloads the pinned binary from `server/releases.json` with SHA-256 verification or receives it compressed over SSH stdin if direct download is unavailable.
- Existing servers on legacy `/opt/uplink` paths (both Python revisions `1–7` and pre-rename `langate-server` revision `8`) migrate automatically in place to `/opt/langate` and `/var/lib/langate-*` with full atomic backup and rollback on healthcheck failure.
- Source code and reproducible static Docker builds live in `langate-server/` (`langate-server/build-linux.ps1`).
