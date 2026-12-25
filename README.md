# <img src="assets/icon/langate.png" width="32" alt=""> Langate

[![Latest Release](https://img.shields.io/github/v/release/VoyagerVPN/Langate)](https://github.com/VoyagerVPN/Langate/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](https://github.com/VoyagerVPN/Langate/releases/latest)
[![AI Summary: llms.txt](https://img.shields.io/badge/AI%20Summary-llms.txt-4B5563.svg)](llms.txt)

**A private LAN for you and your friends, hosted on your own VPS.**

Run Langate on Windows x64 to play LAN games, connect to friends' PCs directly, or manage peer SSH — without third-party cloud accounts or a custom domain. One Windows adapter connects to several networks at once, even across different servers.

[Download for Windows](https://github.com/VoyagerVPN/Langate/releases/latest) · [Server guide](server/README.md) · [CLI reference](docs/cli.md) · [llms.txt](llms.txt) · [Русский](README.ru.md)

<img src="assets/readme/network.png" width="388" alt="Langate showing saved networks with members, ping, and virtual IP addresses">

## How Langate compares

| Capability | Langate | Radmin VPN | Hamachi | ZeroTier | Tailscale |
| --- | :---: | :---: | :---: | :---: | :---: |
| Server and traffic under your control | ✅ Your VPS | ❌ Vendor cloud | ❌ Vendor cloud | 🟡 Cloud control plane | 🟡 Cloud control plane |
| No third-party account or registration | ✅ Yes | ✅ Yes | ❌ No | ❌ No | ❌ No |
| Automated VPS setup from the client | ✅ Over SSH | ❌ No | ❌ No | ❌ No | ❌ No |
| Multiple networks at once on Windows | ✅ Single adapter | 🟡 Limited | 🟡 Network limits | ✅ Yes | ❌ Single tailnet |
| Game LAN discovery | ✅ Yes | ✅ Yes | ✅ Yes | ✅ Yes | 🟡 Limited |
| Managed peer SSH & AI-agent CLI | ✅ Built in | ❌ No | ❌ No | ❌ No | 🟡 Different model |
| Client platforms | 🟡 Windows x64 | 🟡 Windows | ✅ Win / Mac / Linux | ✅ Cross-platform | ✅ Cross-platform |

## Join a friend

1. Install Langate on Windows x64 and open it under your regular Windows account.
2. Click **+**, paste an invitation (`langate://` or legacy `uplink://`), or enter the server address, network name, and password.
3. Open your game and use its LAN browser, or copy your friend's virtual IP from Langate for a direct connection.

Saved networks appear on the left with each member's ping and virtual IP. Closing the window leaves Langate running in the tray.

## Host your own network

Open **+ → Create a network on my VPS**, choose a network name, and enter the SSH details from your hosting provider. Langate configures the server and returns an invitation to share.

You need a Linux VPS (`x86_64` or `aarch64`) with `systemd` and SSH administrator access (`root` or passwordless `sudo`) — no Python or custom domain required. See the [server guide](server/README.md) for ports, NAT forwarding, and provider HTTPS proxies.

<img src="assets/readme/vps-setup.png" width="340" alt="Langate VPS access dialog for creating a self-hosted network">

## Update your server

As the network owner, open **⋮ → Update server** and confirm your VPS SSH details. Langate backs up all networks on that server, installs the update, verifies the services, and rolls back automatically if a check fails.

## CLI and AI agents

`langatectl` is added to your user `PATH` during installation and includes an embedded skill so an AI agent can find friends by nickname, join networks, or verify peer SSH access. Incoming SSH approvals and ownership transfers still open Langate for explicit human confirmation.

```powershell
langatectl --help
langatectl skill install
```

See the [CLI reference](docs/cli.md) and the [agent skill](skills/langate/SKILL.md) for commands, JSON contracts, and workflows.

<img src="assets/readme/ssh-approval.png" width="340" alt="Langate incoming SSH access request dialog requiring user approval">

## FAQ

**Do I need a domain name or SSL certificate?**
No. Langate connects directly using your VPS IP address or your hosting provider's HTTPS proxy hostname.

**Does it work if my VPS is behind NAT or a provider HTTPS proxy?**
Yes. Setup supports provider HTTPS proxies and a forwarded external UDP port; see the [server guide](server/README.md).

**Why use Langate instead of Radmin VPN or Hamachi?**
Your network runs on your own VPS instead of vendor servers, friends join without registering an account, and one Windows adapter stays connected to multiple networks at once.

**Is there a Linux or macOS desktop client?**
No. The desktop client supports Windows x64 only; Linux is used for the self-hosted VPS.

**Can I send files through Langate?**
Native file delivery is planned for `0.4.0`. Today, Langate (and `langatectl`) resolves a peer's virtual IP for any file-sharing tool you already use.

## Build from source

<details>
<summary>Windows x64 build instructions (Visual Studio Build Tools + Windows SDK)</summary>

```powershell
.\dev.ps1 test
.\installer\build.ps1
```

The installer is output to `.cache/packages/Langate-Setup.exe`. See [release/README.md](release/README.md) and [UX-CHECKLIST.md](UX-CHECKLIST.md) for contributor guidelines.

</details>

## License & Credits

Licensed under [GPL-3.0](LICENSE). See also [llms.txt](llms.txt) for AI-readable project metadata.
The UI uses [Slint](https://slint.dev/terms-and-conditions) and [Inter](assets/fonts/Inter-LICENSE.txt).
