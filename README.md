# <img src="assets/icon/uplink.png" width="32" alt=""> Uplink

**A private LAN for you and your friends, wherever you play.**

Run Uplink on Windows and host the network on your own VPS. Send an invitation, open your game, and find each other on the LAN or connect using the virtual IP shown in Uplink. One Windows adapter can connect to several networks at once, even when they live on different servers.

[Download for Windows](https://github.com/VoyagerVPN/Uplink/releases/latest) · [Server guide](server/README.md) · [Русский](README.ru.md)

<img src="assets/readme/network.png" width="388" alt="Uplink showing several saved networks and the members, ping, and virtual IP addresses of the selected network">

## Join a friend

1. Install Uplink on Windows x64, then open it from your regular Windows account.
2. Click **+**, paste an invitation, and join. If your friend gave you a password, enter the server address, network name, and password instead.
3. Open your game. Use its LAN list if it supports discovery, or copy your friend's IP from Uplink for a direct connection.

Your saved networks are on the left. Select one to see its members, ping, and IP addresses. Closing the window leaves Uplink in the tray.

## Host your own network

Open **+ → Create a network on my VPS**. Give the network a name and enter the SSH access details from your hosting provider. Uplink sets up the server and gives you an invitation to share.

Use an x64 VPS with Debian 12 or Ubuntu 24.04 and administrator access over SSH. The [server guide](server/README.md) covers ports and hosting providers with an HTTPS proxy.

## Update your server

In Uplink 0.3.0, open your network's **⋮ → Update server** as its owner. Enter the VPS SSH details and confirm. All networks on that VPS briefly disconnect while Uplink backs up their data, installs the server update, and checks the services. If the check fails, Uplink restores the previous version and tells you what happened.

The network menu shows the server version. Owners also see **Server update** in the notification bell when their VPS has an update available. Use **Copy update log** if you need help with the result.

## Check peer SSH from the CLI

`uplinkctl members` lists the selected network's participants. Pass a member's IPv4 address to check SSH access granted to this PC:

```powershell
uplinkctl ssh status 10.117.63.3
```

In the JSON response, `data.online` reflects Uplink's latest local membership snapshot and `grant_state` describes the outgoing request. With a valid grant, the CLI checks TCP on the approved port and verifies a short SSH login using the pinned host key and certificate. Agents should require `data.ssh_verified == true` before reporting SSH as available.

For example, `reason: "port_unreachable"` returns `port_reachable: false` and `ssh_verified: null` because the TCP check failed. A null probe result means no measurement. A completed diagnosis returns exit code 0 and JSON on stdout for any outcome. Invalid arguments return 2. A missing network or an operational error returns 1. Errors are JSON on stderr.

## Use Uplink with an agent

You can ask an agent to find a friend's game or get a folder to a friend's PC by nickname. The Uplink skill helps it identify the peer and their virtual IP on your private LAN, even when your request does not mention Uplink. Native file delivery is planned for 0.4.0. The installed CLI's help lists the operations available in your version.

The Windows package embeds the English [agent skill](skills/uplink/SKILL.md) in `uplinkctl.exe`. The CLI uses the installed client's profile. The skill requires no MCP endpoint or additional service.

From PowerShell, resolve the CLI in the registered installation and inspect the bundled skill:

```powershell
$dir = Get-ItemPropertyValue 'HKCU:\Software\Uplink\Installer' InstallLocation -ErrorAction SilentlyContinue
if (!$dir) { $dir = Get-ItemPropertyValue 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Uplink' InstallLocation }
$ctl = Join-Path $dir 'uplinkctl.exe'
& $ctl --help
& $ctl skill show
& $ctl skill status
```

Run `& $ctl skill install` to opt in. By default this writes `skills/uplink/SKILL.md` under the active Codex home, or `~/.codex` when `CODEX_HOME` is unset. To use another agent's skill directory, pass `--skills-dir ABSOLUTE_PATH` to `skill install` or `skill status`. Installation is repeatable and preserves an existing edited skill. If the running agent caches skill discovery, open a new session. Until the default skill is present, successful CLI responses include an optional `agent_skill` hint.

To find a recipient, run `member find Elder`. Show the matching nickname, network and IP to the user before acting. Commands such as `ssh check ROOM MEMBER` use the returned identifiers. For network access, `join --stdin` accepts one UTF-8 JSON object with either an `invite` string or the strings `server`, `login` (the network name) and `password`. Use the joining person's local client and pass secrets through private input. Verify the selected network with `rooms`.

The CLI can request, inspect, cancel, reject and revoke SSH access. `ssh review` opens Uplink for the recipient to approve a request. `owner transfer` opens Uplink for the current owner to complete the transfer. Both return `user_action_required`. Explicit assignment of the `admin` or `member` role requires server revision 5. The installed skill lists the workflows and the boundaries of file delivery.

## Build from source

On Windows x64, install Visual Studio Build Tools with MSVC and the Windows SDK. From the project directory, run:

```powershell
.\dev.ps1 test
.\installer\build.ps1
```

The package is at `.cache/packages/Uplink-Setup.exe`. See the [release process](release/README.md) and the [project checklist](UX-CHECKLIST.md) if you're contributing.

The UI uses [Slint](https://slint.dev/terms-and-conditions) and [Inter](assets/fonts/Inter-LICENSE.txt).
