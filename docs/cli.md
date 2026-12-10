# Uplink CLI (`uplinkctl`)

After installing Uplink on Windows, open a new terminal and run `uplinkctl --help` from any folder. The installer adds the command to your user `PATH`.

`uplinkctl` uses your installed client's local profile and does not require an MCP endpoint or extra background service. Successful commands and completed diagnoses return exit code `0` with JSON on `stdout`. Invalid arguments return `2`. Missing networks or operational errors return `1` with JSON on `stderr`.

## Peer SSH verification

`uplinkctl members` lists the selected network's participants. Pass a member's IPv4 address to check SSH access granted to this PC:

```powershell
uplinkctl ssh status 10.117.63.3
```

In the JSON response, `data.online` reflects Uplink's latest local membership snapshot and `grant_state` describes the outgoing request. With a valid grant, the CLI checks TCP on the approved port and verifies a short SSH login using the pinned host key and certificate. Agents should require `data.ssh_verified == true` before reporting SSH as available.

For example, `reason: "port_unreachable"` returns `port_reachable: false` and `ssh_verified: null` because the TCP check failed. A `null` probe result means that stage did not run.

## Bundled agent skill

The Windows package embeds the English [agent skill](../skills/uplink/SKILL.md) inside `uplinkctl.exe`:

```powershell
uplinkctl --help
uplinkctl skill show
uplinkctl skill status
uplinkctl skill install
```

By default, `uplinkctl skill install` writes `skills/uplink/SKILL.md` under the active Codex home, or `~/.codex` when `CODEX_HOME` is unset. To target another agent's skill directory, pass `--skills-dir ABSOLUTE_PATH` to `skill install` or `skill status`. Installation is repeatable and preserves an existing edited skill. If the running agent caches skill discovery, open a new session. Until the default skill is present, successful CLI responses include an optional `agent_skill` hint.

## Common agent workflows

- **Find a recipient**: Run `uplinkctl member find Elder` and show the matching nickname, network, and virtual IP to the user before acting. Commands such as `ssh check ROOM MEMBER` use the returned identifiers.
- **Join a network**: Run `uplinkctl join --stdin` on the joining person's local PC and pass one UTF-8 JSON object via standard input — either `{"invite":"..."}` or `{"server":"...","login":"...","password":"..."}` (where `login` is the network name). Verify the selected network with `uplinkctl rooms`.
- **Manage SSH access**: Request, inspect, cancel, reject, and revoke peer SSH access from the CLI. `uplinkctl ssh review` opens Uplink for the recipient to approve an incoming request, and `uplinkctl owner transfer` opens Uplink for the current owner to transfer network ownership; both return `user_action_required`.
- **Roles**: Explicit assignment of the `admin` or `member` role requires server revision `5` or later.
- **File delivery**: Native file delivery is planned for `0.4.0`. On earlier releases, use `member find` to resolve the recipient's virtual IP for an existing file-sharing tool.
- **Server upgrades**: See the [server guide](../server/README.md) for scripted VPS upgrades via `uplinkctl vps upgrade`.
