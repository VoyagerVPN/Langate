# Langate CLI (`langatectl`)

After installing Langate on Windows, open a new terminal and run `langatectl --help` from any folder. The installer adds the command to your user `PATH`.

`langatectl` uses your installed client's local profile (including legacy `Uplink` profiles when present) and does not require an MCP endpoint or extra background service. Successful commands and completed diagnoses return exit code `0` with JSON on `stdout`. Invalid arguments return `2`. Missing networks or operational errors return `1` with JSON on `stderr`.

## Peer SSH verification

`langatectl members` lists the selected network's participants. Pass a member's IPv4 address to check SSH access granted to this PC:

```powershell
langatectl ssh status 10.117.63.3
```

In the JSON response, `data.online` reflects Langate's latest local membership snapshot and `grant_state` describes the outgoing request. With a valid grant, the CLI checks TCP on the approved port and verifies a short SSH login using the pinned host key and certificate. Agents should require `data.ssh_verified == true` before reporting SSH as available.

For example, `reason: "port_unreachable"` returns `port_reachable: false` and `ssh_verified: null` because the TCP check failed. A `null` probe result means that stage did not run.

## Bundled agent skill

The Windows package embeds the English [agent skill](../skills/langate/SKILL.md) inside `langatectl.exe`:

```powershell
langatectl --help
langatectl skill show
langatectl skill status
langatectl skill install
```

By default, `langatectl skill install` writes `skills/langate/SKILL.md` under the active Codex home, or `~/.codex` when `CODEX_HOME` is unset. To target another agent's skill directory, pass `--skills-dir ABSOLUTE_PATH` to `skill install` or `skill status`. Installation is repeatable and preserves an existing edited skill. If the running agent caches skill discovery, open a new session. Until the default skill is present, successful CLI responses include an optional `agent_skill` hint.

## Common agent workflows

- **Find a recipient**: Run `langatectl member find Elder` and show the matching nickname, network, and virtual IP to the user before acting. Commands such as `ssh check ROOM MEMBER` use the returned identifiers.
- **Join a network**: Run `langatectl join --stdin` on the joining person's local PC and pass one UTF-8 JSON object via standard input — either `{"invite":"..."}` (`langate://` or legacy `uplink://`) or `{"server":"...","login":"...","password":"..."}` (where `login` is the network name). Verify the selected network with `langatectl rooms`.
- **Manage SSH access**: Request, inspect, cancel, reject, and revoke peer SSH access from the CLI. `langatectl ssh review` opens Langate for the recipient to approve an incoming request, and `langatectl owner transfer` opens Langate for the current owner to transfer network ownership; both return `user_action_required`.
- **Roles**: Explicit assignment of the `admin` or `member` role requires server revision `5` or later.
- **File delivery**: Native file delivery is planned for `0.4.0`. On earlier releases, use `member find` to resolve the recipient's virtual IP for an existing file-sharing tool.
- **Server upgrades**: See the [server guide](../server/README.md) for scripted VPS upgrades via `langatectl vps upgrade`.
