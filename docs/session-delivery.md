# Session delivery by adapter

Use this guide to tell whether an incoming message starts a turn, waits for the current turn to finish, or requires an explicit inbox check. The [standalone v4 acceptance gate](standalone-v4-acceptance.md) covers a different question: whether the adapters can route messages to each other. Broker delivery does not mean that the recipient has read or answered a message.

| Recipient and launch mode | When idle | When busy | Answering `intercom_ask` | Evidence |
| --- | --- | --- | --- | --- |
| [Pi extension](https://github.com/ctliz/agent-intercom-pi), automatic triggering enabled | Starts a turn | Starts the incoming turn after the current turn finishes | Pi calls `intercom_reply` | Observed on WSL: Pi 1.10.0, adapter 0.14.5 |
| [Claude Code plugin](https://github.com/ctliz/agent-intercom-claude), MCP Monitor transport | Monitor starts a turn | In the tested case, Monitor delivered the request after the current turn finished | Claude calls `intercom_reply` | Observed on WSL: Claude Code 2.1.353, adapter 0.17.0 |
| [Claude Code, bare MCP](https://github.com/ctliz/agent-intercom-claude), without plugin hooks or Monitor | Does not wake; use `intercom_pending` | No automatic turn; inspect the inbox explicitly | Call `intercom_reply` after reading the request | Adapter documentation, not part of the WSL run |
| [Codex via `coi`](https://github.com/ctliz/agent-intercom-codex), TUI and bridge attached to the same thread | The bridge starts a turn | The incoming turn starts after the current turn on that thread | The bridge can return the final assistant text without a tool call by Codex | Observed on WSL: Codex CLI 0.167.0, adapter 0.14.0 |
| [Codex with MCP only](https://github.com/ctliz/agent-intercom-codex) | A bound native thread can wake on Codex CLI 0.166.0+; an unbound session must use `intercom_pending` | Not covered by these checks | `intercom_reply` is available | Adapter documentation, not part of the WSL run |

These observations are version- and mode-specific. They do not cover Claude Code's native or Channels transports, OpenCode, or broker restart recovery. Use the adapter READMEs for settings, supported versions, and limits.

## Check the thread and scope with Codex

- **Same thread:** A busy-window test is only valid if the manually started turn and the incoming turn run in the same Codex thread. In the first WSL run, the TUI and the `coi` bridge used different threads: the request completed while the TUI was busy, but it had not interrupted that turn. With an explicit resume of the bridge's thread, the incoming turn waited for the manual turn to finish. Codex CLI 0.167.0 rejected a CLI sandbox override during remote resume; the bridge used its default read-only policy in the successful run.
- **Same scope:** Set `AGENT_INTERCOM_SCOPE_ID` for both the bridge and the configured MCP server if the MCP subprocess does not inherit it. In the tested setup, a launcher-only setting let Pi reach the bridge, but Codex's MCP `intercom_list` returned no peers. Setting `mcp_servers.codex-intercom.env.AGENT_INTERCOM_SCOPE_ID` to the same value fixed discovery and let Codex initiate an ask to Pi. Use the MCP server name from your configuration in that key.
- **Late reply:** In the busy-thread run, Pi stopped waiting synchronously before Codex finished. The reply still arrived as a new intercom message linked to the original request. A wait timeout is not proof that the recipient stopped processing the request.
