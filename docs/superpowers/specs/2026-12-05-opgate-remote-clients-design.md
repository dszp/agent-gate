# opgate remote clients: reaching one opgate from another machine over OpenSSH

Status: design, not yet built. Date: 2026-12-05.

## Why

opgate serves agents on the machine where it runs. The owner also develops on a Mac reached remotely, for Xcode, and agents there need the same things: project secrets, unlock requests, `opgate wait` and signed release tags. A second opgate on the Mac would mean a second approval page and enrolling every passkey again, because a passkey belongs to the page's address. The owner wants neither. So a remote machine uses the existing opgate through a relay. Approvals stay on the one page, with the same passkeys and the same audit log.

A native macOS port of the daemon is a separate, later project. This design doesn't preclude it.

## Goals

- An agent on a remote machine runs the same `opgate` commands as a local agent, and the owner approves on the same page.
- The page says which machine every remote request came from.
- An approval for a remote project never serves a local project, or another remote machine, with the same path. The reverse holds too.
- A remote machine gets nothing a local caller couldn't get, and in a few places less (see [Scope](#scope)).
- The daemon's trust decisions rest on facts the opgate host checks itself, not on anything the remote machine says about itself.

## Non-goals

- Running the opgate daemon on macOS.
- Tailscale SSH. The owner keeps OpenSSH as the SSH path; Tailscale SSH takes over port 22 and can't restrict a key to one command.
- SSH logins signed through opgate's SSH groups from the remote machine. That needs a socket forwarded back to it. It's a later step.
- `vault-pass` from a remote machine.

## Anti-goals

These would make the feature a failure even if it works:

- A remote machine names itself, and opgate believes the name.
- A shell, port forward or agent forward on the opgate host for the remote key.
- Approvals that leak between machines because two of them share a path such as `~/proj`.
- A remote request that looks like a local one on the page or in the audit log.

## Constraints from the current design

- Clients reach the daemon on a Unix socket in `/run/opgate`, mode 0750, group `opgate-clients`. Each connection carries one exchange: a leading message, `F` with the manifest file descriptor or `N` without one, then one JSON request line of at most 64 KiB, then one JSON response (`internal/rpc`, `internal/peer`).
- The daemon reads the caller's UID and PID from the socket with `SO_PEERCRED`, and its command line from `/proc`.
- The manifest arrives as a file descriptor. The daemon requires a regular file owned by the caller's UID that group and others can't write (`manifest.LoadFD`).
- The project is a label the client sends: the project root path. `docs/security-model.md` ("The project gate trusts the caller's claim") already treats it as a claim, since every local agent runs as the same user. Approvals and items' `projects` lists are keyed on that label.
- The client checks that the socket's listener runs as the `opgate` user (`verifyServer`).
- The `deploy` login already shows the pattern for a restricted SSH entry point: a system user, a root-owned `authorized_keys` with `restrict,command=...`, and the page labelling its requests "via deploy SSH".

## Approaches considered

1. **Forward the opgate socket over SSH** (`ssh -L` of a Unix socket). Rejected. A forwarded connection can't carry a file descriptor, the daemon would see the SSH forwarding process as the caller, and nothing would mark the requests as remote.
2. **A network listener on the tailnet**, authenticated by Tailscale node identity (WhoIs), like the page. Rejected for now. It adds a second network-facing protocol to the daemon, and node identity names a machine, not a key that can be limited to one command. It also puts the daemon one bug away from serving the tailnet directly.
3. **An OpenSSH forced-command relay.** Chosen. Each remote machine gets its own system user on the opgate host. That user's only key runs `opgate relay`, which turns one request from the SSH connection into one local socket connection. The daemon sees an ordinary local caller whose UID belongs to a configured remote machine. The machine's name comes from opgate's own config for that UID, never from the wire.

## Design

### Identity: one system user per remote machine

For each remote machine, the owner creates a system user on the opgate host, for example `opgate-r-<name>`:

- no password and no login shell beyond `/bin/sh`, which only runs the forced command;
- a member of `opgate-clients`, so it can reach the socket;
- one key, in a root-owned `authorized_keys` that the user can't write:
  `restrict,command="/usr/local/libexec/opgate/opgate relay" ssh-ed25519 AAAA… <name>`.
  `restrict` turns off port, agent and X11 forwarding, the PTY and user rc files.

The sshd `Match User` block mirrors the one `deploy` uses: `AuthenticationMethods publickey`, only the root-owned key file, and no `AuthorizedKeysCommand` or trusted CAs.

`opgate.toml` maps each UID to a name:

```toml
[remote.mac-dev]
uid = 981
label = "Mac (Xcode)"
```

When a caller's kernel-checked UID matches a `[remote.*]` entry, the request is remote, from that name. A remote name may contain only `[a-z0-9-]`. Config validation refuses two entries with the same UID or name. At startup and on reload, the daemon looks the UID up and refuses the config unless:
- the UID is not root and not the daemon's own UID;
- the UID's user name is exactly `opgate-r-<name>`.

The naming rule is how opgate keeps the owner's own account out of the remote map. The daemon has no record of which UID is the owner's, but no owner account is named `opgate-r-*`. (Builder's call, recorded in the plan.)

The relay doesn't send a machine name. If it did, the daemon would ignore it.

### Transport: `opgate relay`

`opgate relay` is a new subcommand of the same binary. sshd runs it as the remote user, with the SSH connection on stdin and stdout. It handles exactly one exchange, then exits.

1. It reads one framed header from stdin: a version byte, then either `N`, or `M` plus a 4-byte length and the manifest bytes, at most 64 KiB like `maxManifest`.
2. For `M`, it writes the manifest into an anonymous file it owns, mode 0600, made with `O_TMPFILE` in the relay user's private directory or unlinked right after creation, and rewinds it.
3. It connects to `/run/opgate/opgate.sock` and checks the listener's UID, as the client does. Then it sends `F` with that file descriptor, or `N`.
4. It copies one request line (64 KiB cap) from stdin to the socket, then the one response line back to stdout. It closes the socket when stdin reaches EOF or the response is complete, whichever comes first.

Because the relay owns the temporary file, `manifest.LoadFD`'s owner check passes unchanged: the file is owned by the caller UID the daemon sees. The relay doesn't parse or rewrite the JSON request. Which fields count for a remote caller is the daemon's decision (next section).

Disconnects carry through. If the SSH connection drops, the relay's stdin closes, the relay closes the socket, and the daemon cancels the request the way it does for a local client. That matters for per-use and git-sign requests, which are withdrawn when their connection leaves.

`SSH_ORIGINAL_COMMAND` is ignored: the relay takes no arguments from the remote side.

The relay works the same over a shared SSH connection. Each request opens its own session channel, sshd starts a fresh relay for each channel, and closing the channel gives the relay EOF. sshd's `MaxSessions` (10 by default) caps how many requests share one connection at once, a held `opgate wait` included. The `Match User` block may raise it.

### What the daemon changes for a remote caller

- **Project namespace.** The project key becomes `remote:<name>:<label>`. Local labels are absolute paths starting with `/`, so the two can't collide. The daemon must refuse a local label that doesn't start with `/`; check that it already does, and add the check if not. Per-project approvals, items' `projects` lists and pending rows all use the namespaced key.
- **Items' `projects` lists.** An item serves a remote project only if its `projects` list names that project as `remote:<name>:<path>`. A `"*"` entry keeps meaning local projects only. To serve every project on one remote machine, the list says `remote:<name>:*`.
- **Caller record.** `audit.Caller` gains `Remote string`, which is the remote name. The relay's PID and command line are still recorded. The SSH client address isn't recorded: sshd knows it and the daemon doesn't, and the relay could only claim it.
- **The page.** Every pending row from a remote caller shows "from <label> (remote)", and so does the confirmation step. Rows gain an `Origin` field holding the remote name.
- **Page layout.** The page is already long when many rows are pending or many items are unlocked, and remote machines add more. It gains one tab per origin, "This host" first and then one per configured remote machine. Each tab holds that origin's pending rows and its open-access window, and shows a count of pending rows in its label. Daily arm, items and SSH groups stay on the "This host" tab, since they aren't per origin. A tab with pending rows is marked, so the owner doesn't miss a remote request while looking at the local one. With no remote machine configured, the page has no tabs and looks as it does today.
- **Notifications** name the remote machine.
- **Limits.** Each remote UID has its own per-UID connection and refusal limits, as any UID does. `[remote.*]` may set a lower pending limit for that machine.
- **Open access, per origin.** The open-access grant becomes one grant per origin: this host, or one remote machine. A window opened for this host never serves a remote caller, and a window opened for one remote machine serves neither this host nor another remote machine. The page's Unlock section offers open access for this host and for each configured remote machine, each with its own sets (Shared, Project or Both) and its own duration. `opgate status` shows the caller its own origin's window. Open access still can't be requested by an agent, from either side, and it still never reaches the sensitive set. Under an open window, a remote caller gets what a local caller gets under its own window: reads without a project, and `item` and `document` writes in the chosen sets. Those writes run on this host with its service-account tokens, as local ones do; only the command's output crosses SSH.

### Scope

| Operation | Remote, v1 | Why |
|---|---|---|
| `read`, `inject`, `run`, `check` | Yes | The point of the feature. `run` executes on the remote machine, with values that crossed SSH. |
| `ref-id`, `whoami` | Yes | No secret. |
| `status`, `request-unlock`, `wait`, `lock` | Yes | `request-unlock` rows show the origin. `wait` sees only IDs the caller was given, as locally. |
| `git-sign` | Yes | One approval per tag, with the origin shown. |
| Open access (`item`, `document`, vault writes) | Yes, under that machine's own window | The owner opens it for that machine on the page. A window for this host doesn't count. |
| `vault-pass` | No | Tied to the Ansible host workflow; it can come later on request. |
| Sensitive items | Only items whose `projects` list names the remote project | As locally. |
| SSH group sockets | No | They need a forwarded socket. A later step. |

A refused remote operation answers `unsupported` with "not available to remote callers".

### Client: the remote machine

- **Build:** `opgate` builds for `darwin/arm64` and `darwin/amd64`. The Linux-only client code needs darwin versions: `verifyServer` (`SO_PEERCRED`) and the terminal check in `gitsign.go` (`TCGETS` becomes `TIOCGETA`). Over the remote transport there is no local socket to check, so `verifyServer` doesn't run there; trust in the far end comes from SSH host-key checking.
- **Transport selection:** `OPGATE_REMOTE=<ssh host alias>` makes the client run `ssh -T -o BatchMode=yes <alias>` and speak the framed protocol over its stdin and stdout, instead of dialing `/run/opgate`. Each exchange is one SSH session. The client finds and reads the manifest as it does now (`manifest.Open`, the same ownership and mode checks) and sends its bytes in the header.
- **SSH key:** a dedicated key that only reaches the relay user. It is not the 1Password agent key, because a TouchID prompt defeats remote use. It's stored as a file, optionally in the login keychain via `ssh-add --apple-use-keychain`. The `~/.ssh/config` host entry pins `HostKeyAlias` and `StrictHostKeyChecking yes`, and sets `IdentitiesOnly yes`. One key per machine is enough; see [Keys and connections](#keys-and-connections).
- **Connection sharing, on by default.** The client runs `ssh` with `-o ControlMaster=auto -o ControlPersist=10m -o ControlPath=<dir>/%C`, where `<dir>` is a 0700 directory the client creates under the user's cache directory. The first request pays the SSH handshake, and later ones reuse the connection until it has been idle for 10 minutes. `OPGATE_REMOTE_SHARE=0` turns sharing off, and the client then passes `-o ControlMaster=no -o ControlPath=none`. `OPGATE_REMOTE_PERSIST=<duration>` changes the idle time. The client's `-o` options override the host entry in `~/.ssh/config`.

### Keys and connections

Each remote machine has one SSH key. Neither a key per connection nor a hash or signature on each request would add protection:

- **The key names the machine, and the machine is the unit of trust.** Whatever could mint a fresh key per connection, or compute a per-request hash, would need a secret on the Mac that any process running as the Mac user can read, and that process could use the machine key just as well.
- **SSH already authenticates and protects every byte.** The relay only ever sees traffic that arrived on a connection authenticated with that machine's key, checked against a pinned host key, with integrity protection on every packet. A hash inside that stream would be checked against a secret held by the same parties.
- **Request identity comes from the daemon.** Each request still gets its own ID, its own pending row and its own audit record, whichever connection carried it.
- **Revocation is per machine.** Removing the key from the root-owned `authorized_keys` cuts the machine off, and with sharing on, the owner also kills the relay user's open sshd sessions (`pkill -u <relay user>`).

Connection sharing changes none of this. The control socket is reachable only by the Mac user, and any process running as that user can already read the key.
- **git signing on the remote machine:** same as locally. `gpg.ssh.program` points at an `opgate-git-sign` symlink, and `OPGATE_REMOTE` must reach git. Signing on the Mac shows "from <label> (remote)" on the page.

### What changes in the threat model

`docs/security-model.md` gains a "Remote clients" section stating:
- Anything that can use the remote machine's relay key can claim any project on that machine. It's the same footing local agents have with local projects, scoped to that machine's namespace.
- The relay key is a credential. A stolen key gives the thief what the remote machine's agents have: the right to ask, not the right to approve.
- Values served to a remote machine cross SSH and then live in that machine's processes.
- The remote name is opgate's config for a kernel-checked UID. The remote side can't change it.
- Open access is per origin. The owner opens it for one remote machine at a time, on the page, and a window for this host never covers a remote machine.

## Tests the build must include

- Daemon:
  - a request from a configured remote UID gets the namespaced project key, and the row shows the origin;
  - an approval for `remote:a:/x` serves neither local `/x` nor `remote:b:/x`;
  - a local label without a leading `/` is refused;
  - `"*"` in an item's `projects` doesn't serve a remote project, and `remote:<name>:*` does;
  - an open window for this host doesn't serve a remote caller, a window for one remote machine serves neither this host nor another remote machine, and both kinds of window can be open at once with their own sets and expiry;
  - `item` and `document` writes from a remote caller succeed only under that machine's window;
  - `vault-pass` refuses a remote caller;
  - config refuses a remote UID equal to root, the owner or `opgate`.
- Relay:
  - the framing limits hold;
  - a manifest arrives as a relay-owned 0600 file;
  - stdin EOF before the response cancels the request (the per-use row is withdrawn);
  - extra bytes after the request line are refused;
  - `SSH_ORIGINAL_COMMAND` has no effect.
- Client:
  - `OPGATE_REMOTE` selects the SSH transport;
  - sharing is on by default, and `OPGATE_REMOTE_SHARE=0` passes the options that turn it off;
  - two requests over one shared connection each get their own relay and their own response;
  - the darwin build compiles;
  - the git-sign path works over the remote transport.
- Shell suites: setup of a remote user in the test harness, with a forced-command key against a local sshd if the harness allows it. Otherwise test the relay by piping into it directly.

## Setup the owner does

1. Create the system user. Add it to `opgate-clients`, install its key in the root-owned `authorized_keys` with the forced command, and add the sshd `Match User` block.
2. Add `[remote.<name>]` to `opgate.toml` through `opgate-admin config` (a page approval), and add `remote:<name>:<path>` entries to items' `projects` lists where wanted.
3. On the Mac:
   - install the darwin `opgate` client;
   - create the dedicated key;
   - add the `~/.ssh/config` host entry;
   - set `OPGATE_REMOTE` in the shell profile;
   - optionally, git signing.
4. The first request from each Mac project queues its ref approvals on the page, marked with the origin.

`opgate-admin` may gain a `remote-add <name>` helper later. v1 documents the steps.

## Left to the builder

- Where the relay's private temp directory lives, and whether it uses `O_TMPFILE` or create-then-unlink.
- The exact header framing bytes, kept versioned so the client and relay can change later.
- The page styling for the origin label.
- Whether `opgate status` from a remote machine lists only items that could serve it. Recommended: list all, as locally, and mark which ones its projects can use.
