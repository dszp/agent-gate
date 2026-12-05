# opgate remote clients Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a remote machine (a Mac) use the existing opgate daemon over OpenSSH, through a forced-command relay, with approvals on the same page.

**Architecture:** Each remote machine has a system user `opgate-r-<name>` on the opgate host. That user's only key runs `opgate relay`, which carries one framed request from SSH to the local socket. The daemon maps the caller's kernel-checked UID to a remote name. It namespaces the caller's project key as `remote:<name>:<path>`, tags pending rows with an Origin, and keeps one open-access window per origin. The client gains `OPGATE_REMOTE=<ssh alias>`, which speaks the framed protocol over `ssh`, and builds for darwin.

**Tech Stack:** Go (broker/), `golang.org/x/sys/unix`, embedded page (`internal/web/static`), shell test suites (`tests/`).

**Spec:** `docs/superpowers/specs/2026-12-05-opgate-remote-clients-design.md`

## Global Constraints

- The repo is PUBLIC. Use no hostnames, tailnet names, people's names, accounts, or vault or item IDs. Examples use placeholders such as `mac-dev`.
- Every request carries a single exchange: `F`/`N`, then one request line (`rpc.MaxRequest`), then one response line.
- Remote names match `^[a-z0-9-]+$`. The remote system user must be named exactly `opgate-r-<name>`, and its UID must be neither 0 nor the daemon's own UID.
- Project key for a remote caller: `remote:<name>:<label>`. A local label must start with `/` or the request is refused (`bad_request`). A remote label must also start with `/`.
- In items' `projects` lists, `"*"` matches local projects only, and `remote:<name>:*` matches every project of that remote.
- Refused ops for remote callers answer word `unsupported`, detail `not available to remote callers`. In v1 these are `vault-pass` and any SSH-group op. Everything else in the spec's Scope table is allowed.
- Open access is per origin. A window for this host never serves a remote caller. A window for one remote serves neither this host nor another remote. Agents can't request open access from either side.
- Relay framing: the version byte `0x01`, then `N`, or `M` followed by a uint32 big-endian length (at most 64 KiB) and that many manifest bytes, then the request line. After the request line, EOF on stdin cancels the request; any further byte is a protocol error, and the relay closes.
- Client sharing defaults: `-o ControlMaster=auto -o ControlPersist=10m -o ControlPath=<cache>/opgate/ssh/%C`, with the directory at 0700. `OPGATE_REMOTE_SHARE=0` passes `-o ControlMaster=no -o ControlPath=none` instead. `OPGATE_REMOTE_PERSIST=<duration>` replaces `10m`. Every remote call passes `-T -o BatchMode=yes`.
- Page: with no `[remote.*]` configured, the page looks as it does today. With remotes, it has tabs: "This host" first, then one per remote, ordered by name. Each tab shows its pending count.
- Pass before every commit: `cd broker && gofmt -l . && go vet ./... && go test ./... -count=1`, and `cd tests && for t in ./*_test.sh; do bash $t; done`. From Task 1 on, `GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/opgate` must also succeed.
- Commit each task locally. Do not push.

## Rulings made while planning

- Ruling: the owner's UID is kept out of the remote map by requiring the user name `opgate-r-<name>`, not by an `owner_uid` key. The daemon has no owner-UID concept today, and a naming rule can be checked with one `user.LookupId`. If this is wrong, the cost is one validation function.
- Ruling: there is no per-remote pending limit in v1; the spec says "may". Per-UID connection limits already apply.
- Ruling: the relay writes the manifest into a fresh `os.MkdirTemp` directory (0700), opens the file read-only, then unlinks the file and removes the directory before sending the fd. `O_TMPFILE` isn't portable to every filesystem `/tmp` might be on.
- Ruling: `opgate status` from a remote caller reports that origin's window in the existing `Open`/`OpenSets` fields, so the client's status code needs no change.
- Ruling: the DenyKey of a remote row is prefixed `remote:<name>:`, so a deny on one machine doesn't cool down the same action on another.

## Review Focus

1. A remote request whose label is a relative path or empty: refused (`bad_request` / `no_manifest`) before any row is queued.
2. The same ref approved for `/x` locally and requested from `remote:a:/x`: a new row is queued, nothing is served, and the rows don't merge.
3. git-sign or request-unlock rows for the same action from local and from a remote: two rows, each showing its origin, and approving one doesn't answer the other.
4. The owner opens open access for this host only; a remote `item create` gets `locked`. Then a remote window opens and the write goes through while the local window's expiry is unchanged.
5. The SSH session closes while a per-use or git-sign row is pending: the relay closes the socket, and the row is withdrawn as it is for a local disconnect.

---

### Task 1: Darwin client build

**Files:**
- Create: `broker/internal/peer/ucred_linux.go`, `broker/internal/peer/ucred_other.go`
- Create: `broker/internal/client/verify_linux.go`, `broker/internal/client/verify_other.go`
- Create: `broker/internal/client/tty_linux.go`, `broker/internal/client/tty_darwin.go`
- Create: `broker/internal/opcli/trusted_linux.go`, or move `trusted.go` behind `//go:build linux` with a stub
- Create: `broker/cmd/opgate/server_linux.go`, `broker/cmd/opgate/server_other.go`
- Modify: `broker/internal/peer/peer.go:37-60`, `broker/internal/client/client.go:561-584`, `broker/internal/client/gitsign.go:127`, `broker/cmd/opgate/main.go:32`
- Modify: `tests/run.sh` (add the darwin build check)

**Interfaces:**
- Produces:
  - `peer.FromConn` is unchanged on Linux. On other OSes it returns an error, `peer credentials need linux`.
  - `client.verifyServer(c *net.UnixConn) error` is unchanged on Linux. On darwin it uses `unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)` and checks `Uid`.
  - `client.isTerminal(fd int) bool`: Linux uses `TCGETS`, darwin uses `TIOCGETA`.
  - In cmd/opgate, `serve`, `admin` and (Task 4) `relay` live in `server_linux.go`. On other OSes, `run` answers `opgate: <verb> runs only on linux` with exit 2.
  - `cmd/opgate/main.go` must not import `internal/daemon` from a file built on darwin.

- [ ] **Step 1:** Add a `tests/run.sh` step: `GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/opgate` and `GOOS=darwin GOARCH=amd64 ...`. Run it and see it fail with the errors in `peer.go:45` and `opcli/trusted.go:18`.
- [ ] **Step 2:** Split the files as listed, using `//go:build linux` and `//go:build !linux` (`darwin` where a darwin syscall is used).
- [ ] **Step 3:** The darwin builds succeed. The full Linux test suite passes unchanged.
- [ ] **Step 4:** Commit: `build: opgate client builds for darwin`.

### Task 2: Remote config and caller identity

**Files:**
- Modify: `broker/internal/config/config.go`
  - Add `Remote map[string]rawRemote \`toml:"remote"\`` to `rawConfig`.
  - Add `Remotes []Remote` to `Config`, sorted by name.
  - Validate the item `projects` entries.
- Modify: `broker/internal/audit/audit.go:46`: `Caller` gains `Remote string \`json:"remote,omitempty"\``.
- Modify: `broker/internal/daemon/daemon.go` (newBroker and reload): build `b.remotes map[int]config.Remote` and check the system users.
- Modify: `broker/internal/daemon/handler.go:171` (top of `Handle`): set `caller.Remote`. Also `loadManifest` (:54), for the label checks and the namespacing.
- Modify: `broker/internal/policy/policy.go:365-372` `projectListed`.
- Modify: `broker/examples/opgate.toml`, `broker/examples/items.toml`
- Test: `broker/internal/config/config_test.go`, `broker/internal/daemon/remote_test.go` (new), `broker/internal/policy/policy_test.go`

**Interfaces:**
- Produces:
  - `config.Remote{Name string; UID int; Label string}`. In TOML: `[remote.<name>] uid = <int>, label = "<text>"`. `label` is required and capped at 64 runes.
  - `func (b *broker) remoteFor(uid int) (config.Remote, bool)`, which needs b.mu or a snapshot, whichever matches how `b.cfg` is read in Handle.
  - `func validateRemoteUsers(rs []config.Remote, self int, lookup func(uid string) (*user.User, error)) error`. lookup is injectable for tests.
  - `func projectKey(caller audit.Caller, label string) (string, error)`. It returns the label for a local caller and `remote:<name>:<label>` for a remote one. Either way, it errors unless the label starts with `/`.
  - `policy.projectListed(item, root)`: `"*"` matches only when `root` starts with `/`. `remote:<n>:*` matches when `root` has the prefix `remote:<n>:`. Any other entry is an exact match.
  - Items validation: a `projects` entry must be `"*"`, an absolute path, `remote:<name>:*` or `remote:<name>:/<path>`. A `<name>` with no `[remote.<name>]` is refused when the daemon loads items, since items and config load separately.

- [ ] **Step 1: Failing tests:**
  - config: `TestRemoteParse` (two remotes, sorted); `TestRemoteRejects` (bad name `Mac_1`, duplicate UID, missing label, unknown key).
  - daemon:
    - `TestValidateRemoteUsers` refuses UID 0, the daemon's own UID, and a user named `alice` with a matching UID. It accepts `opgate-r-mac-dev`.
    - `TestRemoteProjectKey`: a remote caller with label `/Users/x/proj` gets `remote:mac-dev:/Users/x/proj`; label `proj` is refused.
    - `TestLocalRelativeLabelRefused`: an `rpc.Req` with `ProjectLabel: "proj"` from a local caller fails `bad_request`, and no pending row is added.
  - policy: `TestProjectListedRemote` covers the table `("*", "/a") true`, `("*", "remote:m:/a") false`, `("remote:m:*", "remote:m:/a") true`, `("remote:m:*", "remote:n:/a") false`, `("remote:m:/a", "remote:m:/a") true`.
  - Remote-caller fixture: the test process is the caller, so a test config maps `uid = os.Getuid()` to `mac-dev`. It injects the user lookup to return `opgate-r-mac-dev`, and the daemon's own UID through a test hook so the self check doesn't trip.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code. Set `caller.Remote` before anything logs or queues. Every `audit.Event` already carries `Caller`, so `Remote` reaches the audit log with no other change.
- [ ] **Step 4:** Tests pass. Run the whole suite.
- [ ] **Step 5:** Commit: `daemon: map remote callers by UID and namespace their projects`.

### Task 3: Origin on rows, scope refusals, notifications

**Files:**
- Modify: `broker/internal/store/store.go:82-98`: `Pending` gains `Origin string \`json:",omitempty"\``. `samePending` compares `Origin`.
- Modify: `broker/internal/daemon/web.go:182-189`: `rowIdentity` and `pendingIdentity` gain `Origin`.
- Modify: the row creation sites, which set `Origin: caller.Remote` and prefix `DenyKey`: `handler.go:327`, `unlockreq.go:54` and `gitsign.go:251`.
- Modify: `broker/internal/daemon/handler.go`. Refuse `vault-pass` from a remote caller, and any op that reaches an SSH group (from the `ssh.go` entry points reachable over the RPC socket, if any).
- Modify: `broker/internal/daemon/handler.go:~660` `notify`, which prefixes `from <label>: ` when `row.Origin != ""`.
- Test: `broker/internal/store/store_test.go`, `broker/internal/daemon/remote_test.go`

**Interfaces:**
- Consumes: `caller.Remote` and `remoteFor` from Task 2.
- Produces:
  - `store.Pending.Origin`, the remote name or `""`.
  - `func remoteDenyKey(origin, key string) string`, which returns `key` when origin is `""` and `"remote:"+origin+":"+key` otherwise.

- [ ] **Step 1: Failing tests:**
  - `TestSamePendingOrigin`: two git-sign rows with equal Action and Digest but different Origin don't merge.
  - `TestRemoteRowsSeparate` (Review Focus 2 and 3):
    - A local ref approval for `/x` doesn't serve `remote:mac-dev:/x`; a new row is queued with `Origin == "mac-dev"`.
    - A `request-unlock arm` from local and from the remote gives two rows.
    - Denying the remote row leaves the local action requestable.
  - `TestRemoteVaultPassRefused`: word `unsupported`, detail `not available to remote callers`.
  - `TestRemoteNotifyNamesOrigin`: the notify text has the prefix `from Mac (Xcode): ` (fake notifier).
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the whole suite.
- [ ] **Step 5:** Commit: `daemon: rows carry their origin; remote scope refusals`.

### Task 4: `opgate relay`

**Files:**
- Create: `broker/internal/relay/relay.go`, `broker/internal/relay/relay_test.go`
- Modify: `broker/cmd/opgate/server_linux.go` (`case "relay"`)
- Modify: `broker/internal/client/client.go`. Export the frame writer for Task 5, as `relay.WriteHeader`, so both sides share one implementation.

**Interfaces:**
- Produces:
  - `relay.WriteHeader(w io.Writer, manifest []byte, hasManifest bool) error`.
  - `relay.ReadHeader(r *bufio.Reader) (manifest []byte, hasManifest bool, err error)`, which enforces the version byte `0x01` and a manifest of at most `MaxManifest = 64 << 10` bytes.
  - `relay.Run(ctx context.Context, stdin io.Reader, stdout io.Writer, socket string, verify func(*net.UnixConn) error) error`.
  - `opgate relay` takes no arguments. It ignores `SSH_ORIGINAL_COMMAND`, uses the default socket path, and calls `client.verifyServer` (export it as `client.VerifyServer`, or move it to `peer`).
- Behaviour of `Run`:
  1. Read the header. For `M`, write the bytes to a 0600 file in a fresh 0700 `os.MkdirTemp` dir, reopen it `O_RDONLY`, unlink the file, and remove the dir.
  2. Dial the socket and verify the server.
  3. Send the fd, or nothing.
  4. Read one line of at most `rpc.MaxRequest` bytes and write it to the socket.
  5. Start a goroutine that reads stdin: EOF cancels by closing the socket, and any byte sets a protocol error and closes the socket.
  6. Copy one response line, of at most the client's `maxResponse`, to stdout, then exit.

- [ ] **Step 1: Failing tests:**
  - `TestHeaderRoundTrip`: N, and M with 10 bytes.
  - `TestHeaderLimits`: a bad version byte, a length of 64 KiB + 1, and a short body are each refused.
  - `TestRelayEndToEnd`: a fixture daemon with a manifest. The relay serves a `status` request, and with M, a `read` whose manifest arrives as a regular file owned by the test UID with mode 0600, which `manifest.LoadFD` accepts.
  - `TestRelayEOFCancels` (Review Focus 5): send a git-sign request, close stdin before approval, and the pending row is withdrawn.
  - `TestRelayExtraBytesRefused`.
  - `TestRelayIgnoresOriginalCommand`: with `SSH_ORIGINAL_COMMAND=rm -rf /`, the behaviour is unchanged.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the whole suite and the darwin builds.
- [ ] **Step 5:** Commit: `relay: carry one request from SSH to the local socket`.

### Task 5: Client SSH transport

**Files:**
- Modify: `broker/internal/client/client.go:490` (`call`): branch on `OPGATE_REMOTE`.
- Create: `broker/internal/client/remote.go`, `broker/internal/client/remote_test.go`

**Interfaces:**
- Consumes: `relay.WriteHeader` (Task 4).
- Produces:
  - `func sshArgs(alias string, env func(string) string, cacheDir string) ([]string, error)`. It returns the argv after `ssh`, following the Global Constraints. It errors on an alias that starts with `-` or contains whitespace.
  - `func (s *session) callRemote(alias string, line []byte, mf *os.File) (rpc.Resp, error)`. It reads the manifest bytes from `mf`, and refuses a manifest over 64 KiB before dialing. It starts `ssh` (looked up on PATH; `OPGATE_SSH` overrides it for tests), writes the header and the line, and keeps stdin open until the response line arrives. It then closes stdin and waits.
  - `verifyServer` doesn't run on this path.

- [ ] **Step 1: Failing tests:**
  - `TestSSHArgsDefaultShares`: the args contain `ControlMaster=auto`, `ControlPersist=10m`, `ControlPath=<cache>/opgate/ssh/%C`, `-T` and `BatchMode=yes`. The dir is created with mode 0700.
  - `TestSSHArgsShareOff`: `OPGATE_REMOTE_SHARE=0` gives `ControlMaster=no` and `ControlPath=none`.
  - `TestSSHArgsPersist`: `OPGATE_REMOTE_PERSIST=30m`.
  - `TestSSHAliasRejected`: `-oProxyCommand=x`.
  - `TestRemoteTransport`: `OPGATE_SSH` points at a test helper binary that runs `relay.Run` against a fixture daemon socket. `opgate status`, `read` with a manifest, and `git-sign` all work through it.
  - `TestTwoRequestsTwoRelays`: two concurrent calls get their own responses.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the whole suite and the darwin builds.
- [ ] **Step 5:** Commit: `client: OPGATE_REMOTE speaks to opgate over ssh`.

### Task 6: Open access per origin

**Files:**
- Modify: `broker/internal/grants/grants.go`
  - `Unlock` gains `RemoteOpen map[string]OpenSel`.
  - `State` gains `remote map[string]openWindow`.
  - Change `OpenFor`, `Lease`, `Lock` and `Snapshot`.
- Modify: `broker/internal/approve/payload.go:162-267`. `canonUnlock` gains `RemoteOpen map[string]canonOpen \`json:"remote_open"\``, with sets sorted.
- Modify: `broker/internal/policy/policy.go:84-89`. The `Grants` interface's `OpenFor` takes an origin, and so do its call sites (policy.go:173,182,252-258; identity.go:105,121,384; open.go:242,299).
- Modify: `broker/internal/daemon/open.go:208,318,354,367`, to use the caller origin's lease. Also `cancelOpenIfChanged`, which must also cancel remote windows' in-flight work.
- Modify: `broker/internal/daemon/handler.go:217-229` (status). For a remote caller, it reports that origin's window in `Open`/`OpenSets`.
- Modify: `broker/internal/daemon/web.go:344,537,556` (logUnlock: one event per remote window, with `Detail` `origin <name> sets …`).
- Modify: `broker/internal/web/server.go:1515-1530` (parse `remote_open: {<name>: {duration, sets}}`, unknown name refused), `:1635-1638` (summary line `Open access for <label> (…) for <dur>`).
- Modify: `broker/internal/daemon/notifications.go:22`.
- Test: `broker/internal/grants/grants_test.go`, `broker/internal/approve/payload_test.go`, `broker/internal/daemon/remote_test.go`

**Interfaces:**
- Produces:
  - `grants.OpenSel{Duration time.Duration; Sets []string}`.
  - `func (s *State) OpenFor(origin, set string) bool`, where `origin == ""` means this host.
  - `grants.Tier("open")` stays this host's lease target. `grants.OpenTier(origin string) Target` returns `Tier("open")` for `""` and `Tier("open:"+origin)` otherwise.
  - `Status.RemoteOpen map[string]OpenStatus{Until time.Time; Sets []string}`.
  - `Apply` validates every `RemoteOpen` entry like `Open` (`tiers["open"].Max`, only shared and project). It takes a `known func(string) bool` for remote names, or the daemon validates the names before `Apply`; match the existing pre-validation at web.go:344.

- [ ] **Step 1: Failing tests:**
  - grants:
    - `TestOpenPerOrigin`: open `""` with shared. Then `OpenFor("mac-dev","shared")` is false. Open `mac-dev` with project; `OpenFor("", "project")` is false and `OpenFor("mac-dev","project")` is true. The two have independent expiries.
    - `TestLockClearsRemoteOpen`.
  - payload: `TestCanonRemoteOpenSigned`. Two unlocks that differ only in `RemoteOpen` produce different canonical bytes.
  - daemon:
    - `TestRemoteOpenWrites` (Review Focus 4): with a local window only, a remote `item create` gets `locked`. After `f.approve(... {"remote_open": {"mac-dev": {...}}})`, it succeeds, and the local `Open` expiry is unchanged.
    - `TestRemoteStatusShowsOwnWindow`.
    - `TestRemoteOpenUnknownName`: the page refuses it.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the whole suite.
- [ ] **Step 5:** Commit: `grants: open access per origin`.

### Task 7: Page: origins, tabs, per-origin open access

**Files:**
- Modify: `broker/internal/web/server.go`:
  - `stateView` gains `Origins []originView{Name, Label}`.
  - `pendingView` gains `Origin string \`json:"origin,omitempty"\``.
  - `statusView` gains `RemoteOpen`.
  - The approved-refs grouping shows a remote project as `<label>: <path>`.
- Modify: `broker/internal/web/static/index.html`, which adds a `<nav id="tabs" hidden>` above `#pending`.
- Modify: `broker/internal/web/static/app.js`:
  - `sel.open` becomes per origin, `sel.open[""]` and `sel.open[name]`.
  - `renderPending` filters by the active tab.
  - `renderUnlock` shows the active origin's open row; arm, items and SSH groups render only on "This host".
  - `renderStatus` shows the active origin's window.
  - The request body builds `open` for `""` and `remote_open` for the rest.
  - The approve bar and summary list each row's origin.
- Modify: `broker/internal/web/static/app.css`, for tab styling and a marker on tabs with pending rows.
- Test: `broker/internal/web/server_test.go`, `broker/internal/daemon/remote_test.go`

**Interfaces:**
- Consumes: `Pending.Origin` (Task 3), `Status.RemoteOpen` and `remote_open` (Task 6), and `config.Remotes` (Task 2).
- Produces: in the page JSON, `origins`, `pending[].origin`, `status.remote_open`.
- UI copy, exactly:
  - The tab labels are `This host` and `<label>`, each followed by ` (<n>)` when n > 0.
  - Row origin line: `from <label> (remote)`.
  - Confirmation summary: `<row text> — from <label>`.
- The active tab is remembered in `localStorage` behind try/catch, and defaults to "This host". With `origins` empty, `#tabs` stays hidden and rendering is unchanged.

- [ ] **Step 1: Failing tests (Go):**
  - `TestStateOrigins`: `/api/state` lists the origins and the row origins.
  - `TestStateNoRemotesUnchanged`: no `origins` key, or an empty list.
  - `TestApprovedRemoteGrouping`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the server side and the page.
- [ ] **Step 4:** Tests pass. Then do a manual check with Playwright against a local test daemon page, if the harness allows, at 390px and desktop width: the tabs, a remote row on its tab, and a per-origin open row. Report screenshots in the task report.
- [ ] **Step 5:** Commit: `page: tabs per origin and per-origin open access`.

### Task 8: Docs, skill, deploy guide

**Files:**
- Modify: `README.md`, `docs/how-it-works.md` (a "Remote machines" section), and `docs/security-model.md` (a "Remote clients" section, with the points from the spec's threat-model section).
- Modify: `broker/skill/opgate.md`: on a remote machine, `OPGATE_REMOTE` is set, the commands are the same, and `vault-pass` is local-only.
- Modify: the deploy README (the `deploy` section that documents the forced-command user):
  - Setup steps for `opgate-r-<name>`: `useradd --system`, membership of `opgate-clients`, a root-owned `authorized_keys` with `restrict,command="/usr/local/libexec/opgate/opgate relay"`, and an sshd `Match User` block mirroring `deploy`'s, plus `MaxSessions`.
  - The `[remote.<name>]` entry.
  - The Mac steps: the darwin binary, a dedicated key, a `~/.ssh/config` entry with `HostKeyAlias`, `StrictHostKeyChecking yes` and `IdentitiesOnly yes`, `OPGATE_REMOTE`, and an optional `opgate-git-sign` symlink.
  - Revocation: remove the key, then `pkill -u opgate-r-<name>`.
- Modify: `broker/examples/opgate.toml` and `broker/examples/items.toml`, if Task 2 didn't already.
- Modify: `tests/opgate_deploy_test.sh`, if it asserts the documented steps or unit text.

- [ ] **Step 1:** Write the docs in the existing voice: plain, active and short. Use placeholders only.
- [ ] **Step 2:** Run the whole suite.
- [ ] **Step 3:** Commit: `docs: remote machines`.
