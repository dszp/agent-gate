# opgate Broker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build phase 1 of opgate: a Go secrets broker running as its own Unix user that serves approved 1Password refs, timed open access, sensitive items and SSH key groups to agents over a Unix socket, with every approval made by passkey on a page served from its own tailnet node.

**Architecture:** One static Go binary (`opgate`) with three roles: `opgate serve` (the daemon, runs as `opgate`), client subcommands (run by the owner's user, talk to `/run/opgate/opgate.sock`), and admin subcommands (run as root, talk to `/run/opgate/admin.sock`). The daemon is a set of small packages with pure decision logic (`grants`, `policy`) wired by `daemon`; I/O lives at the edges (`opcli`, `web`, `sshagent`, `notify`, `rpc`).

**Tech Stack:** Go 1.27 (`~/.local/opt/go/bin/go` for building only), `tailscale.com/tsnet`, `golang.org/x/crypto/ssh` + `ssh/agent`, `golang.org/x/sys/unix`, `github.com/BurntSushi/toml`. Everything else stdlib (WebAuthn verification is hand-written, ported from the test page).

**Spec:** `docs/superpowers/specs/2026-11-29-opgate-broker-design.md`. Read it first, including "Changes from the second review", which overrides earlier sections; this plan only records decisions the spec leaves to the builder.

## Global Constraints

- Module path `github.com/dszp/agent-gate/broker`, rooted at `broker/` in this repo. Build with `CGO_ENABLED=0`.
- This repo is PUBLIC. No hostnames, tailnet names, account names, vault names, item names or user names in code, tests, examples or docs. Use `example`, `<tailnet>`, `<owner>`.
- Installed paths: binary `/usr/local/libexec/opgate/opgate` (root 0755), client symlink `/usr/local/bin/opgate`, admin script `/usr/local/sbin/opgate-admin`, config `/etc/opgate/opgate.toml` and `/etc/opgate/items.toml` (root 0644), state `/var/lib/opgate` (opgate 0700), sockets `/run/opgate/` (0750 opgate:opgate-clients), client socket 0660 `opgate:opgate-clients`, admin socket 0600 root.
- Audit log `/var/log/opgate/audit.jsonl`: directory 0750 `opgate:opgate-clients`, file 0640. Never contains a secret value. `/var/lib/opgate` stays 0700.
- Two machine keys: `machine.key` (wraps the data key; removed when `require_prf` is flipped) and `machine-always.key` (permanent; seals only the Pushover token).
- Agent-controlled text limits: reason ≤ 300 chars (longer → `no_reason` with detail "reason too long"), escaped on the page. Global limits: ≤ 10 notifications per 10 minutes, ≤ 3 concurrent waiting clients (excess → `not_approved` immediately), deny cooldown `deny_cooldown` default 5m (config), per (project, ref).
- Relying-party ID = the full opgate hostname. `Origin` config is a list of `{origin, rp_id}` pairs (one entry in phase 1) so a Cloudflare Tunnel origin can be added later without a schema change.
- Sensitive item `mode`: `window` (default), `budget` (`uses = N`), `per-use`.
- Sealed secrets: AES-256-GCM, data key wrapped by machine key and by each PRF key; `require_prf` default `false`; flip refused until PRF succeeded on at least one iOS and one macOS assertion.
- Tier defaults/max: daily arm 10h/24h; open access 2h/12h; sensitive items per `items.toml`.
- Duration chips: 30m, 1h, 2h, 4h, 8h, 12h, 24h, filtered to `<= max`, default preselected, plus Custom.
- Challenges expire 2 minutes after issue and are deleted on first use. One-time grants expire 10 minutes after approval if unused.
- Wait cap: `wait_max` default 10m; `--wait` above it is clamped.
- Pushover coalescing: at most one notification per project per 60s, superseding.
- Client errors: one stderr line `opgate: <word>: <detail>` and these exit codes:
  `unsupported 64, no_reason 65, no_manifest 66, not_found 67, name_ref 68, locked 69, internal 70, unavailable 71, ambiguous 72, expired 75, not_approved 77, denied 78`.
- Client timeouts: connect 2s; request 30s; `--wait` requests 30s + wait.
- Reason env var `OPGATE_REASON`, `SESAM_REASON` accepted as fallback. Required for every project-gate and sensitive request.
- Manifest `.agents/vault.json` (sesam format). Project refs must be ID-only when `require_id_refs = true` (default).
- opgate never executes or reads anything under `/home` (`ProtectHome=true`); it calls `op` at the path in `opgate.toml` (`op_bin`, default `/usr/bin/op`), which must be root-owned (checked at startup; refuse to start otherwise).

## Review Focus

1. **opgate not running or socket missing** → every client command fails within 2s with `unavailable` (71), never hangs. Test in Task 10.
2. **A ref removed from the manifest after approval** → no longer served (served requires manifest entry AND approval AND tier). Test in Task 9.
3. **A request at or after the exact expiry instant** → refused `expired`; an expiry timer firing mid-request does not serve a half-locked state. Test in Task 6.
4. **The same challenge submitted twice (two devices, or a retry)** → exactly one succeeds; the second gets `reused`. Test in Task 11.
5. **opgate restart** → all unlocks gone, approvals/passkeys/pending kept, connected waiting clients get `unavailable`. Test in Task 15.

---

### Task 0: PRF probe on both devices (manual, before any sealing code)

**Files:**
- Create: `broker/tools/passkey-probe/server.mjs`, `broker/tools/passkey-probe/index.html` (from the earlier throwaway probe, generic names only)

- [ ] **Step 1:** Add PRF to the probe: on approve, request `extensions: { prf: { eval: { first: <32-byte salt from server> } } }`; send `getClientExtensionResults().prf?.results?.first` (base64url) to the server; server logs `prf: present|absent`, and whether two consecutive approvals with the same salt returned identical bytes (`prf_stable: true|false`). Never log the PRF value.
- [ ] **Step 2:** Run it behind `tailscale serve --bg --https=8792 http://127.0.0.1:8791`. Owner registers a passkey and approves twice from iPhone Safari, then twice from the Mac (Safari or Chrome with the 1Password extension).
- [ ] **Step 3: Passkey extraction check (owner present at the Mac).** Through the Mac `op` proxy, run `op item get <probe passkey item> --format json --reveal` and check whether any field contains private key material (look for `privateKey`, a PEM/JWK, or a field of type `PASSKEY` with key data). Record yes/no. If yes, the approval passkey moves per spec review item 8 before Task 11.
- [ ] **Step 4:** Record both results (PRF per platform: present/absent, stable; extraction: yes/no) in the spec under "Secrets at rest" and review item 8, then tear down (`tailscale serve --https=8792 off`). Owner deletes the probe passkey.
- [ ] **Step 5:** Commit probe + spec note: `git commit -m "broker: PRF probe and results"`

Result does not block later tasks; it decides whether Task 3's PRF path is exercised live.

### Task 1: Module scaffold and configuration

**Files:**
- Create: `broker/go.mod`, `broker/cmd/opgate/main.go`, `broker/internal/config/config.go`, `broker/internal/config/duration.go`, `broker/internal/config/config_test.go`, `broker/examples/opgate.toml`, `broker/examples/items.toml`
- Modify: `tests/run.sh` (also run `cd broker && go test ./...` when `go` is on PATH)

**Interfaces:**
- Produces:
  - `type Config struct { OpBin, Origin, TSHostname, TSStateDir, PushoverUser string; RequireIDRefs, RequirePRF bool; WaitMax time.Duration; Tiers map[string]Tier; Accounts []Account }`
  - `type Account struct { Name string; Sets map[string]string /* set -> sealed token name */ }`
  - `type Tier struct { Default, Max time.Duration }`
  - `type Item struct { Name, Kind, Label, Ref, Storage, Mode string; Uses int; Default, Max time.Duration; Projects []string }` (Kind ∈ `ssh-group|op-ref`; Mode ∈ `window|budget|per-use`, default `window`; `Uses` required iff `budget`)
  - `type Origin struct { Origin, RPID string }`; `Config.Origins []Origin` replaces a single origin
  - `type Preset struct { Name, Label string; Items []string }`
  - `type Items struct { Items map[string]Item; Presets map[string]Preset }`
  - `func Load(opgatePath, itemsPath string) (*Config, *Items, error)`
  - `func ParseDuration(s string) (time.Duration, error)` accepts `30m`, `4h`, `1d`, bare number = hours (matches agent-gate's `unlock`)
  - `func Chips(def, max time.Duration) []time.Duration` returns the Global Constraints chip list filtered to `<= max`, always including `def`
  - `main.go` dispatches on `os.Args[1]`: `serve`, client verbs, admin verbs; unknown → exit 64.

- [ ] **Step 1: Failing tests** in `config_test.go`:
  - `TestLoadExamples`: loads both example files; `cfg.Tiers["arm"] == Tier{10h, 24h}`, `cfg.Tiers["open"] == Tier{2h, 12h}`, `cfg.RequireIDRefs == true`, `cfg.RequirePRF == false`, `cfg.WaitMax == 10*time.Minute`.
  - `TestItemValidation`: item with `default > max` → error naming the item; unknown kind → error; unknown mode → error; `budget` without `uses` → error; preset naming a missing item → error; `op-ref` without `ref` → error.
  - `TestParseDuration`: `"5"`→5h, `"30m"`, `"1d"`→24h, `""`/`"-1h"`/`"abc"` → error.
  - `TestChips`: `Chips(4h, 12h)` == `[30m 1h 2h 4h 8h 12h]`; `Chips(90m, 4h)` == `[30m 1h 90m 2h 4h]`.
- [ ] **Step 2:** `cd broker && go test ./internal/config/` → FAIL (package missing).
- [ ] **Step 3:** Implement. Example files use only `example` names and the spec's `[item.*]`/`[preset.*]` shapes.
- [ ] **Step 4:** `go test ./internal/config/` → PASS; `go vet ./...` clean.
- [ ] **Step 5:** `git commit -m "broker: module scaffold and config"`

### Task 2: Audit log

**Files:** Create `broker/internal/audit/audit.go`, `broker/internal/audit/audit_test.go`

**Interfaces:**
- Produces: `type Event struct { Time time.Time; Type string; Tier, Item, Project, Ref, Account, Reason, Result, Word, Passkey, Detail string; Caller *Caller; Duration time.Duration }`, `type Caller struct { UID, PID int; Cwd, Cmdline string }`, `func Open(dir string, maxBytes int64, keep int) (*Log, error)`, `func (l *Log) Write(e Event) error`, `func (l *Log) Tail(n int) ([]Event, error)`.

- [ ] **Step 1: Failing tests:** `TestWriteAppendsJSONLine` (two writes → two lines, each valid JSON with `time` and `type`); `TestFileModes` (dir 0750, file 0640); `TestRotation` (maxBytes 200, keep 2 → after enough writes `audit.jsonl`, `audit.1.jsonl`, `audit.2.jsonl` exist, no `.3`); `TestTail` returns newest last; `TestConcurrentWrites` (50 goroutines, 50 complete lines).
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement with a mutex and `O_APPEND`; rotate by rename before the write that would cross `maxBytes`.
- [ ] **Step 4:** run → PASS.
- [ ] **Step 5:** `git commit -m "broker: audit log"`

### Task 3: Sealed storage

**Files:** Create `broker/internal/seal/seal.go`, `broker/internal/seal/seal_test.go`

**Interfaces:**
- Produces:
  - `type Store struct{...}`; `func Open(dir string) (*Store, error)` (dir `/var/lib/opgate/sealed`, creates `machine.key` 0600 if absent and `require_prf` not set)
  - `func (s *Store) Unlock(prf []byte /* nil = machine */, credID string) error` — unwraps the data key into memory
  - `func (s *Store) Lock()` — drops the data key (overwrite slice)
  - `func (s *Store) Put(name string, value []byte) error` (requires data key; used by root enrollment through daemon)
  - `func (s *Store) PutAlways(name string, value []byte) error` / `GetAlways(name string) ([]byte, error)` — sealed under `machine-always.key`, readable while locked (Pushover token only)
  - `func (s *Store) Get(name string) ([]byte, error)` (`ErrLocked` when no data key)
  - `func (s *Store) AddPRFWrap(credID string, prf []byte) error`
  - `func (s *Store) RequirePRF(evidence PRFEvidence) error` — refuses unless `evidence.IOS && evidence.MacOS`; then deletes machine wrap and `machine.key`
  - `type PRFEvidence struct { IOS, MacOS bool }`
  - KEK from PRF: `HKDF-SHA256(prf, salt=nil, info="opgate prf kek v1")`.

- [ ] **Step 1: Failing tests:** `TestPutGetRoundTripMachine`; `TestGetWhileLockedErrLocked`; `TestPRFWrapUnlocks` (unlock with PRF bytes after `AddPRFWrap` works; wrong PRF bytes → error, data key not loaded); `TestRequirePRFRefusedWithoutEvidence` (`{IOS:true}` → error, `machine.key` still exists); `TestRequirePRFRemovesMachine` (after success, `Unlock(nil)` fails and `machine.key` is gone, PRF unlock still works); `TestFilesAre0600`; `TestTamperedCiphertextFails`; `TestAlwaysReadableWhileLockedAndAfterRequirePRF`.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement: data key 32 random bytes; each wrap is `AES-GCM(kek, datakey)` stored as `wraps/<machine|cred-id>.bin`; values `values/<name>.bin`, name validated `^[a-z0-9][a-z0-9._-]{0,63}$`.
- [ ] **Step 4:** run → PASS.
- [ ] **Step 5:** `git commit -m "broker: sealed storage with machine and PRF wraps"`

### Task 4: Persistent state store

**Files:** Create `broker/internal/store/store.go`, `broker/internal/store/store_test.go`

**Interfaces:**
- Produces (all persisted as JSON in `/var/lib/opgate/state/`, atomic write via temp file + rename, mode 0600):
  - `type Approval struct { Project, Ref, Account string; ApprovedAt time.Time; Passkey string }`
  - `type Passkey struct { ID, Label, Authenticator string; PublicKeySPKI []byte; Alg int; Created, LastUsed time.Time; PRF map[string]bool /* platform -> succeeded */ }`
  - `type Pending struct { ID, Kind /* ref|action */, Project, Ref, Action, Reason string; Sensitive bool; First, Last time.Time; Count int; Waiting int; SecretHash []byte /* SHA-256 of the request secret */ }`
  - `func (s *Store) Deny(project, ref string, until time.Time) error`, `func (s *Store) DeniedUntil(project, ref string) time.Time`
  - `func (s *Store) Names() NameCache`, `func (s *Store) SetNames(NameCache) error`; `type NameCache struct { Vaults map[string]string /* id -> name */; Accounts map[string]opcli.TokenKey; Items map[string]string /* vault/item[/field] id path -> display */ }` persisted as `names.json`
  - `func Open(dir string) (*Store, error)`; methods `Approvals() []Approval`, `Approve(a Approval) error`, `Revoke(project, ref string) error`, `IsApproved(project, ref string) bool`, `Passkeys() []Passkey`, `AddPasskey(p Passkey) error`, `RemovePasskey(id string) error`, `RecordPRF(id, platform string, ok bool) error`, `Pending() []Pending`, `AddPending(p Pending) (Pending, error)` (dedupes by project+ref or action; increments `Count`, updates `Last`, keeps `ID`), `RemovePending(id string) error`, `PRFEvidence() seal.PRFEvidence` (true per platform if any passkey has `PRF[platform]`).

- [ ] **Step 1: Failing tests:** `TestApproveRevokePersists` (reopen sees state); `TestPendingDedup` (same project+ref twice → one entry, `Count==2`, same ID); `TestRecordPRFEvidence` (`ios` ok on one key, `macos` ok on another → `{true,true}`); `TestAtomicWriteSurvivesCrash` (leftover `*.tmp` ignored on open); `TestPendingIDsAreURLSafe` (`^[A-Za-z0-9_-]{16,}$`); `TestDenyCooldown`; `TestNamesCachePersists`.
- [ ] **Step 2:** run → FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: persistent state store"`

### Task 5: Refs, manifests and project identity

**Files:** Create `broker/internal/manifest/ref.go`, `broker/internal/manifest/manifest.go`, `broker/internal/manifest/manifest_test.go`

**Interfaces:**
- Produces:
  - `type Ref struct { Vault, Item, Section, Field string }`; `func ParseRef(s string) (Ref, error)` (`op://vault/item[/section]/field`, also `op://vault/item`; query strings rejected except none supported; `?attribute=otp` → error `unsupported`)
  - `func (r Ref) IsIDOnly() bool` — vault and item match `^[a-z0-9]{26}$`; field is a 26-char ID or one of `password, credential, username, notesPlain, private key, public key` (built-ins).
  - `func (r Ref) Covers(o Ref) bool` — item-level ref covers any field of that item.
  - `type Project struct { Root string; Refs []Ref }`
  - `func LoadFD(f *os.File, rootLabel string, callerUID int) (Project, error)` — daemon side: `fstat` the passed descriptor (regular file, owned by `callerUID`, not group/world-writable), read ≤ 64 KiB, parse; `rootLabel` is stored as `Project.Root` (a client-supplied label); errors map to `no_manifest`, `unsupported`.
  - `func Open(root string) (*os.File, string, error)` — client side: canonical root (`filepath.EvalSymlinks`), opens `<root>/.agents/vault.json` with `O_NOFOLLOW`.
  - `func FindRoot(cwd string) (string, error)` — nearest ancestor with `.agents/vault.json` (client side and vault-pass helper).

- [ ] **Step 1: Failing tests:** `TestParseRefForms` (4-part, 5-part, item-only); `TestRejectOTP`; `TestIsIDOnly` (names → false; `op://abcdefghijklmnopqrstuvwxyz/bcdefghijklmnopqrstuvwxyza/credential` → true); `TestCoversItemLevel`; `TestOpenRefusesSymlinkedManifest`; `TestLoadFDRejectsWritableByOthers` (0666 → error); `TestLoadFDRejectsNonRegular` (a pipe fd → error); `TestFindRootWalksUp`.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: refs, manifests, project identity"`

### Task 6: Grants (unlock state)

**Files:** Create `broker/internal/grants/grants.go`, `broker/internal/grants/grants_test.go`

**Interfaces:**
- Consumes: `config.Tier`, `config.Item`, `config.Preset`.
- Produces:
  - `type Clock interface { Now() time.Time }`
  - `type State struct{...}`; `func New(clock Clock, onChange func()) *State`
  - `type Unlock struct { Arm time.Duration; Open time.Duration; OpenSets []string /* shared|project */; Items map[string]time.Duration }`
  - `func (s *State) Apply(u Unlock, tiers map[string]config.Tier, items map[string]config.Item) error` — validates durations against max (error, nothing applied) and sets expiry `now+d`
  - `func (s *State) Armed() bool`, `func (s *State) OpenFor(set string) bool`, `func (s *State) ItemUnlocked(name string) bool`
  - `func (s *State) Lock(what string) /* "", "arm", "open", item name */`
  - `func (s *State) Snapshot() Status` (`type Status struct { Arm, Open time.Time; OpenSets []string; Items map[string]time.Time }`, zero time = locked)
  - One-time grants: `func (s *State) GrantOnce(key string)`, `func (s *State) UseOnce(key string) bool` (consumes; false after 10m or second use)
  - `func (s *State) NextExpiry() (time.Time, bool)` for the daemon's timer; `func (s *State) Sweep()` drops expired entries and calls `onChange` if anything changed.

- [ ] **Step 1: Failing tests** (fake clock): `TestApplyRejectsOverMax` (open 13h → error, state unchanged); `TestExpiryBoundary` (at `expiry` exactly → `Armed()==false`; one ns before → true); `TestItemsExpireIndependently`; `TestLockAll`; `TestOnceConsumed` (UseOnce true then false); `TestOnceExpires` (after 10m+1ns → false); `TestReapplyExtends` (re-arm replaces expiry).
- [ ] **Step 2:** FAIL. **Step 3:** implement; every query compares against `clock.Now()` so a late timer never serves an expired grant. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: unlock grants with expiry and one-time grants"`

### Task 7: 1Password CLI runner and vault map

**Files:** Create `broker/internal/opcli/opcli.go`, `broker/internal/opcli/vaults.go`, `broker/internal/opcli/opcli_test.go`, `broker/internal/opcli/testdata/fake-op` (shell script)

**Interfaces:**
- Produces:
  - `type Runner struct { Bin string; Timeout time.Duration }`
  - `func (r Runner) Run(ctx context.Context, token []byte, args []string, stdin []byte) ([]byte, error)` — token only in the child env as `OP_SERVICE_ACCOUNT_TOKEN`; env otherwise minimal (`PATH=/usr/bin:/bin`, `HOME=/var/lib/opgate/ophome`, `OP_CACHE=false`); stderr's first line returned in the error with anything matching `ops_[A-Za-z0-9_-]+` replaced by `[token]`.
  - `func (r Runner) Read(ctx, token, ref string) ([]byte, error)`
  - `type VaultMap struct{...}`; `func Discover(ctx, r Runner, tokens map[TokenKey][]byte) (*VaultMap, error)` using `op vault list --format json` per token
  - `type TokenKey struct { Account, Set string }`
  - `func (m *VaultMap) ByID(vaultID string) (TokenKey, bool)`; `func (m *VaultMap) ByName(name string) (TokenKey, error)` (`ErrAmbiguous`, `ErrNotFound`); `func (m *VaultMap) Name(vaultID string) string`
  - `func (r Runner) Describe(ctx, token, ref manifest.Ref) (vault, item, field string, err error)` — display names for the approval page via `op item get <item-id> --vault <vault-id> --format json`, labels only.
  - `func (r Runner) ToIDRef(ctx, token, nameRef string) (string, error)` — for `opgate ref-id`.

- [ ] **Step 1: Failing tests** with `fake-op` (records env and args to a file named in `FAKE_OP_LOG`, prints canned JSON from `FAKE_OP_DIR`): `TestTokenOnlyInEnv` (args never contain the token; env has it); `TestScrubTokenInError`; `TestDiscoverAndRoute` (two accounts × two sets; `ByID` routes; a name present in two accounts → `ErrAmbiguous`); `TestTimeout` (fake-op sleeps → context error within Timeout+1s); `TestToIDRef`.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: op runner and vault discovery"`

### Task 8: Peer credentials

**Files:** Create `broker/internal/peer/peer.go`, `broker/internal/peer/peer_test.go`

**Interfaces:**
- Produces: `func FromConn(c *net.UnixConn, cwdLabel string) (audit.Caller, error)` — UID/PID via `SO_PEERCRED` (`unix.GetsockoptUcred`), `/proc/<pid>/cmdline` (NUL → space, truncated to 512 bytes; `"?"` if unreadable), `Cwd = cwdLabel` (client-supplied; opgate cannot read another UID's cwd).
  - `func RecvFD(c *net.UnixConn) (*os.File, error)` / `func SendFD(c *net.UnixConn, f *os.File) error` — one descriptor via `SCM_RIGHTS`.

- [ ] **Step 1: Failing tests:** `TestFromConnSelf` — socketpair-backed `UnixConn`, UID == `os.Getuid()`, PID == `os.Getpid()`, Cwd == the label passed; `TestFDPassing` (send a temp file's fd, read its content on the other end).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: peer credentials"`

### Task 9: Policy

**Files:** Create `broker/internal/policy/policy.go`, `broker/internal/policy/policy_test.go`

**Interfaces:**
- Consumes: `grants.State`, `store.Store` (via a small interface `Approvals interface{ IsApproved(project, ref string) bool }`), `manifest.Project`, `opcli.VaultMap`, `config.Items`.
- Produces:
  - `type Request struct { Verb string /* read|inject|run|item.get|item.list|item.create|item.edit|item.delete|document.* |whoami */; Project *manifest.Project; Ref *manifest.Ref; Reason string; Once bool }`
  - `type Decision struct { Allow bool; Mode string /* project|open|sensitive|once */; Token opcli.TokenKey; Word, Detail string; Pend bool /* add to pending */ }`
  - `func Decide(req Request, g *grants.State, ap Approvals, vm *opcli.VaultMap, items config.Items, cfg *config.Config) Decision`
- Rules (in this order): reason over 300 chars → `no_reason`; (project, ref) in deny cooldown → `not_approved`, Pend false; no reason when a project or sensitive path is involved → `no_reason`; sensitive item ref (matches an `op-ref` item's `ref`) → allowed only if `Once` grant consumed or (item unlocked AND project in item's `projects` (or `*`) AND ref in manifest AND approved AND (mode `window`, or mode `budget` with uses left — each serve decrements; mode `per-use` is never allowed this way and always Pends as a one-time action)), else `locked`/`not_approved`+Pend; project request → ref in manifest (else `not_approved`, no Pend), ID-only when required (else `name_ref`), approved (else `not_approved` + Pend), armed (else `locked`), vault resolvable to a `shared` or `project` set token (else `not_found`), verb must be read-class (`read|inject|run`, else `unsupported`); no project → open access for the token's set (else `locked`), writes allowed.

- [ ] **Step 1: Failing tests** (table-driven, fake vault map): `TestProjectServedWhenApprovedAndArmed`; `TestRemovedFromManifestNotServed` (approved but no longer in manifest → `not_approved`, Pend false); `TestUnapprovedPends`; `TestNameRefRefused`; `TestNotArmedLocked`; `TestProjectCannotWrite`; `TestOpenAccessWrites` (no project, open for `shared` → allow `item.edit`); `TestOpenSetMismatch` (open for `project` only, ref in shared vault → `locked`); `TestSensitiveNeedsItemUnlock`; `TestSensitiveProjectNotListed` (`not_approved`); `TestSensitiveNeverViaOpen` (open access unlocked, sensitive vault ref, no project → `locked`); `TestOnceGrant`; `TestNoReason`; `TestReasonTooLong`; `TestDenyCooldownNoPend`; `TestBudgetDecrementsThenLocks`; `TestPerUseAlwaysPends`.
- [ ] **Step 2:** FAIL. **Step 3:** implement as a pure function. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: authorization policy"`

### Task 10: Socket protocol, server and client CLI

**Files:** Create `broker/internal/rpc/protocol.go`, `broker/internal/rpc/server.go`, `broker/internal/rpc/server_test.go`, `broker/internal/client/client.go`, `broker/internal/client/client_test.go`; Modify `broker/cmd/opgate/main.go`

**Interfaces:**
- Produces:
  - Wire format: one JSON request line, one JSON response line per connection; when a project is involved the client sends the manifest fd with the request (`peer.SendFD`). `type Req struct { Op string; Args []string; ProjectLabel, CwdLabel string; Reason string; Wait time.Duration; Once bool; RequestSecret string /* to redeem a one-time grant */; Env map[string]string; Stdin []byte }`; `type Resp struct { OK bool; Word, Detail string; Out []byte; Values map[string]string; Status *grants.Status; RequestID, RequestSecret string /* set when a request was queued */ }`.
  - The client stores `RequestID → RequestSecret` only in its own process (never on disk) and, with `--wait`, redeems on the same connection; without `--wait`, `opgate read --once --request <id>` must be run by the same process tree that holds the secret (passed via env var `OPGATE_REQUEST_SECRET` to its own child only).
  - `type Handler interface { Handle(ctx context.Context, c audit.Caller, r Req) Resp }`; `func Serve(ctx, l *net.UnixListener, h Handler) error` (per-connection goroutine, 64 KiB request cap, read deadline 5s).
  - Client verbs in `main.go`: `read <ref>`, `inject [-i f] [-o f]`, `run [--env-file f]... -- cmd`, `item ...`, `document ...`, `whoami`, `ref-id <ref>`, `status`, `lock [what]`, `check`, `vault-pass`. Flags: `--wait <dur>`, `--once`, `--account <name>`. Project root via `manifest.FindRoot(cwd)` (absent → no project). Reason from env.
  - `func ExitCode(word string) int` per the Global Constraints table.
  - `run`: client resolves via `Values`, sets env, `syscall.Exec`s the command; masking not implemented in phase 1 (spec leaves it optional).

- [ ] **Step 1: Failing tests:** `TestServerRoundTrip` (fake handler echoes caller UID); `TestOversizeRequestRejected`; `TestClientUnavailableFast` (socket path absent → exit 71 within 2.5s); `TestClientUnavailableWhenServerHangs` (listener accepts, never answers → 71 after timeout); `TestExitCodes` (every word in the table); `TestWaitTimeoutBudget` (`--wait 3s` → client deadline ≥ 33s); `TestRunSetsEnv` (exec a helper that prints an env var); `TestManifestFDSent` (server receives a readable fd for the manifest).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: socket protocol, server and client CLI"`

### Task 11: WebAuthn approvals

**Files:** Create `broker/internal/approve/payload.go`, `broker/internal/approve/webauthn.go`, `broker/internal/approve/approve_test.go`, `broker/internal/approve/softauth_test.go` (software authenticator, ported from the probe's self-test)

**Interfaces:**
- Produces:
  - `type Payload struct { Action string /* approve|unlock|revoke|deny|add-passkey|once|require-prf|install|config|admin */; Approvals []store.Approval; Unlock *grants.Unlock; Pending []string; Once []string; Install *Install; Config *ConfigChange; Admin string; Exp time.Time; Nonce []byte }`, `type Install struct { Commit, Subject, DiffStat, SHA256 string }` (all read/built by root), `type ConfigChange struct { File, Diff, NewSHA256 string }`
  - `func Canonical(p Payload) []byte` — deterministic JSON (sorted slices, fixed field order)
  - `type Challenges struct{...}`; `func (c *Challenges) Issue(p Payload) (challenge string)` (`SHA-256(Canonical(p))` base64url, stored with expiry 2m); `func (c *Challenges) Take(challenge string) (Payload, error)` (`ErrUnknown`, `ErrExpired`, `ErrReused`; deleted on first Take)
  - `type Verifier struct { RPID, Origin string }`
  - `func (v Verifier) VerifyRegistration(clientDataJSON, authData, spki []byte, alg int, wantChallenge string) (store.Passkey, error)` (type `webauthn.create`, origin exact, rpIdHash, UP+UV, AAGUID → authenticator label using the probe's table)
  - `func (v Verifier) VerifyAssertion(pk store.Passkey, clientDataJSON, authData, sig []byte) (challenge string, flags Flags, err error)` (type `webauthn.get`, origin exact, rpIdHash, UP+UV, signature over `authData || SHA-256(clientDataJSON)`; ES256 DER, Ed25519, RS256)
  - `func Platform(userAgent string) string` → `ios|macos|other`.

- [ ] **Step 1: Failing tests** using the software authenticator: `TestRegisterAndApprove`; `TestReusedChallenge` (second Take → `ErrReused`); `TestConcurrentTake` (two goroutines, exactly one success); `TestExpiredChallenge` (fake clock +2m+1ns); `TestTamperedSignature`; `TestWrongOriginPort` (`https://host:5678` vs configured `https://host` → error); `TestMissingUV`; `TestCanonicalStable` (same payload, shuffled slices → identical bytes); `TestPlatform` (iPhone UA → ios, Mac Safari UA → macos).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: webauthn challenges and verification"`

### Task 12: Approval web app

**Files:** Create `broker/internal/web/server.go`, `broker/internal/web/server_test.go`, `broker/internal/web/static/index.html`, `broker/internal/web/static/app.js`, `broker/internal/web/static/app.css`, `broker/internal/web/static/manifest.webmanifest`, `broker/internal/web/static/icon-192.png`, `broker/internal/web/static/icon-512.png`

**Interfaces:**
- Consumes: `approve.Challenges`, `approve.Verifier`, `store.Store`, `grants.State`, `audit.Log`, `config.Items`.
- Produces:
  - Every request passes `Deps.WhoIs func(remoteAddr string) (nodeID string, err error)` (tsnet `LocalClient.WhoIs` in production) against `Config.AllowedNodes []string`; failure → 403.
  - `func New(deps Deps) http.Handler`, `type Deps struct { ...; Apply func(approve.Payload, store.Passkey, prf []byte) error /* daemon executes */ }`
  - Routes: `GET /` and `GET /r/{id}` (page; `/r/` preselects that pending row), `GET /api/state` (status, pending with display names and reasons, approved refs, items with chips, passkeys with PRF evidence, last 50 audit events), `POST /api/begin` (body: the ticked selection → issues challenge, returns `{challenge, payload, summary[], allow[], prfSalt?}`), `POST /api/finish` (assertion → verify → `Take` → `Apply` with the stored payload only), `POST /api/lock` (no passkey), `POST /api/register/begin|finish` (first passkey needs `enrollCode`; later ones go through `begin` with action `add-passkey`).
  - Every response sets `Cache-Control: no-store`, `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. Requests with an `Origin` header not equal to the configured origin → 403.
  - Page: sections in the spec's order; duration chips from `config.Chips`; full agent reason (escaped, ≤ 300 chars) under each pending ref; sensitive pending rows first and visually distinct; every pending row pre-ticked and unlocks never pre-ticked (owner decision 2026-11-30, see spec); sticky-bar summary grouped by kind, sensitive first, shown before `navigator.credentials.get`; requests PRF only when the payload needs sealed data (arm, open, sensitive unlock); light/dark; works standalone.

- [ ] **Step 1: Failing tests** (`httptest` + software authenticator): `TestStateNoSecrets` (state JSON never contains a sealed value or token); `TestApplyUsesStoredPayload` (finish request carrying a different selection → applied payload is the issued one); `TestForeignOriginRejected`; `TestFirstPasskeyNeedsEnrollCode`; `TestLockNeedsNoPasskey`; `TestDenyAnswersWaiter` (pending with a waiter channel → deny closes it with `denied`); `TestSecurityHeaders`; `TestChipsInState` (item max 4h → no 8h chip); `TestNamesFromCacheWhileLocked` (pending ref shows cached names, or "name unresolved until armed"); `TestRTLinkTicksOnlyThatRow` (state for `/r/<id>` marks only that pending row selected and no unlock). `TestNodeAllowlist` (a `WhoIs` stub returning a node ID not in `allowed_nodes` → 403 on `/` and `/api/state`, audit `refused`).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5: Manual check** with `opgate serve --dev-listen 127.0.0.1:8791` behind a temporary `tailscale serve`: page renders on phone width and desktop, chips work, dark mode readable. Then remove the serve entry.
- [ ] **Step 6:** `git commit -m "broker: approval web app"`

### Task 13: SSH agent groups

**Files:** Create `broker/internal/sshagent/group.go`, `broker/internal/sshagent/group_test.go`

**Interfaces:**
- Consumes: `seal.Store` (key bytes under `ssh-<group>`), `grants.State`, `audit.Log`.
- Produces: `type Group struct{...}` implementing `golang.org/x/crypto/ssh/agent.ExtendedAgent`; `func NewGroup(name string, key func() (ssh.Signer, error), unlocked func() bool, log func(audit.Event)) *Group`; `List` returns no keys while locked; `Sign`/`SignWithFlags` refuse while locked; `Add`, `Remove`, `RemoveAll`, `Lock`, `Unlock`, `Signers`, `Extension` all return errors (keys never added or exported through the socket); `func Generate() (ed25519.PrivateKey, ssh.PublicKey)`; `func ParseImport(pem, passphrase []byte) (crypto.Signer, error)`.

- [ ] **Step 1: Failing tests** (real `agent.NewClient` over a socketpair): `TestLockedListsNothing`; `TestUnlockedSignsAndLogs` (signature verifies with the public key; one `ssh-sign` event with fingerprint); `TestCannotAddOrExport`; `TestRelockStopsSigning`; `TestImportEncryptedKey` (generated with a passphrase → parses).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: ssh agent groups"`

### Task 14: Pushover notifications

**Files:** Create `broker/internal/notify/pushover.go`, `broker/internal/notify/pushover_test.go`

**Interfaces:**
- Produces: `type Pushover struct { Endpoint string; Token func() ([]byte, error) /* seal.GetAlways */; User string; Clock grants.Clock }` with a global limit of 10 sends per rolling 10 minutes (excess dropped, counted, and summarized in the next allowed send); `func (p *Pushover) Pending(project, what, reason, url string, waiting bool) error` (priority 1 when `waiting`, else 0; coalesce per project 60s; `url_title` "Open opgate"); `func (p *Pushover) Expiring(label string, at time.Time, url string) error`. Token missing → no-op with an audit `notify-skipped` event (handled by caller).

- [ ] **Step 1: Failing tests** against an `httptest` server: `TestPendingPostsFields` (title has project; message has reason; url set); `TestCoalescePerProject` (two calls within 60s → one POST; another project → second POST; after 60s → POST); `TestWaitingHighPriority`; `TestNoTokenNoop`; `TestGlobalRateLimit` (15 projects in 1 minute → 10 POSTs, the 11th allowed send says "+5 more").
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "broker: pushover notifications"`

### Task 15: Daemon wiring

**Files:** Create `broker/internal/daemon/daemon.go`, `broker/internal/daemon/handler.go`, `broker/internal/daemon/admin.go`, `broker/internal/daemon/daemon_test.go`; Modify `broker/cmd/opgate/main.go`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `func Run(ctx context.Context, cfgPath, itemsPath, stateDir, runDir string, listen Listener) error`; `type Listener interface { Listen() (net.Listener, error) }` with `TSNet{Hostname, StateDir}` (production) and `Local{Addr}` (`--dev-listen`, tests).
  - Client handler: peer → manifest load → `policy.Decide` → on `Pend`: `store.AddPending` + notify; on `Wait`: hold up to `min(Wait, WaitMax)` on a per-pending channel closed by approve/deny; on allow: unlock sealed token (data key must be loaded by the arm/open/sensitive unlock), run `op`, audit `served`.
  - Admin socket `/run/opgate/admin.sock` (0600 root; peer UID must be 0): ops `enroll-token <account> <set>` (stdin), `enroll-pushover` (stdin, sealed with `PutAlways`), `ssh-import <group>` (stdin PEM + passphrase line), `ssh-new <group>` (prints public key), `enroll-code` (prints a 10-minute one-time code; refused while any passkey exists unless an `admin:enroll-code` one-time grant is present), `request <payload-json>` (queues an admin one-time action — install, config, enroll — and returns its ID for the page), `consume <grant-key>` (atomically consumes a one-time grant, e.g. `install:<commit>:<sha256>`, `config:<file>:<sha256>`), `status` (no grant needed). Every op except `status` requires a consumed grant once any passkey is registered.
  - Wait limits: at most 3 concurrent waiting clients; deny sets the cooldown via `store.Deny`.
  - Names cache: refresh `store.SetNames` on every arm/open after vault discovery.
  - Startup: refuse if `op_bin` not root-owned or group/world-writable; create `/run/opgate` sockets with the modes in Global Constraints; build vault map lazily on first unlock (needs tokens); SIGHUP reloads config (removed items are locked; audit `config-reload`); expiry timer from `grants.NextExpiry` triggers `Sweep` + `seal.Lock` when no tier needs tokens; SIGTERM closes waiting clients with `unavailable`.
  - Arm/open/sensitive unlock with PRF: `seal.Unlock(prf, credID)` when PRF present, else machine; `store.RecordPRF(cred, platform, ok)`.

- [ ] **Step 1: Failing tests** (Local listener, temp dirs, fake-op, software authenticator): `TestEndToEndProjectFlow` (agent read → `not_approved` + pending; page approves + arms → read returns value; audit has `refused`, `approve`, `unlock`, `served`); `TestWaitApproved` (client `--wait 5s` returns value after approval at t+1s); `TestWaitDenied` (`denied`); `TestRestartForgetsUnlocks` (restart → `locked`; approvals and pending survive); `TestShutdownAnswersWaiters` (`unavailable`); `TestSighupRemovesItem`; `TestAdminRequiresRoot` (skip unless root; otherwise peer UID ≠ 0 → refused); `TestRefusesNonRootOpBin`; `TestOnceRedeemNeedsSecret` (a second client without the request secret cannot redeem; the original can); `TestFourthWaiterRefused`; `TestAdminOpNeedsGrantOncePasskeyExists`.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS; `go test -race ./...` clean.
- [ ] **Step 5:** `git commit -m "broker: daemon wiring, admin socket, reload"`

### Task 16: Install, admin path and system units

**Files:** Create `broker/deploy/install.sh`, `broker/deploy/opgate.service`, `broker/deploy/opgate-admin`, `broker/deploy/sudoers.d-opgate`, `broker/deploy/opgate-vault-pass`, `broker/deploy/README.md`; Create `tests/opgate_deploy_test.sh`

**Interfaces:**
- `install.sh` (run as root, idempotent, prints every change before making it and asks once): creates users `opgate` (system, nologin, home `/var/lib/opgate`) and `deploy` (system, no password, shell `/bin/sh` for the forced command only), group `opgate-clients` with the owner (`--owner <user>`), directories and modes per Global Constraints, installs the unit with the spec's sandboxing (drops `MemoryDenyWriteExecute` if `op` fails under it, noting it in `deploy/README.md`), `opgate-admin` (root 0755), `/etc/sudoers.d/opgate` (`deploy ALL=(root) NOPASSWD: /usr/local/sbin/opgate-admin`), validated with `visudo -cf`; does not install the binary (that is `opgate-admin install`).
- `opgate-admin` (bash, `set -euo pipefail`): subcommands `install <commit>`, `config <opgate|items>` (new file on stdin), `restart`, `reload`, `status`, `enroll-code`, `enroll-token <account> <set>`, `enroll-pushover`, `ssh-import <group>` (key on stdin, passphrase from the terminal with `read -s`), `ssh-new <group>`. `install <commit>`: validates `^[0-9a-f]{40}$`; `git -C /var/lib/opgate-build/agent-gate fetch <source> <commit>` (source = the owner's working copy path from `/etc/opgate/opgate.toml` `build_source`, read by root); reads subject and `git diff --stat <installed>..<commit>` from root's clone; builds with `/usr/local/go/bin/go build -trimpath` as root with `GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org` and a root-owned `GOMODCACHE`; if the daemon is running, submits an admin `request` (commit, subject, diff stat, SHA-256) and polls `consume install:<commit>:<sha256>` until approved or 10 minutes; if not running (bootstrap), prints the same facts and requires `yes` typed on the terminal; installs root's own build via `.new` + atomic rename; restarts. `config`: stages stdin in `/var/lib/opgate-build/staged/`, submits a `config` request with the unified diff, writes and reloads only after `consume`.
- `deploy`'s `authorized_keys`: `restrict,command="sudo /usr/local/sbin/opgate-admin $SSH_ORIGINAL_COMMAND"` is NOT used (injection risk); instead `command="/usr/local/sbin/opgate-admin --ssh"` which parses `SSH_ORIGINAL_COMMAND` itself against the subcommand allowlist and re-execs via `sudo`. Artifacts for `install` arrive on stdin of `opgate-admin --ssh install` (no path from the remote side).
- `opgate-vault-pass`: `exec /usr/local/bin/opgate vault-pass` with `OPGATE_REASON="ansible vault password"`.

- [ ] **Step 1: Failing tests** in `tests/opgate_deploy_test.sh` (bash, run unprivileged against a temp root via `OPGATE_ROOT` prefix variable that `install.sh` and `opgate-admin` honor in test mode only): `install.sh --dry-run` lists users, groups, dirs (incl. `/var/log/opgate`, `/var/lib/opgate-build`), unit, sudoers; `opgate-admin --ssh` with `SSH_ORIGINAL_COMMAND='install; rm -rf /'` → refused; `install abc` (not a 40-hex commit) → refused; `SSH_ORIGINAL_COMMAND='status'` → allowed; `install <commit>` when the fake `consume` refuses → nothing installed; `ssh-import vultr /etc/shadow` → refused (no path argument accepted).
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** PASS (`bash tests/run.sh`).
- [ ] **Step 5:** `git commit -m "broker: install script, admin path, units"`

### Task 17: agent-gate integration and docs

**Files:** Modify `bin/1p`, `docs/security-model.md`, `README.md`, `install.sh`; Create `broker/skill/opgate.md` (agent-facing instructions: reasons, ID refs, when to `--wait`, exit words); Modify `tests/1p_test.sh`

**Interfaces:**
- `bin/1p`: when `/run/opgate/opgate.sock` exists, every allowed verb execs `opgate <verb> ...` unchanged; `unlock`/`enroll` print "use the opgate page / opgate-admin"; `internal-token` prints `opgate read` guidance and exits 2. Without the socket, current behaviour is unchanged (both run side by side until migration is verified).
- `docs/security-model.md`: new section "opgate: a hard boundary for 1Password and SSH" stating what it protects, the sudo prerequisite, the known exceptions class (owner's own forwarded agents), and that the project gate trusts the caller's project claim.

- [ ] **Step 1: Failing tests** in `tests/1p_test.sh`: with a fake socket file and a fake `opgate` on PATH, `1p read op://x/y/z` execs `opgate read op://x/y/z`; `1p internal-token p` exits 2; without the socket the existing tests still pass.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** `bash tests/run.sh` PASS.
- [ ] **Step 5:** `git commit -m "agent-gate: route 1p through opgate when present; docs"`

### Task 18: Bootstrap and live verification (with the owner)

Not code; a checklist run together with the owner. Each step names who acts.

- [ ] Owner: create the Pushover application for opgate; create the project and sensitive vaults and their service accounts; move tailnet/1Password/DNS admin credentials into the sensitive vault.
- [ ] Owner as root, before anything else: set `dev.tty.legacy_tiocsti = 0` persistently in `/etc/sysctl.d/` (owner-approved system change). From here on, do every root step from the VM console or root SSH from the Mac with a key that is not forwarded into the host; never via `sudo` from the owner's shell, and never in a root shell kept in the owner's tmux or editor terminal (`docs/security-model.md`, The root prerequisite).
- [ ] Owner as root: clone the repo to a root-owned checkout and check out the reviewed commit; read `install.sh`; run `<checkout>/broker/deploy/install.sh --owner <user> --dry-run`, then without `--dry-run`, from that root-owned checkout. Add the admin public key (from the Mac's 1Password) to `deploy`'s `authorized_keys` with the forced-command options in `broker/deploy/README.md`.
- [ ] Owner as root: install the pinned Go toolchain to `/usr/local/go` (root-owned) and seed `/var/lib/opgate-build/modcache`; set 1Password's SSH agent to ask on every use for the admin key.
- [ ] Owner as root: bootstrap with `opgate-admin install <commit>` on the root terminal; read the subject, diff stat and SHA-256 root prints, and type `yes`. `deploy` cannot bootstrap: it is refused while the daemon is down.
- [ ] Owner as root, before the first start: put the approval devices' stable node IDs (`tailscale status --json`, `ID`) in `allowed_nodes` and the node's HTTPS name in `[[origin]]` in `/etc/opgate/opgate.toml`. Then start opgate, authorize the tsnet node (login URL in `journalctl -u opgate`), tag it `tag:opgate`, and update the tailnet policy so only the chosen approval devices reach `tag:opgate:443`.
- [ ] Owner as root: `opgate-admin enroll-code`, register the passkey from the phone, add the Mac via the page; save the page to the home screen.
- [ ] Owner as root: `opgate-admin enroll-token` for each (account, set), approving each on the page; `enroll-pushover`; `ssh-import <group>` with the existing agent key on stdin (`ssh-import` takes no path argument; it reads the key from stdin and the passphrase from the terminal), then delete that key file. Check `opgate-admin status` shows no `pending` entries.
- [ ] Measure and record: `op` latency per call with a service-account token, unlock time with every token enrolled, a 12-ref `opgate run`, and `op item get --format json` with and without `--reveal` (the serving read passes `--reveal`).
- [ ] Together: arm from phone; agent `opgate read` an approved ID ref in a test project; approve a pending ref from a Pushover link; unlock an SSH group and `ssh` to one host through `IdentityAgent /run/opgate/ssh-<group>.sock`; deny a waiting request; lock all; confirm each in the audit log.
- [ ] Agent: second build through the full path, `ssh deploy@localhost install <commit>` (one-time install approval on the page showing commit, subject, diff stat and SHA-256 as root read them) to prove the post-bootstrap install flow.
- [ ] Together: `opgate-admin config items` with a small change; approve the diff on the page; confirm reload.
- [ ] Update the spec's open items with what was learned (PRF results, sandbox options dropped) and commit.

---

## Rulings made during execution (supersede the task text above)

- **One-time grants (K):** redeemed only on the held-open `--wait` connection. `--once` implies a wait (`rpc.WaitServerMax` = -1, resolved by the server to `wait_max`). No request secret ever leaves the daemon↔client connection; `--request` / `OPGATE_REQUEST_SECRET` do not exist. With `--wait` the daemon sends exactly one final response.
- **Handler contract:** `Handle(ctx, caller, req, manifest *os.File) (rpc.Resp, func(delivered bool))`; the commit callback reports whether the response write succeeded, so a one-time grant can be released when delivery fails. `rpc.Serve(ctx, l, h, rpc.Limits{WaitMax, MaxConns, MaxPerUID})`.
- **Policy API:** `policy.Request{..., OnceAvailable}`; `policy.Decision{..., NeedsOnce, Key, DenyKey}`. The daemon redeems a one-time grant only when `NeedsOnce` is true. Approvals key on `Decision.Key` (`manifest.Ref.String()`); deny cooldowns on `Decision.DenyKey` (`<vaultID>/<itemID>`). `Vaults.ByName(name, account) (vaultID, opcli.TokenKey, error)` — the daemon adapts `opcli.VaultMap`.
- **Sensitive items:** classified by resolved (vault ID, item ID); `op-ref` item refs must be ID-only and unique per (vault, item) (config load fails otherwise). The daemon refuses to start if an `op-ref` item's vault is not in the `sensitive` set.
- **Approvals (approve package):** `Challenges.Issue(p) (challenge, stored Payload, error)` generates the nonce and clamps expiry; `NewVerifier(rpID, origin)`; registration uses `IssueRegistration`/`TakeRegistration`, and a new passkey must be authorized by an existing passkey's assertion over an `add-passkey` payload carrying `NewPasskey{ID, SPKISHA256}`, or (first passkey only) the root-printed enrolment code. Verify the assertion before `Take`.
- **Project identity:** stays the client-supplied root label (same-UID agents can open any manifest; the spec lists project identity as a claim).
- **Race detector:** unavailable on the build host (no cgo); concurrency tests run without `-race`.
