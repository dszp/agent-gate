# opgate GitHub App tokens Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** opgate mints narrow, one-hour GitHub App installation tokens for
approved projects and per-change requests, serves them to git (credential
helper) and `gh`, and revokes them on lock, window end, clean stop and after
a crash.

**Architecture:** New packages mirror the Cloudflare minter: `ghapi` (JWT +
REST client + fake), `ghscope` (scope parsing and permission classes),
`ghbox` (write-only revocation records), `ghmint` (manager: key holds,
daily and change tokens, reconcile, lock, cleanup). The daemon, store,
config, approval payload, web page and client gain GitHub branches beside
the Cloudflare ones. Nothing is shared by generalizing Cloudflare code;
patterns are copied, so the Cloudflare paths stay untouched.

**Tech Stack:** Go 1.27, stdlib crypto only (`crypto/rsa`, `crypto/ecdh`,
`crypto/hkdf`, `crypto/aes`/`cipher`); existing `BurntSushi/toml`. Web page
is the existing `internal/web/static/app.js` + `index.html`.

**Spec:** `docs/superpowers/specs/2026-12-29-opgate-github-app-tokens-design.md`
(read it first; its terms are used here without redefinition). The sibling
design `2026-12-08-opgate-cloudflare-tokens-design.md` describes the code
this plan copies.

## Global Constraints

- Public repository: placeholders only in code, tests, docs and commits
  (`<account-login>`, `example-org`, `12345678`). No real account, org,
  client, app or installation names or IDs.
- No new Go module dependencies. `CGO_ENABLED=0`. Client code
  (`internal/client`, `peer`, `relay`, `cmd`) must still build and vet for
  darwin arm64/amd64.
- `tests/run.sh` passes after every task (all Go packages, vet, gofmt,
  darwin builds, shell suites).
- New fields in `approve.Payload` canonical form use `omitempty`, so every
  existing signed payload stays byte-identical. A test asserts this.
- Never log, audit, print or persist a token value or private key, except
  the `ghbox`-encrypted revocation record. Tests grep audit output and
  state files for a known fake token string and must find none.
- Cloudflare behaviour is unchanged: every existing test passes untouched.
- Failure words reuse existing exit codes: `scope_changed` 79,
  `scope_denied` 80, `scope_unsupported` 81, `mint_failed` 82; `locked`,
  `not_approved`, `no_reason`, `unavailable` as today.
- Reserved item name `gh` added beside `arm, open, all, cf`.
- JWT: RS256, `iss` = client ID, `iat` = now − 60 s, `exp` = now + 9 min.
- Token cache reuse threshold 10 min; replacement grace 15 min; change
  window `default = "2h"`, `max = "12h"`; ≤ 500 repositories per scope.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A token served after its lock.** `lock gh` racing an in-flight mint
   must not leave a token served or unrevoked. Expect: the mint result is
   revoked and the caller gets `locked`. (Task 6 test
   `TestLockDuringMintRevokesResult`.)
2. **Helper on a repository the scope doesn't cover.** `git push` to
   `other/repo` from inside a project approved for `owner/repo` must get
   no token, not the project's token. (Task 9 test
   `TestCredentialOtherRepoRefused`.)
3. **Crash, then a long-sealed host.** Revocation records written while
   the seal was closed must decrypt and revoke at the next open, and
   records whose `expires_at` passed are dropped without a call. (Task 6
   test `TestSealOpenedRevokesUnexpired`.)
4. **Owner case and repo case.** GitHub logins and repo names are
   case-insensitive; `Owner/Repo` in a remote must match `owner/repo` in
   a scope, and must not let `owner` match a different minter's account.
   (Task 2 test `TestRepoMatchCaseInsensitive`, Task 9.)
5. **PEM enrolment input.** A PEM key has newlines, unlike Cloudflare
   tokens; enrolment must accept PKCS#1 and PKCS#8 RSA keys, reject
   anything else, and never echo the input. (Task 7 test
   `TestEnrollGHMinterPEM`.)

---

### Task 1: `ghapi` client, JWT and fake

**Files:**
- Create: `broker/internal/ghapi/ghapi.go`, `broker/internal/ghapi/jwt.go`,
  `broker/internal/ghapi/errors.go`
- Create: `broker/internal/ghapi/ghfake/ghfake.go`
- Test: `broker/internal/ghapi/ghapi_test.go`, `jwt_test.go`

**Interfaces:**
- Produces:
  - `func ParseKey(pem []byte) (*rsa.PrivateKey, error)` — PKCS#1
    (`RSA PRIVATE KEY`) or PKCS#8 RSA; ≥ 2048 bits; anything else errors.
  - `func SignJWT(key *rsa.PrivateKey, clientID string, now time.Time) (string, error)`
  - `type Minter struct { ClientID string; InstallationID int64; Key *rsa.PrivateKey }`
    with a `Format`/`GoString` that never prints the key (copy
    `cfapi.Minter`'s view pattern).
  - `type Installation struct { ID int64; Account, AccountType string; Permissions map[string]string; RepositorySelection string; Suspended bool }`
  - `type TokenSpec struct { Repositories []string; Permissions map[string]string }`
  - `type Token struct { Value string; ExpiresAt time.Time; Permissions map[string]string; Repositories []string }`
  - `type Client interface { Installation(ctx context.Context, m Minter) (Installation, error); CreateToken(ctx context.Context, m Minter, spec TokenSpec) (Token, error); Revoke(ctx context.Context, token string) error }`
  - `func NewHTTP(baseURL string, hc *http.Client) *HTTP` (`DefaultBaseURL = "https://api.github.com"`); headers `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`.
  - `type APIError struct { Status int; Message string }`; 401/403/404/422 kept distinct for `ghmint` mapping.
  - `ghfake.New(t) *Server`, `URL()`, `AddApp(clientID string, pub *rsa.PublicKey, inst Installation) `, `Live() []string` (unrevoked token values), `FailNext(status int)`, `SetNow(time.Time)`, `Calls() []string`.

- [ ] **Step 1: Write failing tests**
  - `TestSignJWTClaims`: decode header/payload; `alg=RS256`, `iss=clientID`, `iat=now-60`, `exp=now+540`; signature verifies with the public key.
  - `TestParseKeyFormats`: PKCS#1 and PKCS#8 2048-bit keys parse; 1024-bit, EC, garbage and empty refuse.
  - `TestCreateTokenNarrows`: against `ghfake`, spec `{Repositories:["repo-a"], Permissions:{"contents":"write"}}` returns a token whose `Repositories` = `["repo-a"]`, `ExpiresAt` = fake now + 1 h; request body carries `repositories` and `permissions` exactly.
  - `TestCreateTokenBeyondInstallation`: permission not granted → `*APIError{Status:422}`.
  - `TestRevokeUsesToken`: `Revoke(tok)` sends `DELETE /installation/token` with `Authorization: Bearer <tok>`; the fake's `Live()` no longer lists it.
  - `TestMinterNeverPrintsKey`: `fmt.Sprintf("%v %+v %#v", m, m, m)` contains no PEM/modulus text.
- [ ] **Step 2: Run, expect FAIL** — `cd broker && go test ./internal/ghapi/...` (package missing).
- [ ] **Step 3: Implement** the types above. The fake verifies the JWT (signature, `iss`, `exp` ≤ 10 min), enforces the installation bound (permissions ⊆ granted, repositories ⊆ selection when `selected`), issues `ghs_fake_<n>` values, and implements revoke.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(ghapi): GitHub App JWT, installation token client and fake`.

### Task 2: `ghscope` — scope, permission classes, digests

**Files:**
- Create: `broker/internal/ghscope/scope.go`, `classes.go`
- Test: `broker/internal/ghscope/scope_test.go`, `classes_test.go`

**Interfaces:**
- Produces:
  - `type Scope struct { Minter string; Repositories []string; Permissions map[string]string }`
  - `func Parse(raw []byte) (Scope, error)` — JSON keys `minter`, `repositories`, `permissions`; unknown keys refused.
  - `type Class int` with `Never`, `ChangeOnly`, `Project`, `Unknown`; `func ClassOf(perm string) Class`.
  - `func (s Scope) ForProject() error` / `func (s Scope) ForChange() error` — return `*Error{Word, Detail}` (copy `cfscope.Error`).
  - `func (s Scope) Canonical() []byte`, `Digest() string`, `func ChangeDigest(canonical []byte, minter string, window time.Duration) string`.
  - `func (s Scope) Covers(repo string) bool` — case-insensitive.
  - `func (s Scope) Spec() ghapi.TokenSpec` — adds `metadata: read`.
  - `func Lines(s Scope) []Line` + `Summary(lines) string` (≤ 300 bytes) for page and audit, with `Line{Text string; Mark string}` marks `per-change` and `many-repos` (>10).

Class lists (compiled; the builder confirms names against GitHub's
current permission reference and records any change in the commit):
- Never: `administration`, `secrets` (any level), `members`, every
  organization-level permission. Organization-level membership is a
  compiled set, not a prefix test.
- ChangeOnly: `workflows`, `environments`, `actions` (write).
  `actions: read` is Project.
- Project: `contents`, `pull_requests`, `issues`, `checks`, `statuses`,
  `deployments`, `metadata` (read only).
- Everything else: `Unknown` → refused.

- [ ] **Step 1: Write failing tests**
  - `TestParseValid` / `TestParseRejects`: empty repos, 501 repos, repo `../x`, repo with `/`, level `admin`, `workflows: read`, unknown key, duplicate repo (case-folded).
  - `TestClasses`: table over every name above plus `repository_hooks`, `pages`, `dependabot_secrets`, `codespaces_secrets`, `team_discussions` → `Unknown` or `Never` as listed.
  - `TestForProjectRefusesChangeOnly`: `workflows: write` → `scope_denied` naming `workflows`; same scope passes `ForChange`.
  - `TestNeverRefusedEverywhere`: `administration` fails both.
  - `TestDigestStable`: order and case of repos and permission keys don't change `Digest`; a level change does.
  - `TestRepoMatchCaseInsensitive`: `Covers("Repo-A")` true for `repo-a`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Repo names match `^[A-Za-z0-9._-]{1,100}$`, not `.`/`..`; canonical form lower-cases repos, sorts both.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(ghscope): GitHub scope parsing and permission classes`.

### Task 3: `ghbox` — write-only revocation records

**Files:**
- Create: `broker/internal/ghbox/box.go`
- Test: `broker/internal/ghbox/box_test.go`

**Interfaces:**
- Produces:
  - `func NewKey() (priv, pub []byte, err error)` — X25519.
  - `func Seal(pub []byte, plaintext []byte) ([]byte, error)` — ephemeral X25519, HKDF-SHA256 (info `"opgate gh revoke v1"`, salt = ephemeral pub ‖ recipient pub), AES-256-GCM; output `version(1) ‖ ephPub(32) ‖ nonce(12) ‖ ct`.
  - `func Open(priv []byte, box []byte) ([]byte, error)`.

- [ ] **Step 1: Write failing tests** `TestRoundTrip`, `TestWrongKeyFails`, `TestTamperFails` (flip each region), `TestTwoSealsDiffer`, `TestBadVersion`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `crypto/ecdh`, `crypto/hkdf`, `crypto/cipher`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(ghbox): write-only sealed revocation records`.

**Ruling (plan):** the spec says the public key is "in plain config". The
plan stores it with `seal.PutAlways("gh-revoke-pub")` and the private key
with `seal.Put("gh-revoke-key")`, both created on first GitHub minter
enrolment — same property (writable while locked, readable only unsealed),
no extra file for the owner to manage.

### Task 4: Config and store

**Files:**
- Create: `broker/internal/config/github.go`, `broker/internal/store/github.go`
- Modify: `broker/internal/config/config.go` (raw tag `github`, load call, reserved name `gh`), `broker/internal/store/store.go` (`Pending` fields `GHMinter string; GHScope json.RawMessage; GHWindow time.Duration; GHNoProject bool`, kinds `KindGHScope`, `KindGHChange`, `samePending`, `AddPending` whitelist, `Open` loads `github.json`)
- Test: `config/github_test.go`, `store/github_test.go`

**Interfaces:**
- Produces:
  - `type GitHub struct { ChangeDefault, ChangeMax time.Duration; HelperFallback string; Minters map[string]GHMinter }`, `func (g *GitHub) Active() bool`.
  - `type GHMinter struct { Name, Label, ClientID string; InstallationID int64; Account, AccountType string }`.
  - `HelperFallback` ∈ `"quit"` (default) | `"askpass"`.
  - `type GHState struct { Scopes []GHScopeApproval; Tokens []GHToken; Changes []GHChange; Minters map[string]GHMinterStatus }`, `func (s *Store) GH() GHState`, `func (s *Store) UpdateGH(f func(*GHState) error) error` (copy `CF`/`UpdateCF` incl. deep `clone`).
  - `GHScopeApproval{Project, Origin, Minter, Digest string; Scope json.RawMessage; ApprovedAt time.Time; Passkey string}`
  - `GHToken{ID, Minter, Project, Origin, Change, Mode string; ExpiresAt, WindowEnd, GraceUntil time.Time; ArmEpoch, AllEpoch uint64; Revoking bool; Digest string; Box []byte}` — `Box` is the `ghbox` record of the token value; the value itself is never a field.
  - `GHChange{ID, Project, Origin, Minter, Digest string; Scope json.RawMessage; Window time.Duration; ApprovedAt, Until time.Time; Passkey string; NoProject bool; AllEpoch uint64; Locked bool; MintError string}`
  - `GHMinterStatus{OK bool; Account, AccountType, Selection string; Permissions map[string]string; Suspended bool; Checked time.Time; Error, LastMintError string}`
  - Daemon helper (used in Task 7): `checkGHMinters(old, next *config.GitHub, st store.GHState) error` — refuse a reload that removes or re-points (`ClientID`, `InstallationID`, `Account`) a minter with live tokens.

- [ ] **Step 1: Write failing tests**
  - `TestLoadGitHub`: full example parses; missing `client_id`/`installation_id`/`account`, bad `account_type`, `helper_fallback = "prompt"`, `change_max` > 12h, label > 64, minter name `gh` all refused.
  - `TestGitHubAbsentInactive`: no `[github]` → `nil`, `Active()` false.
  - `TestGHStateRoundTrip` and `TestGHCloneDeep` (mutating a returned copy doesn't change the store).
  - `TestAddPendingGHKinds`: both kinds accepted; `samePending` distinguishes minters.
  - `TestStateNeverHoldsTokenValue`: after `UpdateGH` with a record whose `Box` encrypts `ghs_fake_canary`, `github.json` bytes don't contain the canary.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS** (`go test ./internal/config/... ./internal/store/...`).
- [ ] **Step 5: Commit** `feat(config,store): GitHub minters and state`.

### Task 5: Manifest `github` key and worktree resolution

**Files:**
- Modify: `broker/internal/manifest/manifest.go` (`Project.GitHub json.RawMessage`; `secrets` or `cloudflare` or `github` satisfies the non-empty check; `FindRoot` worktree fallback)
- Test: `broker/internal/manifest/manifest_test.go`

**Interfaces:**
- Produces: `func FindRoot(cwd string) (string, error)` keeps its signature. When no manifest is found above `cwd`, and `cwd` is inside a linked worktree (its `.git` is a file containing `gitdir:`), it reads `<gitdir>/commondir`, takes the main checkout (the common dir's parent), and searches upward from there. It never runs `git`. The resolved root is the main checkout's project root, so worktree and checkout share one approval.

- [ ] **Step 1: Write failing tests**
  - `TestManifestGitHubOnly`: `{"github":{...}}` alone loads.
  - `TestFindRootLinkedWorktree`: temp main checkout with `.agents/vault.json` and `.git/worktrees/wt/commondir`; worktree dir elsewhere with `.git` file → returns main root.
  - `TestFindRootWorktreeOwnManifestWins`: a manifest in the worktree tree is used first.
  - `TestFindRootWorktreeBadGitdir`: relative/garbage `gitdir:` or missing `commondir` → normal not-found, no panic.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Apply the existing manifest ownership/mode checks to the resolved file unchanged.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(manifest): github key and linked-worktree project lookup`.

### Task 6: `ghmint` manager

**Files:**
- Create: `broker/internal/ghmint/manager.go`, `daily.go`, `change.go`, `reconcile.go`, `cleanup.go`
- Test: `broker/internal/ghmint/*_test.go` (+ `export_test.go`)

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - `type ArmState struct` — reuse `cfmint.ArmState`'s fields (arm epoch, all epoch, armed, until); define a local copy, don't import `cfmint`.
  - `type Deps struct { API ghapi.Client; Store *store.Store; Sealed func(name string) ([]byte, error); SealedAlways func(name string) ([]byte, error); Config func() *config.GitHub; Arm func() ArmState; Log func(audit.Event); Now func() time.Time }`
  - `func New(d Deps) *Manager`
  - `func (m *Manager) Load(minter, reason string) error`, `Release(minter, reason string) bool`, `Held(minter string) bool` — key holds as in `cfmint`; `SealName(minter) = "gh-minter-" + name`.
  - `func (m *Manager) Verify(ctx, minter string) (store.GHMinterStatus, error)` — fails when account/type mismatch config.
  - `type Served struct { Token string; ExpiresAt time.Time; RecordID string }`
  - `func (m *Manager) Daily(ctx context.Context, a store.GHScopeApproval) (Served, error)`
  - `func (m *Manager) Change(ctx context.Context, changeID, project string) (Served, error)`
  - `func (m *Manager) Reconcile(ctx context.Context)`
  - `func (m *Manager) Lock(ctx, recordID string) error`, `LockChange(ctx, id string) error`, `LockAll(ctx) (bool, error)`
  - `func (m *Manager) Shutdown(ctx context.Context) int` — revoke all live; returns failures.
  - `func (m *Manager) SealOpened(ctx context.Context)` — open every `Box` with `gh-revoke-key`, revoke those with `ExpiresAt` in the future and no live in-memory copy, drop the rest.
  - `func (m *Manager) Snapshot() Snapshot` for status and page.
  - `type Error struct{ Word, Detail string }`.
- Behaviour (spec "Token custody and revocation", "Daily mode", "Per-change tokens"):
  - Every mint writes the `GHToken` record with `Box = ghbox.Seal(pub, value)` **before** returning the token; if the write fails, revoke and return `unavailable`.
  - Reuse a live token with > 10 min left; else mint a replacement, mark the old `GraceUntil = now+15m`, revoke at grace end.
  - Daily: refuse `locked` when the arm is off or its epoch moved since the record; window end = arm end.
  - Change: window end = `Until`; refuse once `Until` passed or `Locked`.
  - Reconcile: revoke past-window/stale-epoch/grace-ended tokens; drop records past `ExpiresAt`; retry failed revokes; release keys with no holds.
  - Revoke failure keeps the record and in-memory value; audit `gh-revoke` with the error.

- [ ] **Step 1: Write failing tests** (against `ghfake`, fake clock)
  - `TestDailyMintsAndReuses`, `TestDailyReplacesNearExpiry` (old token revoked after grace), `TestDailyLockedWithoutArm`.
  - `TestArmEndRevokes`, `TestLockAllRevokesEverything`, `TestLockChangeOnlyThatChange`.
  - `TestLockDuringMintRevokesResult`: block the fake's create; `LockAll` meanwhile; the minted token ends revoked and `Daily` returns `locked`.
  - `TestChangeWindowRemints`: 2h window → second token after first nears expiry; at `Until` the last is revoked.
  - `TestRecordWrittenBeforeServe`: injected `UpdateGH` failure → token revoked, `unavailable`.
  - `TestShutdownRevokesAll`.
  - `TestSealOpenedRevokesUnexpired`: records created while `Sealed` returns `seal.ErrLocked` (only `SealedAlways` works); new manager (restart, empty memory); `SealOpened` revokes unexpired, drops expired without an API call.
  - `TestVerifyAccountMismatch`, `TestSuspendedInstallation` → `scope_unsupported`.
  - `TestAuditNoTokenValue`: captured audit events contain no `ghs_fake_` string.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Copy the `cfmint` hold, per-project turn and pass/gate locking patterns; keep token values only in `Manager.values`.
- [ ] **Step 4: Run, expect PASS** with `-race`.
- [ ] **Step 5: Commit** `feat(ghmint): GitHub token manager with revocation custody`.

### Task 7: Daemon wiring — ops, approvals, locks, enrolment, audit

**Files:**
- Create: `broker/internal/daemon/github.go`, `github_change.go`
- Modify: `daemon/daemon.go` (init, `validateReload` → `checkGHMinters`, `b.ghCfg`, shutdown `b.gh.Shutdown` before `seal.Lock` with 5 s timeout, maintenance kick), `daemon/handler.go` (manifest-load op list, ops `gh-token`, `gh-request`, refusal audit `gh-refused`, status fields, `lock gh`, `lock all` branch, `lock arm` kick), `daemon/web.go` (`needKey`, decisions apply, `ghSealOpened` beside `cfSealOpened`), `daemon/admin.go` (`enroll-gh-minter`), `daemon/remote.go` (no-project key), `internal/rpc/protocol.go` (`GHConfigured bool; GH []GHStatus; GHFallback string`), `internal/approve/payload.go` (`GHDecision`, `GHRevoke`, validate, canonical with `omitempty`), `internal/audit/audit.go` (`type GH struct{ TokenID, Minter, Scope, Change, Mode string; Expires time.Time }`, types `gh-mint, gh-revoke, gh-scope-approve, gh-scope-revoke, gh-minter-verify` decision, `gh-serve` serve), `internal/grants/grants.go` (`LockTarget("gh")`), `cmd/opgate/admin_linux.go` (`enroll-gh-minter` stdin input)
- Test: `daemon/github_test.go`, `github_change_test.go`, `approve/payload_test.go`, `audit` tests

**Interfaces:**
- Consumes: Tasks 1–6.
- Produces:
  - RPC `gh-token`: `Args` = `["repo", "<owner>/<repo>"]` optional (helper), `["change", id]` optional. Response `Values{"token","expires_at","account"}`. Inside a project: approved scope digest must match the manifest (`scope_changed` otherwise) and, when `repo` is given, the scope's minter `Account` must equal owner (case-insensitive) and `Covers(repo)`. A matching live change for this project wins when `change` names it.
  - RPC `gh-request`: `Args{minter, hours}`, scope on `Stdin` (≤ 16 KiB), `Reason` required. With no manifest: allowed; `Project` = `ghNoProjectKey(caller)` = `"user:<uid>@<host-label>"` locally, `"remote:<name>:user"` for remote callers; `GHNoProject = true`.
  - `type GHDecision struct { ID, Kind, Project, Minter, Digest string; Window time.Duration }` (`Kind` = `scope` | `change`); `Payload.GH []GHDecision`, `Payload.GHRevoke []string`.
  - Admin `enroll-gh-minter <name>`: stdin PEM ≤ 64 KiB; `ghapi.ParseKey` validates (newlines allowed; NUL refused); `seal.Put("gh-minter-<name>")`; first enrolment also creates the `ghbox` key pair; then `Verify` outside `b.mu`.
  - Every refusal word as in Global Constraints; `GHFallback` copied from config into every `gh-token` refusal.

- [ ] **Step 1: Write failing tests** (`ghFixture(t)` copying `cfFixture`: items.toml with one minter, `f.b.ghAPI = ghapi.NewHTTP(fake.URL(), nil)`)
  - `TestGHScopeQueuedThenServed`: first `gh-token` → `not_approved` with request ID; approve; next → token; audit has `gh-scope-approve`, `gh-mint`, `gh-serve`.
  - `TestGHScopeDeniedNotQueued`: `workflows` in manifest → `scope_denied`, no pending row.
  - `TestGHScopeChanged`.
  - `TestGHTokenRepoChecks`: wrong owner, uncovered repo, other minter's account → refused, nothing minted.
  - `TestGHChangeNoProject`: request without manifest queues with `GHNoProject`; after approval `gh-token --change` from the same user works, from another uid or remote caller refuses.
  - `TestGHLockGh`, `TestGHLockAllIncludesGh`, `TestGHLockArmRevokesDaily` (change survives).
  - `TestGHShutdownRevokes`; `TestGHRestartRequirePRFCleanup` (crash simulated by dropping the broker without `stop`; next approval opens seal → revoked).
  - `TestEnrollGHMinterPEM`: PKCS#1 and PKCS#8 accepted; EC/garbage refused; response and audit never contain key text.
  - `TestPayloadCanonicalUnchanged`: golden canonical bytes of an existing CF-only payload are identical.
  - `TestReloadRefusesRepointLiveMinter`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Mirror `cfTokenOp`/`cfRequestOp`/`prepareCF`/`commitCF` structure; GitHub verification in prepare is the only network call allowed under `b.mu`, as for Cloudflare.
- [ ] **Step 4: Run, expect PASS** (`go test -race ./internal/daemon/... ./internal/approve/... ./internal/audit/...`).
- [ ] **Step 5: Commit** `feat(daemon): GitHub token ops, approvals, locks and enrolment`.

### Task 8: Web page

**Files:**
- Create: `broker/internal/web/github.go`
- Modify: `web/server.go` (deps `GitHub func() ghmint.Snapshot; GHLock, GHLockChange func(string) error`, view fields, pending, state, selection `GH`/`GHRevoke`, build, review rows, lock targets `gh`/`gh-change`), `daemon/web.go` (wire deps), `web/static/app.js` (`renderGitHub()`, status group, pending card with window row), `web/static/index.html` (sections `gh-scopes`, `gh-minters`)
- Test: `web/github_test.go`, `web/page_test.go` (existing `testdata/page.mjs` harness)

**Interfaces:**
- Consumes: `ghscope.Lines`, `ghmint.Snapshot`, `approve.GHDecision`.
- Page content per spec "Page changes": pending card shows reason, minter, account, each repository, each permission with `per-change`/`many-repos` marks, and "no project" for `GHNoProject`; window can be shortened, never lengthened past the request; Status group lists live tokens with Lock; Minters shows verification fields; Approved scopes with Revoke; a warning line while `helper_fallback = "askpass"`.

- [ ] **Step 1: Write failing tests**: `TestGHPendingView` (marks, no-project), `TestGHBuildRejectsLongerWindow`, `TestGHStateView`, page harness test that the GitHub sections render and submit a `GHDecision`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** following the Cloudflare views. UI strings follow `nbj-write-clearly`: one sentence, what it is and what to do.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(web): GitHub approvals, status and minters`.

### Task 9: Client commands and credential helper

**Files:**
- Create: `broker/internal/client/github.go`, `broker/internal/client/gitcred.go`
- Modify: `client/client.go` (dispatch `gh`), `client/status.go` (`GitHub:` line), `client/remote.go` if op lists exist there
- Test: `client/github_test.go`, `client/gitcred_test.go`, a shell test `tests/gh_helper_test.sh` using real `git` against a local HTTPS server

**Interfaces:**
- Produces:
  - `opgate gh run [--change <id>] -- <cmd>`: sets `GH_TOKEN`, `GITHUB_TOKEN`, drops inherited copies (`childEnv`).
  - `opgate gh token [--change <id>]`.
  - `opgate gh request --minter <name> [--hours <n>] -i <file>` (works without a manifest).
  - `opgate gh draft`: reads `.git/config` remotes directly (no `git` exec), accepts `https://github.com/o/r(.git)`, `git@github.com:o/r(.git)`, `ssh://git@github.com/o/r`; prints `{"github":{"minter":<matching>,"repositories":[r],"permissions":{"contents":"write","pull_requests":"write"}}}`; stderr notes for unmatched owners and the HTTPS URL to switch SSH remotes to. Minter/account list comes from a `gh-minters` status field (add `GHMinters map[string]string` name→account to `rpc.Resp` status).
  - `opgate gh git-credential get|store|erase`: parses git's `key=value` stdin; ignores anything but `protocol=https`, `host=github.com`; requires `path` (else prints "set credential.useHttpPath=true" and refuses); strips `.git`; sends `gh-token` with `repo`; `OPGATE_GH_CHANGE` → `change`. Success prints `username=x-access-token\npassword=<tok>\n`. Refusal: reason on stderr; prints `quit=true` unless the response's `GHFallback == "askpass"`, then prints nothing. `store`/`erase` read stdin and exit 0.

- [ ] **Step 1: Write failing tests**
  - `TestGHRunEnv`, `TestGHRunDropsInherited`.
  - `TestCredentialGet` (canned resp), `TestCredentialOtherRepoRefused` (resp refusal → `quit=true`, no password line), `TestCredentialAskpassFallback`, `TestCredentialNoPath`, `TestCredentialWrongHost` (no RPC made), `TestCredentialStoreErase`.
  - `TestDraftRemotes`: table of URL forms, owner case, unmatched owner note.
  - `TestStatusGitHubLine`.
  - `tests/gh_helper_test.sh`: git with the documented `[credential "https://github.com"]` block (helper reset, `useHttpPath`) against a local server that demands basic auth `x-access-token:<fake>`; a stub `opgate` returns a token → clone succeeds; refusal → clone fails with opgate's reason and no prompt (`GIT_TERMINAL_PROMPT=1`, `GIT_ASKPASS` set to a script that writes a marker file; marker must not exist).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS**, including darwin builds via `tests/run.sh`.
- [ ] **Step 5: Commit** `feat(client): opgate gh commands and git credential helper`.

### Task 10: Docs, examples, release notes

**Files:**
- Modify: `broker/skill/opgate.md` (GitHub section: commands, git config block, manifest entry, per-change incl. no-project, failure words, VS Code settings), `broker/deploy/README.md` (create app per account, suggested app permissions, enrolment, rulesets, removing other credentials), `broker/examples/` items.toml example (`[github]` with placeholders), `CHANGELOG.md` (Unreleased entry)
- Modify: spec — append "Decisions made during the build" with every ruling in this plan and the executor's ledger.

- [ ] **Step 1:** Write the docs following `nbj-write-clearly`.
- [ ] **Step 2:** The repo has no automated leak check. The controller (not the implementer, who doesn't know the real names) greps the branch diff for the owner's real account, org, client and app names and installation IDs, and confirms none appear.
- [ ] **Step 3:** `tests/run.sh` passes.
- [ ] **Step 4: Commit** `docs: GitHub App tokens`.

## Not in this plan

- Creating the GitHub Apps, enrolling keys, rulesets and removing the
  owner's other credentials (spec "Rollout"): owner steps after install.
- Push, PR, merge, tag and install: each needs the owner's approval.
