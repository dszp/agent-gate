# opgate minted Cloudflare tokens Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** opgate holds a Cloudflare token-minting token and mints narrow, short-lived Cloudflare API tokens: project deploy tokens under the daily arm, and per-change tokens approved with a passkey.

**Architecture:** One small package (`internal/cfapi`) is the only code that talks to Cloudflare. It sits behind an interface and is tested against an `httptest` fake (`internal/cfapi/cffake`). A pure package (`internal/cfscope`) parses, canonicalises and checks scopes and turns them into token policies. A manager (`internal/cfmint`) holds decrypted minters in memory, mints, serves, extends and deletes tokens, and keeps non-secret records in the store. The daemon wires it to the existing pieces unchanged in kind: pending rows, signed payloads, the daily arm, Lock, the seal, the audit log and the page. Two grant epochs, bumped only when the arm or everything ends, tell the manager which tokens a lock has invalidated. Network calls never run under `b.mu`, except approval-time resolution, which already has a budget there (`applyBudget`).

**Tech Stack:** Go (`broker/`), `net/http` + `net/http/httptest`, `github.com/BurntSushi/toml` (already a dependency), the embedded page (`internal/web/static`), shell suites (`tests/`).

**Spec:** `docs/superpowers/specs/2026-12-08-opgate-cloudflare-tokens-design.md`. It builds on `2026-11-29-opgate-broker-design.md` and `2026-12-05-opgate-remote-clients-design.md`.

## Global Constraints

- The repo is PUBLIC. Use no hostnames, tailnet names, account IDs, zone IDs, vault or item IDs, or people's names. Examples use placeholders: `<account-id>`, `<worker-name>`, `<zone-name>`, `main`, `host-a`.
- The minting token never reaches a caller. It is never served, printed, logged, put on argv, put in an audit event, or put in an error string. It is written only through `seal.Put`.
- No test touches the real Cloudflare API. `cfapi.HTTP` takes its base URL and `*http.Client` as parameters. Every test uses `cffake`.
- Token names, exactly: `opgate <host-label> <project> daily <date>`, `opgate <host-label> change <request-id>`, and (stored mode) `opgate <host-label> <project> stored <date>`. `<date>` is `2006-01-02` in UTC.
- Per-change lifetime: `default = "2h"`, `max = "12h"`, configurable under `[cloudflare]`.
- Stored lifetime: default 90 days, maximum 365. Refresh when less than 20% of the lifetime remains. `stored_tags` default `["opgate", "cloudflare"]`.
- Expiry-update fallback: mint a replacement and delete the old token after a 15-minute grace period.
- `minted_ip = "egress"`: the public IP is cached for 5 minutes.
- Expired-token sweep: every hour while a minter is in memory.
- Failure words added: `scope_changed`, `scope_denied`, `scope_unsupported`, `mint_failed`. `not_approved` keeps its meaning. Exit codes: `scope_changed` 79, `scope_denied` 80, `scope_unsupported` 81, `mint_failed` 82.
- `opgate cf run` sets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. Without `--change`, it uses the project's deploy token.
- Audit event types: `cf-mint`, `cf-extend`, `cf-delete`, `cf-serve`, `cf-refused`, `cf-scope-approve`, `cf-scope-revoke`, `cf-minter-verify`. Each records the token ID, minter, project, scope summary and expiry, and never a token value.
- Signatures made before this feature must keep verifying: every new canonical-payload field is `omitempty`.
- Cloudflare support stays inactive until a `[cloudflare.minter.*]` is configured. With none configured, the page and `opgate status` look as they do today.
- Pass before every commit: `cd broker && gofmt -l . && go vet ./... && go test ./... -count=1`, then `cd tests && bash run.sh` (which also builds the darwin client).
- Commit each task locally. Do not push. Do not add YAML frontmatter to plans or specs in this repo.

## Cloudflare API facts this plan relies on

These were checked against developers.cloudflare.com on 2026-12-08. `cfapi` uses these paths and shapes and nothing else.

| Call | Account minter | User minter |
|---|---|---|
| Verify | `GET /accounts/{account_id}/tokens/verify` | `GET /user/tokens/verify` |
| Permission groups | `GET /accounts/{account_id}/tokens/permission_groups` | `GET /user/tokens/permission_groups` |
| Create | `POST /accounts/{account_id}/tokens` | `POST /user/tokens` |
| Get | `GET /accounts/{account_id}/tokens/{token_id}` | `GET /user/tokens/{token_id}` |
| Update | `PUT /accounts/{account_id}/tokens/{token_id}` | `PUT /user/tokens/{token_id}` |
| Delete | `DELETE /accounts/{account_id}/tokens/{token_id}` | `DELETE /user/tokens/{token_id}` |
| List | `GET /accounts/{account_id}/tokens?page=&per_page=` (5 to 50) | `GET /user/tokens?page=&per_page=` |
| Zone by name | `GET /zones?name=<zone>&account.id=<account_id>` (needs Zone Read) | same |

- Base URL: `https://api.cloudflare.com/client/v4`. Auth: `Authorization: Bearer <minter>`. Every response uses the envelope `{success, errors[{code,message}], messages, result, result_info}`.
- Create body: `name` (at most 120 characters), `policies[{effect:"allow", permission_groups:[{id}], resources:{...}}]`, `expires_on` (RFC 3339), optional `not_before`, optional `condition`. The response `result` carries `id` and `value`; `value` is shown only once.
- Update (PUT) requires `name` and `policies`, with `condition`, `expires_on`, `not_before` and `status` optional. The docs don't say whether omitted fields keep their values, so `Update` always sends the full spec. The docs don't confirm that a new `expires_on` takes effect: **Task 7 verifies it at runtime** (see Rulings).
- Resource keys: `com.cloudflare.api.account.<account_id>`, `com.cloudflare.api.account.zone.<zone_id>`, all zones in an account as `"com.cloudflare.api.account.<account_id>": {"com.cloudflare.api.account.zone.*": "*"}`. Permission-group `scopes` values are `com.cloudflare.api.account`, `com.cloudflare.api.account.zone`, `com.cloudflare.api.user` and `com.cloudflare.edge.r2.bucket`.
- Per-Worker scoping exists for API tokens (Workers roles Metadata Read-Only, Content Read-Only, Editor, Admin, at the individual-Worker scope). Deploying needs `Editor` on the Worker. Changing Routes needs Zone › Workers Routes › Write on each affected zone. Bindings need no extra permission to deploy. A Worker must already exist to be scoped. **The docs don't show the resource key for one Worker, or the exact permission-group names of the Workers roles.** The owner probe settles both.
- Client IP condition: the how-to guide's request example writes `"condition": {"request.ip": {"in": [...], "not_in": [...]}}`, while the API reference renders the field as `request_ip`. `cfapi` sends `request.ip` and accepts either key on read. The owner probe confirms which one Cloudflare returns.
- Permission group names are cosmetic and may change; IDs are stable. `cfscope` matches by ID once it has one.
- The public-IP trace endpoint isn't documented. `cfapi` uses `https://www.cloudflare.com/cdn-cgi/trace` and reads its `ip=` line. The owner probe confirms the format.

## Owner probe (before Task 2 is merged; read-only except one throwaway token)

The owner runs these against a real account. The implementer doesn't. Results are names and shapes, never IDs of accounts or zones, and they go into code as listed. Until results arrive, the implementer builds with the doc-stated values, and these spots fail loudly rather than widen anything.

1. List the minter's grantable groups: `GET .../tokens/permission_groups` for each minter kind. Record the exact name and ID of each built-in deny entry and of the per-Worker Editor role. These go into `cfscope.Builtin` and `cfscope.draftGroups`. Group IDs are global, not account-specific.
2. In the dashboard, create a throwaway account token scoped to one existing Worker with Editor, with an IP filter of `192.0.2.1/32` and an expiry. Read it back with `GET /accounts/<account-id>/tokens/<token-id>`. Record the shape of `policies[].resources` (this goes into `cfscope.WorkerResource`) and the key of the `condition` object.
3. `PUT` the same token with a new `expires_on` and the full body, then `GET` it. Record whether `expires_on` changed. This is informational only, since Task 7 detects it at runtime.
4. Call `GET /accounts/<account-id>/tokens/verify` *with the throwaway token* from an address outside its filter. Record the HTTP status and the error `code`s. These go into `cfapi.ipRefusedCodes`.
5. Delete the throwaway token. Fetch `https://www.cloudflare.com/cdn-cgi/trace` and confirm it has an `ip=` line.

## Rulings made while planning

- **Build order, decided by the owner:** minters, client and deny list come first (Tasks 1 to 4). Then project deploy tokens in daily mode end to end (Tasks 5 to 8), per-change tokens (Task 9), `minted_ip` (Task 10), `cf draft` (Task 11) and docs (Task 12). Stored mode comes last, in Tasks 13 and 14, which touch nothing the earlier tasks need, so they can be dropped.
- **Lock detection uses epochs, not call-site hooks.** `grants.State` gains `armEpoch`, which bumps when a live arm is locked, swept, or replaced after it lapsed, and `allEpoch`, which bumps on `Lock(All())`. Re-arming while armed doesn't bump. A daily token records the arm epoch it was minted under. It is served only while the epoch and arm match, and the reconcile loop deletes it once they don't. This catches lock-then-re-arm within one maintenance pass, which a lease ID can't, because `Apply` replaces the arm lease in both cases. Cost if wrong: one grants change and its tests.
- **Expiry update is checked, not assumed.** After the PUT, `cfmint` GETs the token. If `expires_on` didn't move, or the PUT returned a 4xx, it records `ExpiryUpdate = "replace"` for that minter, then mints a replacement and deletes the old token after 15 minutes. Cost if wrong: one extra GET per re-arm.
- **The per-Worker resource key lives in one function,** `cfscope.WorkerResource(accountID, worker string) string`, and the fake uses the same function. Until the probe settles it, its body uses the account-resource nesting pattern: `com.cloudflare.api.account.<account_id>` → `{"com.cloudflare.api.account.worker.script.<name>": "*"}`. This guess is marked with `// owner probe 2` in the code. Cost if wrong: every per-Worker mint fails with `scope_unsupported` until the probe result lands. Nothing widens.
- **Zones are named in scopes and resolved by opgate,** with the minter, at approval time, so the owner signs names that opgate has itself mapped to IDs. The minter needs Zone Read. That widens nothing, because the subset rule already makes the minter hold every group it grants. The deploy README says so.
- **Scope checks are split by what they need.** When a request is queued: the schema, the static deny-list names, and group names checked against the permission-group list cached at the minter's last verify. At approval: zone resolution and group ID resolution, with the minter, which the approval's seal opening loads. At mint: whatever Cloudflare itself refuses, with `scope_unsupported` or `mint_failed`. The spec's "when queued and at mint time" is met. Approval adds a check; it never skips one.
- **The scope schema.** One account: `{"minter", "account_id"?, "workers": {"<name>": [groups]}, "account": [groups], "zones": {"<zone-name>": [groups]}, "all_zones": [groups]}`. A per-change scope that spans accounts uses `{"minter", "accounts": [<one-account form without minter>...]}`. Account-level Workers groups mean "all Workers". The schema is limited to 16 KiB, 64 groups and 64 resources. Cost if wrong: schema churn before rollout only.
- **The manifest may hold `cloudflare` without `secrets`.** `manifest.LoadFD` still requires one of the two.
- **Approved scopes store resolved policies.** At approval, opgate stores the resolved `[]cfapi.Policy` with the scope, so a mint needs no lookups. A zone that moves account or is renamed then refuses at mint (`mint_failed`), not silently.
- **Per-change tokens mint right after the approval commits,** outside `b.mu`, in a goroutine. A failed mint is recorded on the change and shown on the page. `cf token --change` retries the mint while the change is within its lifetime. Expiry is always approval time plus the approved lifetime, so a retry never extends it.
- **Lazy daily minting under a per-project mutex.** Two concurrent first calls mint once. If the arm epoch moved while a mint was in flight, opgate deletes the new token and answers `locked`.
- **Token values live in memory only** (`cfmint`), keyed by record. After a restart they are gone, and cleanup deletes their tokens before anything new is minted.
- **Stored-mode tokens are found by name** (`... stored ...`) as well as by record, so a lost record never deletes a token that a 1Password item still holds.
- **`lock cf` is a new lock target,** `grants.Target{Kind: "cf"}`. `cf` becomes a reserved item name, so an existing `[item.cf]` now fails to load. That is unlikely, and the error names it.
- **IP-refusal detection** matches the Cloudflare error codes from probe step 4 (`cfapi.ipRefusedCodes`). Until then, a 403 on verify of a minter last seen active produces the spec's message with "(Cloudflare: <message>)" appended, so the owner still gets told to check the filter.
- **Names in tokens:** `<project>` is the project's last path element, cut to 40 bytes, with `<remote>:` prepended for remote projects. The record keeps the full project key. Cost if wrong: dashboard readability only.
- **`cf run` and `cf token` on a stored-mode project** answer `unsupported` with "stored mode: list the token's ref in secrets and use opgate run". The stored item is served like any other ref.
- **`opgate cf draft` emits** the Workers Editor role for each Worker it finds and `Workers Routes Write` for each route's zone. It lists KV, D1, R2 and Queues bindings on stderr as not needed to deploy, because the docs say deploys need only Editor. A narrower draft is safer, and the owner sees any addition later as a new approval.

## Review Focus

1. Lock arm, then re-arm within the same second. The old daily token is never served again or extended, and it is deleted; the next call mints a new one. Owned by Task 7: `TestLockThenRearmDeletesOld`.
2. Two concurrent `opgate cf token` calls for a project with no token yet. One token is minted and both callers get it. Owned by Task 6: `TestDailyConcurrentMintOnce`.
3. A manifest names a deny-list group with different case, extra spaces, or by its permission-group ID. The answer is `scope_denied` and nothing is queued. Owned by Task 2 (`TestDenyNormalised`) and Task 5 (`TestScopeDeniedNotQueued`).
4. Cloudflare answers 5xx to the delete during Lock. The token stops being served at once, and its record and the minter stay in memory. The next sweep deletes it, and the page shows it until then. Owned by Task 7: `TestDeleteRetried`.
5. A per-change token is asked for from another project, or from a remote machine with the same path. Both get `not_found`, and nothing is minted or served. Owned by Task 9: `TestChangeBoundToProject`.

---

### Task 1: Cloudflare API client and fake

**Files:**
- Create: `broker/internal/cfapi/cfapi.go`, `broker/internal/cfapi/errors.go`, `broker/internal/cfapi/cfapi_test.go`
- Create: `broker/internal/cfapi/cffake/cffake.go`, `broker/internal/cfapi/cffake/cffake_test.go`

**Interfaces:**
- Produces (`cfapi`):
  ```go
  type Kind string // KindAccount = "account", KindUser = "user"
  type Minter struct { Name string; Kind Kind; AccountID string; Token []byte }
  type PermissionGroup struct { ID, Name string; Scopes []string }
  type GroupRef struct { ID string `json:"id"` }
  type Policy struct {
      Effect           string         `json:"effect"`
      PermissionGroups []GroupRef     `json:"permission_groups"`
      Resources        map[string]any `json:"resources"`
  }
  type TokenSpec struct { Name string; Policies []Policy; ExpiresOn time.Time; IPIn []string }
  type Token struct { ID, Name, Status string; ExpiresOn time.Time; Policies []Policy; IPIn []string; Value string }
  type Verified struct { ID, Status string; ExpiresOn time.Time }
  type Client interface {
      Verify(ctx context.Context, m Minter) (Verified, error)
      PermissionGroups(ctx context.Context, m Minter) ([]PermissionGroup, error)
      Create(ctx context.Context, m Minter, spec TokenSpec) (Token, error)
      Get(ctx context.Context, m Minter, id string) (Token, error)
      Update(ctx context.Context, m Minter, id string, spec TokenSpec) error
      Delete(ctx context.Context, m Minter, id string) error // a 404 counts as deleted
      List(ctx context.Context, m Minter) ([]Token, error)
      ZoneID(ctx context.Context, m Minter, accountID, zone string) (string, error)
  }
  const DefaultBaseURL = "https://api.cloudflare.com/client/v4"
  func NewHTTP(baseURL string, hc *http.Client) *HTTP // HTTP implements Client
  type APIError struct { Status int; Codes []int; Message string }
  func Retryable(err error) bool // network error or 5xx
  func IPRefused(err error) bool  // codes in ipRefusedCodes (owner probe 4)
  ```
- Produces (`cffake`):
  ```go
  func New(t testing.TB) *Server // httptest server, closed by t.Cleanup
  func (s *Server) URL() string
  func (s *Server) AddMinter(kind cfapi.Kind, accountID string, groups ...string) string // returns the minter token
  func (s *Server) SetGroups(gs []cfapi.PermissionGroup) // default: DefaultGroups()
  func DefaultGroups() []cfapi.PermissionGroup           // every cfscope.Builtin name, a Workers Editor role, Zone Read, DNS Write, Workers Routes Write, Access: Apps and Policies Write
  func (s *Server) AddZone(accountID, name string) string
  func (s *Server) FailNext(n, status int)             // the next n calls answer status
  func (s *Server) SetClientIP(ip string)              // the caller address the fake sees
  func (s *Server) SetIPFilter(token string, cidrs ...string)
  func (s *Server) SetNow(now func() time.Time)
  func (s *Server) SetExpiryUpdate(applies bool)       // false: PUT succeeds but keeps expires_on
  func (s *Server) Live() []cfapi.Token                 // unexpired and undeleted, without Value
  func (s *Server) Can(token, group, resource string) bool
  func (s *Server) Calls(method, pathPrefix string) int
  ```
- The fake enforces the following:
  - The subset rule: a create or update whose groups are not all held by the calling token gets 403.
  - Expiry and deletion: an expired or deleted token fails auth with 401, and verify reports `expired`.
  - IP filters, against `SetClientIP`: a refused minter gets 403 with the probe's codes.
  - The `name` length, at most 120 characters.
  - It records the bearer of each call, so tests can assert which token was used.

- [ ] **Step 1: Failing tests (`cfapi_test.go`, against `cffake`):**
  - `TestPathsByKind`: an account minter hits `/accounts/<id>/tokens...` and a user minter hits `/user/tokens...`. Use `Calls`.
  - `TestCreateBody`: the fake captures the body. It has `name`, `policies[0].effect == "allow"`, `expires_on` in RFC 3339 UTC, and `condition["request.ip"].in == IPIn` when set. There is no `condition` key when `IPIn` is empty.
  - `TestUpdateSendsFullSpec`: the PUT body carries `name`, `policies` and `expires_on`.
  - `TestDelete404IsNil`.
  - `TestListPages`: 120 tokens come back across 3 pages.
  - `TestErrorsCarryNoToken`: on 401 and 5xx, `err.Error()` doesn't contain the minter value or the created token value. `Retryable` is true for 502 and false for 403.
  - `TestReadConditionEitherKey`: `Get` parses `condition.request.ip` and `condition.request_ip`.
  - `TestZoneID`: resolves a zone by name. An unknown zone gives an `*APIError` naming the zone.
- [ ] **Step 2: Failing tests (`cffake_test.go`):**
  - `TestSubsetRule`: a minter holding only `DNS Write` can't create a token with `Workers Routes Write` (403).
  - `TestExpiryEnforced`.
  - `TestIPFilterRefusal`.
  - `TestExpiryUpdateToggle`.
- [ ] **Step 3:** Run `cd broker && go test ./internal/cfapi/... -count=1` and see both files fail to compile.
- [ ] **Step 4:** Implement `cfapi.HTTP`:
  - Bound each response body to 1 MiB.
  - Set a 15-second default `Timeout` on the client when `hc` is nil.
  - Clear no buffers you don't own: `Minter.Token` belongs to the caller.
- [ ] **Step 5:** Implement `cffake`.
- [ ] **Step 6:** Run the tests and see them pass. Then run the full suite.
- [ ] **Step 7:** Commit: `cfapi: Cloudflare token API client with a fake`.

### Task 2: Scopes, deny list, broad marks, policies

**Files:**
- Create: `broker/internal/cfscope/scope.go`, `broker/internal/cfscope/deny.go`, `broker/internal/cfscope/resolve.go`
- Create: `broker/internal/cfscope/scope_test.go`, `broker/internal/cfscope/deny_test.go`, `broker/internal/cfscope/resolve_test.go`

**Interfaces:**
- Consumes: `cfapi.PermissionGroup`, `cfapi.Policy` (Task 1).
- Produces:
  ```go
  type AccountScope struct {
      AccountID string              `json:"account_id,omitempty"`
      Workers   map[string][]string `json:"workers,omitempty"`
      Account   []string            `json:"account,omitempty"`
      Zones     map[string][]string `json:"zones,omitempty"`
      AllZones  []string            `json:"all_zones,omitempty"`
  }
  type Scope struct { Minter string; Accounts []AccountScope } // UnmarshalJSON accepts the flat form or {"minter","accounts":[...]}
  type Error struct { Word, Detail string }                     // Word: scope_denied | scope_unsupported | bad_request
  func Parse(raw []byte) (Scope, error)
  func (s Scope) Canonical() []byte // sorted keys and lists, deduplicated, flat form when one account
  func (s Scope) Digest() string    // hex sha256 of Canonical
  func (s Scope) ForProject(kind cfapi.Kind, minterAccount string) (accountID string, err error)
  func Normalize(group string) string // trim, collapse inner whitespace, lower-case
  type DenyEntry struct { Name, ID string }
  var Builtin []DenyEntry // owner probe 1 fills the IDs
  func DeniedByName(group string, extra []string) bool
  type Denier struct{ /* ids, names */ }
  func NewDenier(groups []cfapi.PermissionGroup, extra []string) (*Denier, error) // fails closed, naming the unmatched entry
  func (d *Denier) Denied(g cfapi.PermissionGroup) bool
  type Line struct { Group string; Resources []string; Broad []string }
  func Lines(s Scope) []Line // display, no network; resources by name
  type ZoneResolver interface { ZoneID(ctx context.Context, accountID, zone string) (string, error) }
  func Resolve(ctx context.Context, s Scope, groups []cfapi.PermissionGroup, d *Denier, z ZoneResolver) ([]cfapi.Policy, error)
  func WorkerResource(accountID, worker string) (key string, nested map[string]any) // owner probe 2
  ```
- Values the spec pins:
  - `Builtin` names: `API Tokens Write`, `API Tokens Read`, `Account API Tokens Write`, `Account API Tokens Read`, `Memberships Write`, `Account Settings Write`, `Billing Write`, `Billing Read`, `User Details Write`.
  - Broad marks, verbatim: `all zones` for any `all_zones` entry. `all Workers` for a group whose name starts with `Workers ` under `account`. `Access or Zero Trust` for a group whose name contains `Access` or `Zero Trust`. `account-level write` for any group under `account` whose name ends in `Write` or `Edit`, or is a Workers Editor or Admin role.
- Validation:
  - Worker names match `^[a-z0-9][a-z0-9_-]{0,62}$`.
  - Zone names are lower-case DNS names of at most 253 characters.
  - `account_id` matches `^[0-9a-f]{32}$`.
  - A group name is at most 100 characters, printable, with no control characters.
  - Limits: 16 KiB raw, 64 groups and 64 resources in total.
  - Unknown JSON keys are refused (`bad_request`).

- [ ] **Step 1: Failing tests:**
  - `TestParseFlatAndAccounts`: both forms give the same `Scope` for one account. A two-account form parses.
  - `TestCanonicalStable`: shuffled lists and duplicates give an identical `Canonical()` and `Digest()`.
  - `TestParseRejects`: an unknown key, a bad worker name, 65 groups, 16 KiB + 1, and an empty scope.
  - `TestForProject`:
    - An account minter with no `account_id` gives the minter's account.
    - A mismatched `account_id` fails with `scope_unsupported`.
    - A user minter without `account_id` fails with `bad_request`, detail `a user minter's project scope needs account_id`.
    - Two accounts fail with `bad_request`, detail `a project scope names exactly one account`.
  - `TestDenyNormalised` (Review Focus 3): `DeniedByName(" account  api tokens WRITE ", nil)` is true. With `Denier` built from `cffake.DefaultGroups()`, a group referenced by the ID of `API Tokens Write` is denied.
  - `TestDenierFailsClosed`: with `Memberships Write` absent from the groups, `NewDenier` errors with text containing `Memberships Write`.
  - `TestDenyExtraCannotRemove`: config extras only add.
  - `TestLinesBroadMarks`: the four marks above, each on its own fixture.
  - `TestResolve`:
    - Zones resolve through the resolver. `all_zones` becomes the account-nested `com.cloudflare.api.account.zone.*` form.
    - An unknown group name gives `scope_unsupported`, detail `no permission group named "<name>"`.
    - A denied group gives `scope_denied` before any resolver call.
    - A group whose `Scopes` doesn't include the resource kind used gives `scope_unsupported`.
    - Resolve never turns a named Worker into an account-wide resource.
- [ ] **Step 2:** Run `go test ./internal/cfscope/... -count=1` and see it fail.
- [ ] **Step 3:** Implement the code. `Resolve` builds one policy per (resource set, group set). It sorts the policies so equal scopes give equal policies.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `cfscope: parse, check and resolve Cloudflare scopes`.

### Task 3: Configuration, records and audit fields

**Files:**
- Modify: `broker/internal/config/config.go`:
  - `rawItems` gains `Cloudflare *rawCloudflare \`toml:"cloudflare"\``.
  - `Items` gains `Cloudflare *Cloudflare`.
  - `validateItem` reserves `cf`.
- Create: `broker/internal/config/cloudflare.go`, `broker/internal/config/cloudflare_test.go`
- Create: `broker/internal/store/cloudflare.go`, `broker/internal/store/cloudflare_test.go`
- Modify: `broker/internal/store/store.go`:
  - Add the constants `KindCFScope = "cf-scope"` and `KindCFChange = "cf-change"`. `AddPending` accepts both kinds.
  - `Pending` gains `CFMinter string`, `CFScope json.RawMessage` and `CFLifetime time.Duration`, all `omitempty`. `copyPending` clones `CFScope`.
- Modify: `broker/internal/audit/audit.go`:
  - `Event` gains `CF *CF`, which goes on the wire as `cf,omitempty`.
  - Add the eight `cf-*` types to `decisionTypes`.
- Modify: `broker/internal/grants/grants.go`: the epochs.
- Modify: `broker/internal/rpc/protocol.go`: the four exit codes.
- Test: `broker/internal/grants/grants_test.go`, `broker/internal/audit/audit_test.go`, `broker/internal/rpc/*_test.go`

**Interfaces:**
- Produces:
  ```go
  // config
  type Cloudflare struct {
      HostLabel                   string
      Deny                        []string
      ChangeDefault, ChangeMax    time.Duration // 2h, 12h
      Minters                     map[string]CFMinter
  }
  type CFMinter struct { Name, Kind, Label, AccountID string; MintedIP []string; MintedEgress bool } // minted_ip parsed in Task 10; until then any value other than absent is refused
  // store
  type CFScopeApproval struct { Project, Origin, Minter, Digest, AccountID, Mode, Vault, StoredItem string; Scope, Policies json.RawMessage; Lifetime time.Duration; ApprovedAt time.Time; Passkey string }
  type CFToken struct { ID, Minter, Name, Project, Origin, Change, Mode string; Expires, GraceUntil time.Time; ArmEpoch, AllEpoch uint64; Deleting bool }
  type CFChange struct { ID, Project, Origin, Minter, Digest, AccountID string; Scope, Policies json.RawMessage; Lifetime time.Duration; ApprovedAt, Until time.Time; Passkey, MintError string }
  type CFGroup struct { ID, Name string; Scopes []string }
  type CFMinterStatus struct { Status, LastError, ExpiryUpdate string; Expires, VerifiedAt time.Time; Groups []CFGroup }
  type CFState struct { Scopes []CFScopeApproval; Tokens []CFToken; Changes []CFChange; Minters map[string]CFMinterStatus }
  func (s *Store) CF() CFState                          // deep copy
  func (s *Store) UpdateCF(f func(*CFState) error) error // atomic write of cloudflare.json; f's error leaves the file unchanged
  // audit
  type CF struct { TokenID, Minter, Scope, Change, Mode string; Expires time.Time }
  // grants
  func (s *State) ArmState() (until time.Time, armEpoch, allEpoch uint64)
  ```
- TOML (items.toml):
  ```toml
  [cloudflare]
  host_label = "host-a"      # required when any minter exists; ^[a-z0-9][a-z0-9-]{0,31}$
  deny = []                  # extra permission-group names; adds to the built-in list
  change_default = "2h"
  change_max = "12h"

  [cloudflare.minter.main]
  kind = "account"           # or "user"
  label = "Cloudflare: main account"
  account_id = "<account-id>" # required for kind = "account", refused for kind = "user"
  ```
  Minter names match `^[a-z0-9][a-z0-9-]{0,31}$`. A label is required and at most 64 runes. Two account minters can't share an `account_id` ("One minter per account").
- Epoch rules:
  - `Apply` with `Arm > 0` bumps `armEpoch` when the stored arm is non-zero and no longer live.
  - `Lock(Tier("arm"))` and `Lock(All())` bump it when the arm is non-zero.
  - `Sweep` bumps it when it expires the arm.
  - `Lock(All())` always bumps `allEpoch`.

- [ ] **Step 1: Failing tests:**
  - config:
    - `TestCloudflareParse`: two minters, with defaults applied.
    - `TestCloudflareRejects`: a missing `host_label`, `kind = "user"` with an `account_id`, an account minter without one, a duplicate `account_id`, a bad minter name, `change_default > change_max`, and an unknown key.
    - `TestItemNamedCFReserved`.
    - `TestNoCloudflareSectionNil`.
  - store:
    - `TestUpdateCFAtomic`: an error from `f` leaves the state and file unchanged.
    - `TestCFSurvivesReopen`.
    - `TestPendingCFKindsMergeByDigest`: two `cf-scope` rows for one project with different `Digest` don't merge; with equal `Digest` they do.
  - audit:
    - `TestCFEventWire`: the `cf` object is present, with `expires` in RFC 3339.
    - `TestCFDecisionTypes`: each `cf-*` type with a non-refused result goes to `decisions.jsonl`.
  - grants: `TestArmEpoch`. Re-arming while armed keeps the epoch. Lock-then-re-arm bumps it. Expiry plus Sweep bumps it. Apply after a lapsed but unswept arm bumps it. `Lock(All())` bumps both epochs.
  - rpc: `TestCFExitCodes`. The values are 79, 80, 81 and 82.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code. `cloudflare.json` joins the store's file constants. A missing file is empty state.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `config, store, audit, grants: Cloudflare records and arm epochs`.

### Task 4: Minter enrolment and verification

**Files:**
- Create: `broker/internal/cfmint/manager.go`, `broker/internal/cfmint/minter.go`, `broker/internal/cfmint/manager_test.go`
- Create: `broker/internal/daemon/cloudflare.go`, `broker/internal/daemon/cloudflare_test.go`
- Modify: `broker/internal/daemon/daemon.go`:
  - The `broker` struct gains `cf *cfmint.Manager` and `cfAPI cfapi.Client`, the latter a test hook that defaults to `cfapi.NewHTTP(cfapi.DefaultBaseURL, nil)`.
  - `newBroker` builds the manager.
- Modify: `broker/internal/daemon/admin.go`:
  - `enrollmentTarget` accepts `enroll-cf-minter` with 1 argument.
  - `enroll` gets a new `case "enroll-cf-minter"`.
- Modify: `broker/internal/approve/payload.go`: `AdminNeedsSeal` includes `enroll-cf-minter`.
- Modify: `broker/cmd/opgate/admin_linux.go`, line 104 and line 124: the arg count, and stdin input.
- Modify: `broker/deploy/opgate-admin`. Add `enroll-cf-minter <name>`, with the token on stdin, allowed over `--ssh` like `enroll-token`. The name must pass `valid_name`.
- Modify: `tests/opgate_deploy_test.sh`.

**Interfaces:**
- Consumes: `cfapi.Client` (Task 1), `cfscope.NewDenier` (Task 2), and `store.CF`/`UpdateCF`, `config.Cloudflare` and `audit.CF` (Task 3).
- Produces:
  ```go
  type ArmState struct { Until time.Time; Epoch, AllEpoch uint64 }
  type Deps struct {
      API    cfapi.Client
      Store  *store.Store
      Sealed func(name string) ([]byte, error) // b.seal.Get; seal.ErrLocked when closed
      Config func() *config.Cloudflare         // nil when no [cloudflare]
      Arm    func() ArmState
      Log    func(audit.Event)
      Now    func() time.Time
  }
  func New(d Deps) *Manager
  func SealName(minter string) string // "cf-minter-" + minter
  func (m *Manager) Verify(ctx context.Context, minter string) (store.CFMinterStatus, error)
  func (m *Manager) Held(minter string) bool
  type Error struct { Word, Detail string } // returned by every serve and mint path
  ```
  `Verify` loads the minter, from memory or else through `Sealed`. It calls `API.Verify` and `API.PermissionGroups`, then builds a `Denier`. It stores the status and the group cache, then logs `cf-minter-verify`.
  - Failures set `Status` to `failed: <reason>`. A deny entry that doesn't match also sets `failed`, and minting from that minter is refused until a later verify passes.
  - An IP refusal sets `LastError` to the spec's text: `minter refused from <ip>; edit the minter's IP filter in the Cloudflare dashboard`. `<ip>` is the client IP, when known.
  - It holds the minter in memory only while the manager has a reason to (Task 6 onward). Verify alone doesn't keep it.
- Daemon:
  - The enrolment (`opgate-admin enroll-cf-minter <name>`) opens the seal with `enrollmentKey`, then runs `seal.Put(SealName(name), token)` and `cf.Verify`. It answers `minter saved` plus the verify status line. An unknown minter name refuses before anything is written.
  - At each daily arm (commitApply, when `p.Unlock.Arm > 0`), the daemon runs `go b.cf.Verify` for every configured minter that is enrolled (`seal.Has`). The seal is open at that moment, so the loads happen synchronously in commitApply and the network calls in the goroutine.

- [ ] **Step 1: Failing tests:**
  - `cfmint`:
    - `TestVerifyRecordsStatusAndGroups`.
    - `TestVerifyDenyMismatchFails`: the fake's groups lack `Billing Read`, so the status is `failed: deny-list entry "Billing Read" matches no permission group`.
    - `TestVerifyIPRefused`: the spec's text appears in `LastError`.
    - `TestMinterNeverLogged`: across all events written and all error strings, the minter value is absent.
  - daemon:
    - `TestEnrollCFMinter`: the admin path is approved, the sealed value exists, and the status is `active`.
    - `TestEnrollCFMinterUnknownName`.
    - `TestEnrollCFMinterPRFOnly`: in PRF-only mode, an approval without PRF output is refused, as `enroll-token` is.
    - `TestArmVerifiesMinters`.
  - shell: deploy `enroll-cf-minter main` passes stdin to sudo, and `enroll-cf-minter -x` is refused.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: enrol and verify Cloudflare minters`.

### Task 5: Project scope requests and approval

**Files:**
- Modify: `broker/internal/manifest/manifest.go`:
  - `Project` gains `Cloudflare json.RawMessage`.
  - `LoadFD` accepts a manifest with `secrets`, with `cloudflare`, or with both. A manifest with neither is refused.
- Modify: `broker/internal/daemon/handler.go`. The `Handle` manifest-load switch (`case "read", "inject", ...`) gains `"cf-token"`. Dispatch to `b.cfTokenOp`.
- Modify: `broker/internal/daemon/cloudflare.go`: `cfTokenOp` (queue half), `prepareCF` and `commitCF`.
- Modify: `broker/internal/daemon/web.go`:
  - `prepareApply` calls `prepareCF(ctx, plan)` and sets `needKey = true` when `len(p.CF) > 0`.
  - `commitApply` calls `commitCF(plan)` after `ResolvePending`.
  - `rowIdentity` gains `CFDigest`.
- Modify: `broker/internal/approve/payload.go`:
  - `Payload` gains `CF []CFDecision` and `CFRevoke []string`.
  - `canonPayload` gains `cf,omitempty` and `cf_revoke,omitempty`.
  - `Validate` counts them as components and checks their strings.
- Modify: `broker/internal/web/server.go`:
  - `selection` gains `CF map[string]cfSel \`json:"cf"\`` and `CFRevoke []string \`json:"cfRevoke"\``.
  - `build` and `summarize` handle `KindCFScope` rows.
  - `needsSealed` is true for CF rows.
  - `pendingView` gains `CF *cfPendingView \`json:"cf,omitempty"\``.
- Create: `broker/internal/web/cloudflare.go`, which holds the CF views, `cfLines` for summaries, and the `CFView` type.
- Modify: `broker/internal/web/static/app.js`, `app.css`. A CF pending row shows the project, the minter, and one line per group with its resources and broad marks (marked like sensitive rows). It has a mode choice: `Daily` is the only option until Task 13.
- Test: `broker/internal/manifest/manifest_test.go`, `broker/internal/approve/payload_test.go`, `broker/internal/daemon/cloudflare_test.go`, `broker/internal/web/server_test.go`

**Interfaces:**
- Consumes: `cfscope.Parse`, `ForProject`, `DeniedByName`, `Lines`, `Resolve` and `Digest` (Task 2); `store.CFScopeApproval` and `Pending.CF*` (Task 3); `cf.Verify` and the group cache (Task 4).
- Produces:
  ```go
  // approve
  type CFDecision struct { ID, Kind, Project, Minter, Digest, Mode, Vault string; Lifetime time.Duration } // Kind "scope" | "change"
  // rpc: Req.Op "cf-token", Args [] (project token) or ["change", <id>] (Task 9)
  // daemon
  func (b *broker) cfTokenOp(ctx context.Context, caller audit.Caller, req rpc.Req, p *manifest.Project) rpc.Resp
  ```
- `cfTokenOp` (queue half), in order:
  1. No `[cloudflare]` or unknown minter: `not_found`, detail `no Cloudflare minter "<name>"`.
  2. Parse the scope and run `ForProject`.
  3. Static deny check: `scope_denied`, detail `permission group "<name>" is never granted`.
  4. If the minter has a group cache, run the name check: an unknown name gives `scope_unsupported`.
  5. Approved scope for `p.Root` with an equal `Digest`: continue to serving (Task 6). This task answers `locked`, detail `daily mint arrives in a later step`, behind a test-only seam.
  6. An approved scope with a different `Digest`: queue a `cf-scope` row and answer `scope_changed`, detail `the manifest's cloudflare entry differs from the approved scope; approval requested`, with `RequestID` and the page link.
  7. No approved scope: queue the row and answer `not_approved` with `RequestID`, as ref rows do. `--wait` works through the existing `addWaiter` and `waitFor`.
  - The row has `Kind: KindCFScope`, `Project: p.Root`, `CFMinter`, `CFScope: Canonical()`, `Digest: Digest()`, `Origin: caller.Remote`, `Reason`, and `DenyKey: remoteDenyKey(origin, "cf:"+p.Root)`.
- Approval:
  - The page selection sends `cf: {"<id>": {"mode": "daily"}}`. `build` adds a `CFDecision{ID, Kind: "scope", Project, Minter, Digest, Mode: "daily"}` and requires that the row's `Digest` equals the decision's.
  - `prepareCF` (under `b.mu`, inside `applyBudget`):
    - It loads each minter with the seal open and runs `Verify` when the group cache is missing.
    - It resolves the scope (`Resolve`, with `ZoneID` through the minter).
    - It refuses the approval, with the `cfscope.Error` detail, on any error.
  - `commitCF`:
    - It replaces any approved scope for the project with a `CFScopeApproval` that carries the resolved `Policies`.
    - It logs `cf-scope-approve` with the scope summary (`Lines` joined, at most 300 runes).
    - It answers waiters. A scope that replaces an older one also marks that project's daily tokens for deletion (Task 7's `Lock` by project), so a narrower scope takes effect at once.
- Revoke: the page's Approved scopes section sends `cfRevoke: [<project>]` with Action `revoke`. `prepareApply` removes the approvals, logs `cf-scope-revoke`, and deletes the project's daily tokens.
- Deny uses the existing `b.deny` path unchanged.

- [ ] **Step 1: Failing tests:**
  - manifest: `TestManifestCloudflareOnly`, `TestManifestNeitherRefused`.
  - payload: `TestCanonCFOmitEmpty`. A payload without CF fields is byte-identical to the golden canonical bytes from before. `TestCanonCFSigned`: two payloads that differ only in a `CFDecision.Digest` differ.
  - daemon:
    - `TestScopeQueuedNotApproved`: the row has the digest and `cf-scope`, and the answer is `not_approved` with an ID.
    - `TestScopeDeniedNotQueued` (Review Focus 3): manifests naming `api tokens  write` and the group's ID each give `scope_denied`, and `store.Pending()` stays empty.
    - `TestScopeApproveResolves`: approve through the test page helper `f.approve`. The approval stores `Policies` with the resolved zone ID, and the audit has `cf-scope-approve`.
    - `TestScopeApproveUnknownZoneRefused`: the page gets the refusal, and the row stays pending.
    - `TestScopeChanged`: after approval, edit the manifest and get `scope_changed` with a new row. The old approval is still stored.
    - `TestScopeRemoteKey`: a remote caller's row has `Project` `remote:<name>:/p` and `Origin` set.
    - `TestScopeRevoke`.
  - web:
    - `TestCFPendingView`: groups, resources by name, broad marks.
    - `TestCFSummaryLines`: the confirmation lists every group and resource.
    - `TestCFDigestMismatchRefused`: a stale row selection gets a 400.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the server side, then the page.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: Cloudflare project scope requests and approval`.

### Task 6: Daily mint and serve; `opgate cf run` and `cf token`

**Files:**
- Create: `broker/internal/cfmint/daily.go`, `broker/internal/cfmint/daily_test.go`
- Modify: `broker/internal/daemon/cloudflare.go`: the serve half of `cfTokenOp`.
- Modify: `broker/internal/rpc/protocol.go`: `Resp` gains `CF []CFStatus` (used by Task 8).
- Create: `broker/internal/client/cloudflare.go`, `broker/internal/client/cloudflare_test.go`
- Modify: `broker/internal/client/client.go`: `dispatch` gets a `case "cf"`, and `usage` lists `cf`.

**Interfaces:**
- Consumes: Tasks 3 to 5.
- Produces:
  ```go
  type Served struct { Token, AccountID, RecordID string; Expires time.Time }
  func (m *Manager) Daily(ctx context.Context, a store.CFScopeApproval) (Served, error)
  ```
  - `Daily` returns `cfmint.Error{"locked", "daily arm is off"}` when the arm is off.
  - It reuses a live record whose `ArmEpoch` and `AllEpoch` match and whose value is held in memory.
  - Otherwise it mints under a per-project mutex:
    - `Name` follows the Global Constraints.
    - `ExpiresOn` is the arm's `Until`.
    - `Policies` come from the approval.
  - It writes the record before returning: `Mode "daily"`, both epochs, and `Origin`. It also holds the minter in memory.
  - After the mint it re-reads `Arm()`. If either epoch moved, it deletes the new token and returns `locked`.
  - Errors:
    - Cloudflare unreachable or 5xx: `mint_failed`, detail `Cloudflare returned <status>` or `Cloudflare unreachable: <cause>`. There is no fallback.
    - A minter IP refusal: the spec's text.
    - A 4xx on a resource: `scope_unsupported` with Cloudflare's message.
  - Every mint logs `cf-mint`.
- The daemon serves `rpc.Resp{OK: true, Values: {"CLOUDFLARE_API_TOKEN": tok, "CLOUDFLARE_ACCOUNT_ID": acct}}` and logs `cf-serve` with the token ID. `Values` is how `run` already passes secrets, so the token is never in `Out`.
- Client:
  - `opgate cf run [--change <id>] -- <cmd> [args]` sends `cf-token`. It execs `<cmd>` with the two variables set. Inherited copies of the same names are dropped, as `run` already does.
  - `opgate cf token [--change <id>]` prints the token and a newline on stdout.
  - Both read `OPGATE_REASON` and support `--wait`.
  - `cf run` without `--` is refused (`unsupported`). So is a missing command.

- [ ] **Step 1: Failing tests:**
  - `cfmint`:
    - `TestDailyMintsOnceAndReuses`: the second call makes no new `POST` (`Calls`).
    - `TestDailyConcurrentMintOnce` (Review Focus 2): 8 goroutines get one `Live()` token and equal values.
    - `TestDailyNameAndExpiry`: the name is `opgate host-a proj daily 2026-12-08`, and the expiry equals the arm's end.
    - `TestDailyLockedDuringMint`: the fake's create hook bumps the arm epoch, so the result is `locked`, `Live()` is empty, and there's no record.
    - `TestDaily5xxNoFallback`: `FailNext(1, 502)` gives `mint_failed` with `502`.
    - `TestDailyScopeEnforced`: the served token can `Workers Editor` on `<worker-a>` and can't on `<worker-b>` (`cffake.Can`).
  - daemon:
    - `TestCFTokenServed`: arm, approve the scope, run `cf-token`, and get both `Values`, a `cf-serve` event, and no token value in the audit file.
    - `TestCFTokenLockedWithoutArm`.
    - `TestCFTokenRemoteCaller`: the account ID is set and the record has `Origin`.
  - client:
    - `TestCFRunSetsEnv`: a fake `Exec` captures the env. Both variables are present once each, and an inherited `CLOUDFLARE_API_TOKEN` is replaced.
    - `TestCFTokenPrints`.
    - `TestCFRunUsage`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite, including the darwin build.
- [ ] **Step 5:** Commit: `opgate: mint and serve daily Cloudflare deploy tokens`.

### Task 7: Lock, expiry, re-arm, cleanup and sweep

**Files:**
- Create: `broker/internal/cfmint/reconcile.go`, `broker/internal/cfmint/reconcile_test.go`
- Modify: `broker/internal/daemon/daemon.go`:
  - `run` starts `wg.Go(b.cfWorker)`.
  - `wake` kicks it.
  - At startup, after the listeners are up: if `!b.seal.RequirePRFEnabled()`, open the seal with the machine wrap, run `cf.Cleanup`, then `lockIdle`.
  - Shutdown runs `cf.Lock(ctx5s, "")` before `seal.Lock()`.
- Modify: `broker/internal/daemon/web.go` (`commitApply`, when `plan.needKey`) and `broker/internal/daemon/admin.go` (`enrollmentKey` after a successful open): call `b.cfSealOpened()`.
- Modify: `broker/internal/grants/grants.go`: `LockTarget("cf")` returns `Target{Kind: "cf"}`.
- Modify: `broker/internal/daemon/handler.go`: in `lock`, `target.Kind == "cf"` calls `b.cf.Lock(ctx, "")` outside `b.mu`, and logs `lock` with `Tier: "cf"`.

**Interfaces:**
- Produces:
  ```go
  func (m *Manager) Reconcile(ctx context.Context)                      // one pass
  func (m *Manager) Lock(ctx context.Context, recordID string) error   // "" = every daily and change token
  func (m *Manager) Cleanup(ctx context.Context) (remaining int)       // records plus orphans, for minters loadable now
  func (m *Manager) LoadForCleanup()                                   // with the seal open: hold every minter that has records
  func (b *broker) cfWorker()                                          // kick channel plus an hourly ticker, Reconcile on each
  func (b *broker) cfSealOpened()                                      // LoadForCleanup now, Cleanup in a goroutine
  ```
- Reconcile does the following, in order. Each deletion first sets `Deleting = true` in the record, which ends serving at once.
  1. Daily records whose `ArmEpoch` or `AllEpoch` differs from `Arm()`, or whose arm is off: delete them.
  2. Change records whose `AllEpoch` differs: delete them.
  3. Daily records whose epochs match but whose `Expires` differs from the arm's `Until` (a re-arm while armed): `Update` with the new expiry, then `Get`. If `expires_on` moved, log `cf-extend`. If not, or on a 4xx, set `ExpiryUpdate = "replace"`, mint a replacement, set `GraceUntil = now + 15m` on the old record, and log `cf-extend` with detail `replaced`.
  4. Records past `GraceUntil`: delete them.
  5. Once an hour: delete records past `Expires`, and retry deletes that failed.
  6. Drop from memory any minter with no daily or change records left.
- Each delete logs `cf-delete`. A failed delete keeps the record and the minter; the next pass retries it.
- Cleanup deletes every daily and change record for loadable minters. It then runs `List`, and deletes tokens whose name starts with `opgate <host-label> `, that have no record, and whose name has no ` stored ` segment.

- [ ] **Step 1: Failing tests:**
  - `TestLockArmDeletesDaily`: the record is gone, `Live()` is empty, and `cf-delete` was logged.
  - `TestLockThenRearmDeletesOld` (Review Focus 1):
    - Lock and re-arm before any `Reconcile`.
    - `Daily` mints a new token and never returns the old value.
    - After `Reconcile`, only the new token is live.
  - `TestArmExpiryDeletes`.
  - `TestRearmExtendsInPlace`: `Live()[0].ExpiresOn` equals the new end, and there's no new `POST`.
  - `TestRearmFallbackReplace`:
    - With `SetExpiryUpdate(false)`, a new token is minted and the minter's status says `replace`.
    - The old token is deleted only after `SetNow` passes 15 minutes.
  - `TestDeleteRetried` (Review Focus 4):
    - `FailNext(1, 503)` during Lock.
    - `Daily` returns `locked` or a fresh token, never the old one.
    - The record is kept, and `Held(minter)` is true.
    - The next hourly pass deletes it.
  - `TestLockAllDeletes` and `TestLockCF`: the `lock cf` op deletes daily tokens and leaves the arm on.
  - `TestMinterDroppedWhenIdle`.
  - `TestCleanupAtStartup`:
    - Records come from a previous broker, under machine wrap.
    - `Cleanup` deletes them and an orphan named `opgate host-a x daily ...`.
    - It keeps `opgate host-a x stored ...` and a token named `other`.
  - `TestCleanupDeferredUnderPRF`: records stay until the next approval opens the seal. Then they are deleted.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: Cloudflare tokens end with their unlock`.

### Task 8: Status line and page sections

**Files:**
- Modify: `broker/internal/daemon/handler.go`: the `status` case fills `Resp.CF` from `b.cf.Snapshot()`, filtered to the caller's origin.
- Modify: `broker/internal/client/status.go`: `FormatStatus(st grants.Status, kinds, modes map[string]string, cf []rpc.CFStatus, now time.Time) string`. Update its callers.
- Modify: `broker/internal/web/cloudflare.go` and `server.go`:
  - `Deps` gains `Cloudflare func() CFView` and `CFLock func(recordID string) error`.
  - `stateView` gains `Cloudflare *CFView \`json:"cloudflare,omitempty"\`` (nil when no minter is configured).
  - `lock` accepts `{"kind": "cf", "what": "<record id or empty>"}`.
- Modify: `broker/internal/daemon/web.go` `makePage`: wire both functions.
- Modify: `broker/internal/web/static/index.html`, `app.js` and `app.css`, for three sections:
  - Status: a Cloudflare group.
  - Minters.
  - Approved scopes, with Revoke.

**Interfaces:**
- Produces:
  ```go
  // rpc
  type CFStatus struct { Kind, Project, Change, Minter string; Expires time.Time } // Kind "daily" | "change"
  // cfmint
  type Snapshot struct { Tokens []store.CFToken; Minters map[string]store.CFMinterStatus; AwaitingCleanup int }
  func (m *Manager) Snapshot() Snapshot
  // web
  type CFView struct { Tokens []CFTokenView; Minters []CFMinterView; Scopes []CFScopeView; AwaitingCleanup int }
  ```
- UI copy, exactly:
  - Status line: `Cloudflare: <n> tokens, until <time>`, or `Cloudflare: off`. It appears only when the daemon reports any minter.
  - Page token row: `<project or change ID> · <minter label> · until <time>`, with a `Lock` button.
  - Awaiting cleanup: `<n> Cloudflare tokens awaiting cleanup`.
  - Minter row: `<label> · <kind> · <status> · expires <date>`. When set, a second line reads `Last failure: <text>`.
  - Approved scope row: `<project> · <minter> · <mode>`, then the scope lines, then `Revoke`.

- [ ] **Step 1: Failing tests:**
  - `TestStatusCFLine` (client).
  - `TestStatusCFOrigin` (daemon): a remote caller sees only its origin's tokens.
  - `TestStateCloudflareAbsent` (web): no `cloudflare` key without minters.
  - `TestStateCloudflareView`.
  - `TestLockCFRecord`: the page lock deletes one token and leaves the others.
  - `TestLockCFUnknownRecord`: 400.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the server side and the page.
- [ ] **Step 4:** Tests pass. Then check the page manually with Playwright, if the harness allows, at 390px and at desktop width, with a test daemon and `cffake`. Check the token row and its Lock button, a failed minter, and an approved scope with Revoke. Attach the screenshots to the task report.
- [ ] **Step 5:** Commit: `page, status: Cloudflare tokens, minters and approved scopes`.

### Task 9: Per-change tokens

**Files:**
- Create: `broker/internal/cfmint/change.go`, `broker/internal/cfmint/change_test.go`
- Modify: `broker/internal/daemon/cloudflare.go`: `cfRequestOp`, the `change` branch of `cfTokenOp`, and `commitCF` for `Kind "change"`.
- Modify: `broker/internal/daemon/handler.go`: the manifest-load switch and dispatch gain `"cf-request"`.
- Modify: `broker/internal/web/server.go` and `cloudflare.go`: `cfSel.Hours` for change rows, with chips from `config.Chips(row lifetime, row lifetime)`.
- Modify: `broker/internal/web/static/app.js`: the change row shows the reason, minter, groups, resources, broad marks and the lifetime chips.
- Modify: `broker/internal/client/cloudflare.go`: `cf request` and `--change`.

**Interfaces:**
- Produces:
  ```go
  func (m *Manager) MintChange(ctx context.Context, changeID string) error
  func (m *Manager) Change(ctx context.Context, changeID, project string) (Served, error)
  func (b *broker) cfRequestOp(ctx context.Context, caller audit.Caller, req rpc.Req, p *manifest.Project) rpc.Resp
  ```
- Request:
  - `Req.Op "cf-request"`, `Args [minter, hours]`, with the scope in `Stdin` (at most 16 KiB).
  - A project manifest is required: the caller's project key is the binding.
  - `hours` is a whole number from 1 to `ChangeMax` in hours. Anything else gives `bad_request`, detail `--hours must be 1 to <max>`. Without `--hours`, the client sends `ChangeDefault`.
  - Run the same static checks as Task 5.
  - Queue a `cf-change` row: `CFLifetime` is the hours, `Digest` is the sha256 of canonical scope + `\n` + minter + `\n` + hours, and `Origin` is `caller.Remote`.
  - Return `not_approved` with `RequestID` at once, whatever `--wait` says. The client says to use `opgate wait <id>`.
- Approval:
  - The owner may lower the hours: `CFDecision.Lifetime` must be at most `row.CFLifetime`, or it gets a 400. The page can't widen anything, because the scope comes from the row.
  - `commitCF` stores a `CFChange{ID: row.ID, Until: now + Lifetime, ...}` with the resolved policies, logs `cf-scope-approve` with `Change: id`, and holds the minter.
  - After commit, outside `b.mu`, it runs `go b.cf.MintChange(id)`. The name is `opgate <host-label> change <id>`. `ExpiresOn` is `Until`. The record has `Mode "change"` and `AllEpoch`. It logs `cf-mint`, or records `MintError`.
- Serve:
  - `cf-token` with `Args ["change", id]`.
  - The change must exist, and `change.Project == projectKey` of the caller. Otherwise the answer is `not_found`, detail `no Cloudflare change <id> for this project`.
  - Past `Until`: `expired`.
  - No live token and no value in memory: retry `MintChange` while within `Until`.
  - `CLOUDFLARE_ACCOUNT_ID` is set only when the scope names exactly one account.
- The daily arm ending leaves change tokens alone. Lock all and `lock cf` delete them (Task 7). The page Lock deletes one.

- [ ] **Step 1: Failing tests:**
  - `TestChangeRequestQueues`: the row has `cf-change`, and the answer is immediate with `RequestID`.
  - `TestChangeHoursBounds`: 0, 13 and `x` are refused.
  - `TestChangeApproveMints`:
    - Approve with hours 1.
    - `Live()` has `opgate host-a change <id>` with the expiry at the approval time + 1h.
    - `cf-mint` was logged.
  - `TestChangeShortenOnly`: hours above the row's are refused, and hours below are accepted.
  - `TestChangeBoundToProject` (Review Focus 5):
    - A local caller from `/other` gets `not_found`.
    - A remote caller `mac-dev` from the same path `/p` gets `not_found`.
    - The owning project gets the token.
    - `Calls("POST", ...)` shows one mint in total.
  - `TestChangeSurvivesArmEnd`: after locking the arm, the change token is still served.
  - `TestChangeLockAll`.
  - `TestChangeMintFailedRetry`: `FailNext(1, 502)` at approval. Then `cf token --change` mints, and its expiry is unchanged.
  - `TestChangeAccountEnv`: with two accounts there is no `CLOUDFLARE_ACCOUNT_ID`.
  - `TestCFRequestClient`: `-i scope.json`, and `-i -` reads stdin.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: per-change Cloudflare tokens`.

### Task 10: `minted_ip`

**Files:**
- Modify: `broker/internal/config/cloudflare.go`: parse `minted_ip`, which is absent, `"none"`, `"egress"`, or a list of CIDRs (`netip.ParsePrefix`, at most 16 entries).
- Create: `broker/internal/cfapi/egress.go`, `broker/internal/cfapi/egress_test.go`
- Modify: `broker/internal/cfmint/daily.go`, `change.go`, `reconcile.go`
- Modify: `broker/internal/cfmint/manager.go`: `Deps` gains `Egress func(ctx context.Context) (netip.Addr, error)`.

**Interfaces:**
- Produces:
  ```go
  const TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"
  func Egress(ctx context.Context, hc *http.Client, url string) (netip.Addr, error) // reads the "ip=" line; body capped at 4 KiB
  ```
- Rules:
  - CIDRs are always set as `IPIn`.
  - `egress` sets `IPIn` to `<ip>/32` (or `/128`) for local callers only. Remote callers' tokens get no filter, unless CIDRs are configured.
  - Before serving an egress-filtered token, the manager re-checks the IP, using a 5-minute cache. If the IP changed, it deletes the token, mints a new one, and records the IP on `CFToken.IP`. Add `IP string` to `store.CFToken`.
  - If the egress probe fails, the answer is `mint_failed`, detail `cannot learn this host's public IP: <cause>`. opgate never mints unfiltered as a fallback.

- [ ] **Step 1: Failing tests:**
  - `TestMintedIPParse`.
  - `TestEgressParse`: a good body, a body with no `ip=` line, and a 5 KiB body.
  - `TestMintedIPCIDRs`: the fake sees `IPIn`.
  - `TestEgressFilterLocalOnly`: a remote project's token has no filter.
  - `TestEgressChangeRemints`: the IP changes, and after 5 minutes on the clock the next serve mints anew and deletes the old token. Within 5 minutes the cached IP is used.
  - `TestEgressProbeFailsClosed`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code. The trace URL is injectable through `Deps.Egress`. Tests use an `httptest` server.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: client IP filters on minted Cloudflare tokens`.

### Task 11: `opgate cf draft`

**Files:**
- Create: `broker/internal/client/wrangler.go`, `broker/internal/client/wrangler_test.go`
- Create: `broker/internal/cfscope/draft.go`, `broker/internal/cfscope/draft_test.go`
- Modify: `broker/internal/client/cloudflare.go`

**Interfaces:**
- Produces:
  ```go
  // cfscope
  type WranglerConfig struct { Name string; Routes []string; Bindings []string; Envs map[string]WranglerConfig }
  var draftGroups = struct{ Editor, Routes string }{ /* owner probe 1 */ }
  func Draft(w WranglerConfig, env, minter string) (Scope, []string /* notes for stderr */)
  // client
  func readWrangler(dir string) (cfscope.WranglerConfig, error) // wrangler.jsonc, wrangler.json, then wrangler.toml
  ```
- `opgate cf draft [--env <name>] [--minter <name>]`:
  - Runs entirely on the client. It reads the config under the project root (`manifest.FindRoot`, else the working directory).
  - It prints the indented `cloudflare` JSON entry on stdout and the notes on stderr.
  - The minter defaults to `main`.
  - It sends no RPC and grants nothing.
- Mapping:
  - The `name`, or `<name>-<env>` with `--env`, gets `workers: {"<name>": [Editor]}`.
  - Each route's zone (`zone_name`, or the host of `pattern`, cut to its last two labels only when `zone_name` is absent, with a note saying so) gets `zones: {"<zone>": [Routes]}`.
  - Each `kv_namespaces`, `d1_databases`, `r2_buckets` or `queues` binding gets a note: `binding <kind> <name>: not needed to deploy; add its permission group only if the agent reads or writes it directly`.
  - JSONC: strip `//` and `/* */` comments outside strings, and trailing commas, before `json.Unmarshal`.

- [ ] **Step 1: Failing tests:**
  - `TestDraftTOML`, `TestDraftJSONC` (comments inside strings are kept), `TestDraftEnv`, `TestDraftRoutesZone`, `TestDraftBindingsNotes`.
  - `TestDraftNoConfig`: `not_found`, detail `no wrangler.toml, wrangler.json or wrangler.jsonc`.
  - `TestDraftRoundTrip`: the output parses with `cfscope.Parse`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite and the darwin build.
- [ ] **Step 5:** Commit: `client: opgate cf draft proposes a scope from wrangler config`.

### Task 12: Docs, skill, examples

**Files:**
- Modify: `broker/skill/opgate.md`:
  - A section `## Cloudflare`, covering `cf run`, `cf token`, `cf draft`, `cf request` + `opgate wait`, and the manifest `cloudflare` entry.
  - Four rows in the failure-word table: `scope_changed` 79, `scope_denied` 80, `scope_unsupported` 81 and `mint_failed` 82, each with what the agent does.
  - Never use `wrangler login`.
- Modify: `README.md`, `docs/how-it-works.md` (a section `## Cloudflare tokens`) and `docs/security-model.md` (a section `### Cloudflare minters`). The security section covers:
  - The subset rule.
  - PRF-only minter in memory.
  - The cleanup gap after a restart under `require_prf`.
  - The deny list, which fails closed.
  - That `egress` doesn't cover remote callers.
- Modify: `broker/deploy/README.md`:
  - Create a minter of each kind. An account minter needs Account API Tokens Write, Zone Read, and every group it will grant.
  - Optionally set the minter's IP filter.
  - `opgate-admin enroll-cf-minter <name>`.
  - Rollout steps 1 to 3 from the spec, including `wrangler logout` and `cf auth logout`.
- Modify: `broker/examples/items.toml`: a commented `[cloudflare]` block and minter, using placeholders.
- Modify: `CHANGELOG.md`.

- [ ] **Step 1:** Write the docs in the existing voice: plain, active and short. Use placeholders only. Grep the diff for 32-hex strings, hostnames and names: `git diff | grep -E '[0-9a-f]{32}'` must print nothing.
- [ ] **Step 2:** Run the whole suite.
- [ ] **Step 3:** Commit: `docs: minted Cloudflare tokens`.

### Task 13: Stored mode: approval, mint and the 1Password item

**Files:**
- Modify: `broker/internal/config/cloudflare.go`: `stored_tags` (default `["opgate", "cloudflare"]`), `stored_default = "90d"` and `stored_max = "365d"`. A max over 365 days is refused.
- Create: `broker/internal/cfmint/stored.go`, `broker/internal/cfmint/stored_test.go`
- Modify: `broker/internal/cfmint/manager.go`: `Deps` gains `Vault StoredWriter`.
- Create: `broker/internal/daemon/cfstored.go`, which implements `StoredWriter` with `opcli.Runner.Run` and the vault's `project` service-account token.
- Modify: `broker/internal/web/cloudflare.go`, `server.go` and `static/app.js`:
  - The mode choice gains `Stored`, with a vault picker and lifetime chips in days (30, 90, 180, 365, capped at `stored_max`).
  - `CFView` gains `ProjectVaults []VaultOption{ID, Label}`, built from vaults whose route set is `project`.
- Modify: `broker/internal/daemon/cloudflare.go`:
  - `commitCF`, for `Mode "stored"`, validates that `Vault` is a configured project vault, then runs `go b.cf.Stored(ctx, project)`.
  - `cfTokenOp` answers `unsupported` for stored projects, with the detail in Rulings.

**Interfaces:**
- Produces:
  ```go
  type StoredWriter interface {
      Create(ctx context.Context, vaultID string, item StoredItem) (itemID string, err error)
      Update(ctx context.Context, vaultID, itemID string, item StoredItem) error
      Delete(ctx context.Context, vaultID, itemID string) error
  }
  type StoredItem struct { Title, Credential, Notes string; Tags []string }
  func (m *Manager) Stored(ctx context.Context, project string) error // mint plus create or update the item; records StoredItem on the approval
  ```
- The item:
  - Category `API Credential`. Title `Cloudflare token: <project base>`. The token is in `credential`.
  - `notes` holds `project: <project>\nminter: <minter>`. The tags are the configured `stored_tags`.
  - It is written with an item JSON template on stdin (`op item create --vault <id> -`), never with the token on argv.
  - opgate writes or edits only the item ID it recorded. No RPC op reaches `StoredWriter`.
- The token:
  - The name is `opgate <host-label> <project> stored <date>`. `ExpiresOn` is the approval time plus the lifetime.
  - The record is `Mode "stored"`, and it isn't touched by Lock, epochs or cleanup.
- The page shows the created item's ref under the approved scope, so the owner or agent can add it to `secrets`.

- [ ] **Step 1: Failing tests:**
  - `TestStoredConfigDefaults`. `TestStoredMaxRefused`, which uses `366d`.
  - `TestStoredApproveCreatesItem`:
    - A fake `StoredWriter` captures the item.
    - The credential equals the minted value, and `Live()` has a `stored` name.
    - The value appears only in the writer call, never in records or audit.
  - `TestStoredSurvivesLockAndCleanup`: Lock all, then `Cleanup`, and the token is still live.
  - `TestStoredVaultMustBeProject`: a shared vault ID is refused at approval.
  - `TestStoredNoArgvSecret`: with `opcli` and `testdata/fake-op` recording argv, the token is absent from argv.
  - `TestCFTokenStoredUnsupported`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: stored-mode Cloudflare tokens in a project vault`.

### Task 14: Stored mode: refresh and revoke

**Files:**
- Modify: `broker/internal/cfmint/stored.go` and `reconcile.go`
- Modify: `broker/internal/daemon/web.go`. Revoking a stored scope deletes the token, and then the item.
- Modify: `broker/skill/opgate.md`, `docs/how-it-works.md` and `broker/deploy/README.md`: a short Stored mode section.

**Interfaces:**
- Consumes: Task 13.
- Rules:
  - On each reconcile pass while the arm is on (the seal is open, so the project token loads): a stored token with less than 20% of its lifetime left is refreshed. opgate mints a replacement, updates the same item, deletes the old token, and logs `cf-mint` and `cf-delete`.
  - A failed item update deletes the new token and keeps the old one, so the item never holds a dead token.
  - Revoke deletes the token, then the item, and logs `cf-scope-revoke`.
  - A failure on either delete keeps the approval, marked `revoking`, and the hourly pass retries it.

- [ ] **Step 1: Failing tests:**
  - `TestStoredRefreshAt20Percent`: at 79% of the lifetime elapsed nothing happens. At 81%, a new token is created and the item is updated with the new value. Then the old token is deleted.
  - `TestStoredRefreshNeedsArm`: with the arm off, nothing happens.
  - `TestStoredRefreshItemFailKeepsOld`.
  - `TestStoredRevoke`: the token and the item are gone, in that order.
  - `TestStoredRevokeRetry`.
- [ ] **Step 2:** Run the tests and see them fail.
- [ ] **Step 3:** Implement the code and the docs.
- [ ] **Step 4:** Tests pass. Run the full suite.
- [ ] **Step 5:** Commit: `opgate: refresh and revoke stored Cloudflare tokens`.

---

## Owner's end-to-end check (after the plan is built; not run by an implementer)

Run this once against a real account, with each minter kind (account, then user):

1. Enrol the minter with `opgate-admin enroll-cf-minter main`. The page's Minters section shows it as active.
2. In a test project, run `opgate cf draft > /tmp/cf.json`, paste the entry into `.agents/vault.json`, and run `OPGATE_REASON=deploy opgate cf run -- wrangler deploy`. Approve the scope on the page in daily mode. Run it again and see the deploy succeed.
3. With `opgate cf token`, confirm that the token can't deploy or edit a second Worker: `wrangler deploy` in another project, using `CLOUDFLARE_API_TOKEN=<that token>`, fails with an authorization error.
4. Lock the arm on the page. The dashboard no longer lists the token, and `opgate cf token` answers `locked`.
5. Run `opgate cf request --minter main --hours 1 -i dns.json` with a DNS Write scope on one zone, approve it, and edit one DNS record with `opgate cf run --change <id> -- <a DNS edit>`. Lock the change token from the page, and confirm that it is gone in the dashboard.
6. Restart opgate while a daily token is live. Under machine wrap, it is deleted at startup. Under `require_prf`, the page shows `1 Cloudflare tokens awaiting cleanup` until the next approval.
7. Then run the spec's rollout: move the remaining projects, run `wrangler logout` and `cf auth logout`, and remove any Cloudflare tokens kept in plain files.
