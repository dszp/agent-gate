# Changelog

This file records notable changes to agent-gate and opgate. Versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version can change configuration or behaviour, and its entry says what to check before upgrading.

Each release is a signed annotated tag, `vX.Y.Z`, made with opgate's own git tag signing. To check a tag, run `git tag -v vX.Y.Z`. To install a release, pass the commit the tag points to: `git rev-parse vX.Y.Z^{commit}`.

## Unreleased

This release adds minted GitHub App tokens and a security fix for admin requests. Read each section's **Before upgrading** list.

### Minted GitHub App tokens (new)

- opgate can mint GitHub App installation tokens for agents, so the owner can run `gh auth logout` and remove stored GitHub credentials from the host. A minter, one installation of one app, is configured under `[github.minter.<name>]` in `items.toml` and enrolled with `opgate-admin enroll-gh-minter <name>`, which reads the app's private key on stdin. GitHub stays off until a minter is configured.
- **Project tokens.** A project declares its repositories and permissions under a `github` key in `.agents/vault.json`. The owner approves the scope once, and opgate then serves tokens for it while the daily arm is on. `opgate gh draft` proposes an entry from the git remotes.
- **Per-change tokens.** `opgate gh request --minter <name> --hours <n> -i scope.json` asks for a token of its own, for other repositories or for `workflows`, `environments` or `actions` write. It also works outside a project.
- **git and gh.** `opgate gh git-credential` is a git credential helper for `https://github.com`. `opgate gh run -- <command>` and `opgate gh token` serve `gh` and other tools.
- **Revocation.** `opgate lock gh`, `lock all`, the end of an arm or window, and a clean stop revoke tokens at GitHub. After a crash, opgate revokes them the next time its sealed store opens.
- A minter's "Last mint failure" clears at its next good mint, so the page shows it red only while minting is failing.
- Administration, organization-level permissions, `secrets`, and any permission opgate doesn't list are refused with `scope_denied`.
- `opgate status` and the page gain a GitHub section. Failure words are the Cloudflare ones.
- **Linked worktrees.** A project command run in a git worktree with no manifest above it now uses the main checkout's manifest. `opgate cf draft` still reads the wrangler config of the tree you are in.
- **Cloudflare and secret commands in linked worktrees.** `opgate cf` and the secret commands, such as `opgate read`, `opgate run` and `opgate inject`, now resolve a linked worktree to the main checkout's manifest and run as the main checkout's project. Cloudflare minting is unchanged.
- See [`broker/deploy/README.md`](broker/deploy/README.md#12-add-github-minters-optional).

**Before upgrading:**
- `opgate-admin install <commit>` replaces only the Go binary. This release adds the admin verb `enroll-gh-minter`, so after you install it, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout.
- The item name `gh` is now reserved. If `items.toml` has an item named `gh`, rename it, or opgate does not load the items.
- A command in a linked worktree that answered `no_manifest` now runs as the main checkout's project, with that project's approvals.

### Approval page

- Approved refs, Approved Cloudflare scopes and Approved GitHub scopes start folded, with the count in the heading. The page polls without closing a section you opened.
- In Status, the Cloudflare and GitHub groups fold behind one line ("8 live tokens") once they have more than five rows; the line counts any rows that need attention, and an opened group stays open across refreshes.
- Presets are listed above Sensitive items.
- [Approval page examples](docs/client-approval-examples.md#github) has GitHub screenshots, made with the screenshot server and `OPGATE_SCREENSHOTS_GITHUB=1`.

### Security fixes

- **A queued admin request no longer goes to `decisions.jsonl`.** Anyone with the `deploy` key can queue admin requests, and each one was copied there, so an agent holding that key could rotate the owner's decisions off disk at up to 30 events a minute. Queued requests now stay in `audit.jsonl` only. Approving a request and the operation that runs are still decisions.

**Before upgrading:**
- The page's Activity section no longer lists queued admin requests; the Pending section still shows them while they wait. Scripts that read `admin-request` events from `decisions.jsonl` must read `audit.jsonl`.

## 0.2.1 — 2026-12-28

This release lets opgate serve fields in the 1Password app's default "add more" section. Read **Before upgrading**.

### Fixes

- **Fields in the 1Password app's default section can be served.** The app puts a custom field added without a named section in a section whose ID is `add more`. opgate refused every form of such a ref: `op://<vault>/<item>/<field>` answered `unavailable`, and the `op://<vault>/<item>/add more/<field>` form that `opgate ref-id` printed answered `name_ref`. A section now appears in a reference only by its generated 26-character ID. A field in any other section is named by its ID alone, which `ref-id` prints and `ref-id --rewrite` converts to. A field ID found in more than one such place, or also used in a section with a generated ID, is refused as `ambiguous`, so adding a field can never take over a ref.
- A ref refused as `name_ref` only because of its section says which form to use. A field ID that 1Password returns in a form a reference can't hold answers `unsupported` with that reason, not `unavailable`.

**Before upgrading:**
- Approvals and manifests need no change: no approval could be recorded for such a field before. An approved ref without a section now also serves a field with that ID in a section without a generated ID, if no other field has the ID there. Refs naming a section by its 26-character ID mean what they did.
- Files that hold the `add more` form from `ref-id` need `opgate ref-id --rewrite <file>` once.

## 0.2.0 — 2026-12-26

This release adds minted Cloudflare tokens and fixes the findings of two security reviews. Read each section's **Before upgrading** list.

### Minted Cloudflare tokens (new)

- opgate can mint Cloudflare API tokens for agents, so the owner can run `wrangler logout` and `cf auth logout` and remove `wrangler login` from the host. A minter, a Cloudflare token that can only create other tokens, is configured under `[cloudflare.minter.<name>]` in `items.toml`, enrolled with `opgate-admin enroll-cf-minter <name>`, and sealed like a service-account token. Cloudflare stays off until a minter is configured; with none, the page and `opgate status` look as before.
- **Deploy tokens.** A project declares the access it needs under a `cloudflare` key in `.agents/vault.json`. The owner approves the scope once, with every permission group and resource named and broad grants marked. `opgate cf run -- <command>` and `opgate cf token` then mint a token for it while the daily arm is on. The token ends with the arm.
- **Per-change tokens.** `opgate cf request --minter <name> --hours <n> -i scope.json` asks for a token of its own for wider work. Only the requesting project can use it, with `--change <id>`. It has its own Lock button and outlives the daily arm.
- **`opgate cf draft`** proposes a scope from `wrangler.jsonc`, `wrangler.json` or `wrangler.toml`. It grants nothing.
- **Stored mode** writes a longer-lived token (90 days by default, 365 at most) to an item in a project vault, and refreshes it while the daily arm is on. `lock` doesn't delete it; revoking the approval does.
- **IP filters.** A minter's `minted_ip` sets a client IP filter on its tokens: `"none"`, a list of CIDRs, or `"egress"` for this host's public address.
- A reload can't remove a minter, or change its kind or account, while something still uses it. If opgate starts with such a config, it keeps the records, mints nothing and sends no delete through the changed minter, logs `cf-minter-missing` and shows the minter on the page until the minter is restored. It drops a record no minter reaches once the token has expired.
- **Deploy tokens are account-level.** `opgate cf draft` emits `"account": ["Workers Scripts Write"]` and `Workers Routes Write` on each routed zone. The grant covers every Worker in the account. Cloudflare refuses the per-Worker form opgate built (400 "Token creation request was rejected"), so a scope with a non-empty `workers` key is refused with `bad_request` naming the replacement. A dashboard-built per-Worker token names the Worker as `com.cloudflare.edge.worker.script.<script id>` (the Worker's 32-hex ID) under the account resource and needs four permission groups that minters can't grant yet; that is the path to per-Worker scopes later.
- `opgate cf draft` no longer says every binding needs no permission. A D1 binding with no `database_id` makes wrangler look the database up through the API at deploy, which fails with Authentication error 10000; the note says to add `database_id` or "D1 Read" to `account`.
- `opgate cf run` and `opgate cf token` answering `scope_changed` now print the new request's ID and its approval link, as `not_approved` does.
- A built-in deny list refuses permission groups for API tokens, account membership, billing and user identity.
- New failure words: `scope_changed` (exit 79), `scope_denied` (80), `scope_unsupported` (81) and `mint_failed` (82). `opgate lock cf` deletes every daily and per-change token; `lock all` includes it. `opgate status` gains a `Cloudflare` line.
- See [`docs/how-it-works.md`](docs/how-it-works.md#cloudflare-tokens), [`broker/deploy/README.md`](broker/deploy/README.md#11-add-cloudflare-minters-optional) and [Cloudflare minters](docs/security-model.md#cloudflare-minters).

**Before upgrading:**
- `opgate-admin install <commit>` replaces only the Go binary. This release adds the admin verb `enroll-cf-minter`, so after you install it, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout. Until you do, the admin tool answers `unknown command: enroll-cf-minter`.
- The item name `cf` is now reserved. If `items.toml` has an item named `cf`, rename it, or opgate does not load the items.
- Per-change tokens record the IP filter they were minted with. A per-change token minted by a build from before this check has no recorded filter, so its first use after the upgrade ends it; request a new change. Changing a minter's `minted_ip`, including reordering its CIDRs, also ends live per-change tokens, and daily tokens mint again.
- With `minted_ip = "egress"`, the probe's address family can differ from the one the client tool uses, and the `/32` or `/128` filter then refuses the token. Use CIDRs that cover both families. `"egress"` doesn't cover remote machines.
- Cloudflare's own `cf` CLI keeps an OAuth login besides wrangler's. Run both `wrangler logout` and `cf auth logout`; both read `CLOUDFLARE_API_TOKEN`.
- Some Cloudflare details were written from documentation and are unverified against a live account: the Workers permission group names, the text of a refused resource, and the 1Password API Credential field IDs. A live account confirmed that the deny-list groups appear in an account minter's listing and that code 9109 is the IP-refusal code. Cloudflare also returns 9109 for a bad or revoked token, so opgate reads the message as well: only "Cannot use the access token from location" is an IP refusal. [Before first use, verify](broker/deploy/README.md#before-first-use-verify) lists them.

### Security fixes

- **Serves have their own audit file.** Every secret, signature and Cloudflare token served now goes to `/var/log/opgate/serves.jsonl` as well as `audit.jsonl`. `decisions.jsonl` keeps only what the owner decided (approvals, unlocks, revokes, locks, admin events). An agent using a standing grant could fill `decisions.jsonl` with serve records and rotate the owner's decisions off disk; it can now rotate only serve records.
- **A repeated `opgate lock cf` writes nothing** when there is nothing to delete, so it can't be used to fill `decisions.jsonl` either.
- **`lock cf` and `lock all` say when a token can't be deleted.** After a restart under `require_prf`, they answered success while deleting nothing. They now exit `unavailable` with the number of tokens still waiting, and `opgate status` and the page show "N tokens awaiting cleanup". `lock all` waits for the Cloudflare deletes before it answers.
- **A Cloudflare token is served only with its audit record written.** If the record can't be written, the serve fails with `internal`.
- **Grants end on time after a suspend.** Grant expiry used Go's monotonic clock, which stops while the machine sleeps or the VM is paused, so a grant could outlive its end by the length of the pause. Expiry now compares wall-clock time.
- **The build verifies the module cache.** `opgate-admin install` runs `go mod verify` against `/var/lib/opgate-build/modcache` before every build and refuses to build if it fails.
- **`ref-id` needs Daily Arm or open access.** It returned no values but confirmed that guessed vault, item and field names existed, with no grant at all. It now needs the daily arm or the caller's open access, checked before any vault name is looked up. In a sensitive vault it resolves no vault or item name (`name_ref`); a field name in an ID ref resolves only from a project the item lists, while the item is unlocked. Each caller can look up 256 refs a minute.
- **Extending a daily Cloudflare token keeps its IP filter.** The extension re-sent the filter and policies that Cloudflare returned, so a response read in part could drop the filter. It now sends the filter recorded at mint and the approved policies, and extends in place only while the token's own approval stands. Otherwise it replaces the token.
- **The owner's lock gets through a full connection limit.** Agents share the owner's 16 connections; an agent holding them all refused `opgate lock` from the shell. A few connections past the limit are now read briefly and served if they ask for a lock. An agent that keeps opening connections can still crowd a lock out; the page's Lock buttons don't use the socket.
- **The old gates hand `openssl` the passphrase on a pipe** (`-pass fd:3`), not in its environment. Blobs enrolled before this still open.
- **`1p lock <profile>` validates the profile name**, and the gates read expiry files as plain numbers. A crafted expiry file was evaluated as shell arithmetic.

**Before upgrading:**
- This release changes `opgate-admin`. After `opgate-admin install <commit>`, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout.
- `go mod verify` must pass against the build's module cache. If it fails, reseed the cache as step 3 of `broker/deploy/README.md` describes.
- Agents that ran `opgate ref-id` with nothing armed now get `locked`. A ref-id that names a sensitive vault or item by name now gets `name_ref`; give agents the ID ref instead.
- Daily Cloudflare tokens minted before this release record no approval digest. The first re-arm replaces each one instead of extending it.
- Scripts that read serve events from `decisions.jsonl` must read `serves.jsonl`.

### Other fixes

- The socket accepts project paths up to 256 characters, up from 64, so projects in deep folders can request a scope.
- The approval summary is prepared again when a ticked request's display changes, such as a label resolved after the page loaded, and Approve waits for the new summary.
- A failed page refresh no longer leaves "Failed to fetch" on screen after later refreshes succeed.
- A stored Cloudflare token's name date is compared in UTC.

## 0.1.0 — 2026-12-05

This is the first tagged release. It covers everything built up to this date.

### Remote machines (new)

- A Mac or another machine uses this host's opgate over OpenSSH. Each machine has a system user `opgate-r-<name>` whose only key runs `opgate relay`, and a `[remote.<name>]` entry (`uid`, `label`) in `opgate.toml`. The client sends requests over SSH when `OPGATE_REMOTE=<ssh host alias>` is set. It shares one connection by default (`OPGATE_REMOTE_SHARE`, `OPGATE_REMOTE_PERSIST`).
- Each machine's projects are named `remote:<name>:<path>`. In an item's `projects`, `*` matches local projects only. Open access, pending rows, deny cooldowns and approval-wait slots are kept separate per machine.
- The page has a tab for each machine. The approve and deny bar acts only on the active tab.
- The client builds for macOS (`GOOS=darwin`). There, `serve`, `admin` and `relay` say that they run only on Linux.
- Removing or changing a machine's entry ends its open-access window and withdraws its pending requests.

**Before upgrading:**
- Every `projects` entry in `items.toml` must be `*`, an absolute path or a `remote:` form. Otherwise opgate does not load the items.
- A caller whose UID has no `/etc/passwd` entry is now refused with `caller account unknown`.
- `max_waiters` now applies to each machine separately.

### Git tag signing

- A `git-sign` item signs annotated git tags in the `git` namespace. Each tag needs its own approval on the page, which shows the tag name, the object, the tagger and the first line of the message. Commits and any other data are refused.
- The client acts as `opgate git-sign` when it is called as `opgate-git-sign`, for git's `gpg.ssh.program`.

### Waiting for a decision

- `opgate wait <request-id>...` exits when the owner decides on queued requests, so agents don't need to poll.

### Requests and refs

- Agents ask for an unlock with `opgate request-unlock <name>`, and every queued request prints its own link to the page.
- `item create` and `item edit` take a JSON template on stdin.
- Refs in project manifests and in `items.toml` may name the field. `ref-id` converts name refs to ID refs, and `--keep-field` keeps field names.
- Refs that a project's manifest doesn't list are served under open access.

### The opgate broker

- opgate runs as its own user. It holds the 1Password service-account tokens and SSH keys, sealed with machine and passkey PRF wraps.
- Agents ask over a Unix socket for one secret, one SSH signature or one allowed 1Password operation.
- The owner approves with a passkey on a page served from opgate's tailnet name. The page has a one-step approve bar, a settle wait for requests that arrive late, a deny cooldown, live updates, and optional browser and Pushover notifications.
- The unlocks are the daily arm, open access, sensitive items, budget and per-use items, presets and SSH groups.
- opgate keeps an audit log and a decisions log.
- Root runs `opgate-admin` for installs (built from source in a bubblewrap sandbox), config changes and token enrolment. Each needs a passkey approval. A `deploy` SSH account offers the same operations through a forced command.
- `1p` and `gate-ssh` use opgate whenever it can be reached.

### Passphrase gates

- `unlock` and `lock` work over a gate registry. The gates are `ssh` (a dedicated ssh-agent, used by `gate-ssh`), `1p` (1Password service accounts, with an allowlist of verbs) and `secret` gates (a 1Password ref with an encrypted fallback copy).
- `unlock all` asks for each passphrase one after another.
