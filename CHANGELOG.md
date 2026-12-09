# Changelog

This file records notable changes to agent-gate and opgate. Versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version can change configuration or behaviour, and its entry says what to check before upgrading.

Each release is a signed annotated tag, `vX.Y.Z`, made with opgate's own git tag signing. To check a tag, run `git tag -v vX.Y.Z`. To install a release, pass the commit the tag points to: `git rev-parse vX.Y.Z^{commit}`.

## Unreleased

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
