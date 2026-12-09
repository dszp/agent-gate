# opgate: minted Cloudflare API tokens

Status: built; the decisions made during the build are recorded at the end. Date: 2026-12-08. Replaces the "Cloudflare
tokens" bullet under Phase 2 of `2026-11-29-opgate-broker-design.md`.

## Why

An owner who deploys Workers with wrangler usually stays logged in with
`wrangler login`. That OAuth login keeps a long-lived refresh token in the
owner's home and carries every permission the owner has in every account.
Any agent running as the owner can read it, so a coding agent asked to
deploy one Worker can also edit DNS, Access policies or another project's
Workers.

Cloudflare tokens can now be narrowed to what one job needs. Since
2026-09-15, account-owned tokens can be scoped to specific Workers, and
wrangler deploys with such a token through `CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID`. Tokens also carry an expiry (`expires_on`) and an
optional client IP filter, both enforced by Cloudflare.

opgate already holds credentials behind its own Unix user and approves
unlocks with a passkey. This design has opgate hold a token-minting token
and mint narrow, short-lived tokens on demand, so the owner's wrangler
login can be removed.

## Goals

- **Project deploy tokens.** A project's token can deploy only that
  project's Workers and touch only the resources those Workers use. It is
  served whenever the daily arm is on, so routine deploys need no extra
  approval.
- **Per-change tokens.** For wider work (DNS, Access, tunnels), an agent
  proposes a scope and a lifetime in hours. The owner sees exactly what
  would be granted, in plain names, and approves it with a passkey.
- No token outlives the unlock that produced it. Locking deletes the tokens
  that the lock covers.
- Every mint, expiry change, deletion and serve is in the audit log.
- Works with account-owned tokens (the default) and with user-owned tokens,
  so owners can choose per minter.

## Non-goals

- Unattended use. Every token traces back to an unlock the owner approved
  that day. Stored mode (below) refreshes tokens only while the owner is
  armed.
- Replacing Cloudflare's own permission model. opgate passes through
  Cloudflare's permission groups and resource identifiers; it adds a deny
  list and readable names, not a new vocabulary.
- Managing the owner's Cloudflare account (members, billing, settings).

## Anti-goals (would make this a failure even if it works)

- The minting token reaching any caller. It is never served, printed or
  written outside opgate's sealed store.
- An agent widening its own deploy token by editing a file in its repo.
- A minted token that keeps working after the owner locks it.
- A per-change scope that includes a denied permission group, however the
  request is phrased.
- Approval pages the owner clicks through by reflex. A per-change request
  shows every permission group and resource, and marks broad ones.

## Constraints

- **A minted token can't exceed its minter.** Cloudflare refuses a token
  whose permissions exceed those of the token that creates it. The minter
  bounds everything opgate can grant.
- **Two minter kinds.**
  - `account`: an account-owned token with "Account API Tokens Write"
    (dashboard label "Account API Tokens Edit"). It mints account-owned
    tokens at `/accounts/{account_id}/tokens`. Minted tokens don't depend
    on any user staying a member. One minter per account.
  - `user`: a user token created from the "Create additional tokens"
    template ("API Tokens Write"). It mints user tokens at `/user/tokens`,
    which can span every account the user belongs to. It can grant anything
    its user can do, so the deny list matters more. Some APIs, such as the
    Workers Builds API, accept only user tokens.
- **Client IP filtering of the minter.** If the owner restricts a minter to
  the host's public IP and that IP changes, Cloudflare refuses the minter
  until the owner edits its IP filter in the dashboard (the token value
  doesn't change). A minter can't repair its own filter from a refused
  address. opgate reports this case plainly (see Errors).
- **Restart locks everything.** opgate keeps unlocks in memory only. After
  a restart no daily arm or per-change unlock exists, so every daily or
  per-change token minted before the restart must be deleted.
- **Public repository.** Examples use placeholders only.

## Approaches considered

1. **Build it into opgate (chosen).** The broker gains a Cloudflare client.
   It reuses the passkey approval, the daily arm, Lock and Lock all, the
   sealed store and the audit log unchanged. Cloudflare support stays
   inactive until a minter is configured.
2. **A separate minting daemon** with its own user and socket, asking
   opgate for decisions. This keeps Cloudflare code out of the broker, but
   adds a second daemon, a second state store and a protocol for passing
   arm, lock and approval events between them. Approach 1 gets the same
   opt-out from configuration.
3. **A Cloudflare Worker that mints behind Access (dropped).** Either it
   needs its own approval system, or opgate needs a credential to call it,
   and that credential would in effect be another minting token.

## What gets built

### Minters

A minter is configured in `items.toml` and its token is enrolled into the
sealed store:

```toml
[cloudflare.minter.main]
kind = "account"              # or "user"
label = "Cloudflare: main account"
account_id = "<account-id>"   # required for kind = "account"
```

- Enrolment uses the existing admin path: `opgate enroll-cf-minter <name>`
  reads the token on stdin, as root, as `opgate`, or through the deploy SSH
  forced command with a page approval that names the minter. The same
  sealing and PRF rules as `enroll-token` apply.
- On enrolment and at each daily arm, opgate verifies the minter
  (`/accounts/{id}/tokens/verify` or `/user/tokens/verify`) and records its
  status and expiry. The page shows a minter that fails verification.
- The minter is held in the sealed store, not in a 1Password vault. Daily
  mode must mint under the daily arm alone, and the daily arm doesn't open
  the `sensitive` vault.
- **The minter follows the same sealing rules as every other sealed value,
  including PRF-only** (the owner's decision, 2026-12-08). To delete tokens
  while the seal is closed, opgate keeps the decrypted minter, and only the
  minter, in memory for as long as any daily or per-change token it minted
  is live. That covers Lock, retrying a failed delete, and per-change
  tokens that outlast the daily arm. Once the minter's last token has been
  deleted or has expired, opgate drops the minter from memory.
- **After a restart** the minter is gone from memory. If the seal can open
  without a passkey (machine wrap, before `require_prf`), opgate deletes
  the leftover tokens at startup. Otherwise it keeps their records and
  deletes them the next time the seal opens (the next arm, unlock or
  approval). Until then Cloudflare's own expiry ends them: at the latest
  when the daily arm would have ended, or 12h for a per-change token. The
  page shows "N Cloudflare tokens awaiting cleanup" while records remain.
  The owner accepts this gap in exchange for keeping the minter PRF-only.
- Holding the minter in memory doesn't authorise minting. opgate mints only
  under the daily arm (project tokens) or an approved per-change request.
  Otherwise it uses the minter only to verify it, list its tokens and
  delete them.
- opgate never serves, prints or logs the minter token.

### Built-in deny list

Some permission groups can never be granted by any minted token, in either
mode. The list is compiled into opgate. Configuration can add entries but
can't remove these:

- API token management: "API Tokens Write/Read", "Account API Tokens
  Write/Read".
- Account membership and roles: "Memberships Write", "Account Settings
  Write".
- Billing: "Billing Write/Read".
- User-level identity: "User Details Write".

The names above are this design's intent. The builder confirms the exact
groups against `/accounts/{id}/tokens/permission_groups` and
`/user/tokens/permission_groups`, and matches by group ID as well as by
name. It **fails closed**: if any deny entry matches no current permission
group, opgate refuses all minting for that minter and says which entry
didn't match. A renamed group then blocks minting instead of slipping
through.

### Project deploy tokens

**Scope.** A project declares the Cloudflare access it wants under a
`cloudflare` key in its existing manifest, `.agents/vault.json`:

```json
{
  "secrets": ["op://<vault-id>/<item-id>/<field-id>"],
  "cloudflare": {
    "minter": "main",
    "workers": ["<worker-name>"],
    "permissions": ["Workers Scripts Write", "Workers KV Storage Write"],
    "zones": { "<zone-name>": ["Workers Routes Write"] }
  }
}
```

The exact schema is the builder's call. It must express the permission
groups, the resources each applies to (specific Workers, zones, or the
account), and the minter.

**A project scope names exactly one account.** For an `account` minter
that is the minter's account. For a `user` minter the entry adds
`"account_id"`. `opgate cf run` sets `CLOUDFLARE_ACCOUNT_ID` from it. A
per-change scope may span accounts; `opgate cf run --change` then sets
`CLOUDFLARE_ACCOUNT_ID` only when the scope names a single account.

**opgate never widens a scope.** If Cloudflare won't accept a resource as
written (for example, per-Worker scoping on a token kind that doesn't
support it), opgate refuses with `scope_unsupported` and Cloudflare's
reason, both when the request is queued and at mint time. To grant
something broader, the request must say so explicitly, for example all
Workers in the account, and the page marks it as broad. (Builder's
question, settled by the designer.)

**The manifest is only a request.** As with refs, opgate never mints from
the file directly:

- The first time a project asks for a token, and whenever its `cloudflare`
  entry changes, opgate records a pending request. The page shows the
  project, the minter, every permission group and every resource, by name.
- The owner approves it with a passkey and picks the mode (daily or
  stored). opgate stores the approved scope in its own state.
- From then on opgate mints from the approved copy. If the manifest no
  longer matches it, opgate refuses with `scope_changed` and records a new
  pending request. The old approval keeps working only if the owner keeps
  it; approving the new one replaces it.
- Deny-list groups are refused before the request is queued.

**Drafting a scope.** `opgate cf draft` reads the project's `wrangler.toml`
or `wrangler.jsonc` on the client side and prints a proposed `cloudflare`
entry: the Workers Editor role on each Worker, and Workers Routes Write on
each route's zone. Cloudflare's docs say bindings (KV, D1, R2, Queues) need
no extra permission to deploy, so the draft lists them on stderr as notes,
not grants. The agent pastes the entry into the manifest. Drafting grants
nothing.

**Daily mode (the default, built first).**

- The first `opgate cf run` or `opgate cf token` for a project while the
  daily arm is on mints a token for the approved scope with `expires_on`
  set to the daily arm's end. Later calls that day reuse it.
- Name: `opgate <host-label> <project> daily <date>`, so the owner can
  identify it in the dashboard.
- **Lock arm or Lock all:** opgate deletes every daily token at once.
- **Daily arm expires:** opgate deletes the tokens; Cloudflare has already
  expired them.
- **Re-arm after a lock or expiry:** the next call mints a new token.
- **Re-arm while armed** (the end time moves): opgate updates each live
  daily token's `expires_on` in place, so a running deploy isn't cut off.
  The build's first step confirms that the token update endpoint accepts a
  new expiry. If it doesn't, opgate mints a replacement and deletes the old
  token after a 15-minute grace period.

**Stored mode (optional, per project, built second).**

- opgate mints a longer-lived token (lifetime set at approval; default 90
  days, maximum 365) and writes it as an item in a `project` vault. The
  owner picks the vault on the approval page from the configured `project`
  vaults. The item is an API Credential with the token in `credential`, the
  project path and minter in a `notes` field, and the tags listed in
  `[cloudflare] stored_tags` (default `["opgate", "cloudflare"]`). The
  project lists that item's ref in `secrets`, so the daily arm serves it
  like any other secret.
- These writes are opgate's own, made with that vault's `project` service
  account. The daily arm stays read-only for callers. opgate records the
  item ID it created and only ever edits or deletes that item, so no
  caller request can reach this write path. (Builder's question, settled
  by the designer.)
- While the daily arm is on and less than 20% of a stored token's lifetime
  remains, opgate mints a replacement, writes it to the same item, and then
  deletes the old token.
- Revoking the project's Cloudflare approval on the page deletes the token
  and the item.
- Locking doesn't delete stored tokens. That is the trade the owner chooses
  per project.

### Per-change tokens

- An agent runs `opgate cf request --minter <name> --hours <n> -i scope.json`
  with `OPGATE_REASON` set. The scope file lists permission groups and
  resources in the same shape as the manifest entry. The command prints a
  request ID and returns at once; `opgate wait <id>` works as for other
  requests.
- The page shows the request: the reason, the minter, each permission
  group, each resource by name, and the lifetime. It marks broad grants:
  "all zones", "all Workers", any permission on Access or Zero Trust, any
  write permission at account level. The owner can shorten the lifetime
  before approving, but can't widen the scope.
- Lifetime: `default = "2h"` and `max = "12h"`, configurable under
  `[cloudflare]`.
- On approval opgate mints the token, named `opgate <host-label> change
  <request-id>`. It's bound to the requesting project: only callers from
  that project path can use it, with `opgate cf run --change <id>` or
  `opgate cf token --change <id>`.
- The token appears in the page's Status list with its end time and its
  own Lock button. Lock and Lock all delete it. The daily arm ending does
  not affect it.

### Client IP filtering of minted tokens

Per minter, `minted_ip` sets the client IP filter on minted tokens:

- `"none"` (default): no filter.
- A list of CIDRs: always applied.
- `"egress"`: opgate learns the host's public IP at mint time (from
  Cloudflare's trace endpoint) and filters to it. Before each serve it
  re-checks the IP, cached for 5 minutes, and re-mints if it changed.
  Callers on remote machines are not covered by `"egress"`, because their
  traffic leaves from a different address. Their tokens get no filter
  unless CIDRs are configured.

### Client commands

| Command | Does |
|---|---|
| `opgate cf run [--change <id>] -- <cmd> [args]` | Runs the command with `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` set. Without `--change`, it uses the project's deploy token. |
| `opgate cf token [--change <id>]` | Prints the token on stdout, for scripts. |
| `opgate cf draft` | Prints a proposed manifest entry from the project's wrangler config. |
| `opgate cf request ...` | Asks for a per-change token (see above). |
| `opgate status` | Adds a `Cloudflare` line: live tokens and their end times. |
| `opgate lock cf` | Deletes every daily and per-change token. `lock all` includes it. |

New failure words: `scope_changed`, `scope_denied` (the scope names a
deny-list group), `scope_unsupported` (Cloudflare won't accept a resource
as written), `not_approved` (no approved scope yet), `mint_failed`
(Cloudflare refused, with Cloudflare's error and a cause).

### Page changes

- **Pending:** project scope requests and per-change requests, each with
  the full permission and resource list in plain names and the broad-grant
  marks.
- **Status:** a Cloudflare group listing each live token (project or
  change ID, minter, end time) with a Lock button.
- **Minters:** each minter's kind, verification result and expiry, and the
  last mint failure if any.
- **Approved scopes:** per project, the approved scope and mode, with
  Revoke.

### Records, cleanup and audit

- opgate records every token it mints in its state: Cloudflare token ID,
  minter, project or change ID, mode, expiry. It never stores the token
  value, except stored-mode tokens, which live in 1Password.
- **Cleanup**, run at startup when the seal can open without a passkey and
  otherwise the next time the seal opens: opgate deletes every daily and
  per-change token it has a record of. It then lists the minter's tokens
  and deletes any whose name starts with `opgate <host-label> ` and that
  has no record, except stored-mode tokens. See Minters for the gap this
  leaves after a restart under `require_prf`.
- **Every hour,** while a minter is in memory: opgate deletes that
  minter's tokens that have expired.
- **Audit events:** `cf-mint`, `cf-extend`, `cf-delete`, `cf-serve`,
  `cf-refused`, `cf-scope-approve`, `cf-scope-revoke`, and
  `cf-minter-verify`. Each records the token ID, minter, project, scope
  summary and expiry, never a token value.

### Errors

- Cloudflare unreachable or returning 5xx: `mint_failed`, with the status.
  opgate never falls back to another token.
- Minter refused for its IP filter: `mint_failed` with "minter refused from
  <ip>; edit the minter's IP filter in the Cloudflare dashboard". The page
  shows the same text on the minter.
- A delete that fails: opgate keeps the record and the minter in memory,
  and the hourly sweep retries. Cloudflare's expiry ends the token
  regardless.

## Testing

- Unit and integration tests run against a fake Cloudflare API
  (`httptest`). The fake enforces the subset rule, expiry and deletion, and
  can inject 5xx errors and IP refusals.
- One manual end-to-end run against a real account, with each minter kind:
  approve a project scope, deploy a Worker with `opgate cf run -- wrangler
  deploy`, confirm that the token can't touch a second Worker, lock it and
  confirm that it's gone. Then do the same with a per-change DNS token.

## Rollout

1. Enrol one account minter, approve one project, and deploy with daily
   mode.
2. Move the remaining projects over.
3. Run `wrangler logout` and `cf auth logout` on the host and remove any
   Cloudflare API tokens kept in plain files. Both CLIs keep their own OAuth
   login, which would bypass opgate. Both read `CLOUDFLARE_API_TOKEN`, so
   `opgate cf run` works with either.

## Left to the builder

- The manifest and scope-file schema.
- How `opgate cf draft` maps wrangler bindings to permission groups.
- How per-change tokens bind to the requesting project on remote machines,
  following the remote-clients design.
- Page layout within the sections listed above.

## Decisions made during the build

Where the build departed from the sections above, or settled what they
left open, the code does the following. Where this section and an earlier
one disagree, this section holds.

**Manifest and scope schema.** A scope names its permission groups per
resource: `workers: {<name>: [<groups>]}`, `zones: {<zone>: [<groups>]}`,
`account: [<groups>]` and `all_zones: [<groups>]`, with an optional
`account_id`; a per-change scope for a user minter can instead name
`{minter, accounts: [...]}`. There is no flat `workers` list beside a
`permissions` list.

**Enrolment command.** A minter is enrolled with
`opgate-admin enroll-cf-minter <name>`, not `opgate enroll-cf-minter`: it is
an admin request like the other enrolments.

**A per-change token whose IP or filter changes is deleted, not re-minted.**
When this host's egress address moves, or the minter's `minted_ip` changes
in a reload, the per-change token is deleted and the next request answers
`mint_failed` asking for a new change. A change is minted once; a second
token for it would be a mint the owner never approved.

**Revoke removes the approval at once.** There is no `revoking` flag on a
kept approval. The approval goes in the commit; its tokens are marked for
deletion and retried by the worker; a stored token's 1Password item is
tracked in a list of items left and retried, token first, while the seal is
open. The page says "1Password item <ref> is not deleted yet" until it is.

**A lock holds until the next arm.** After `lock cf` while armed, daily
and per-change minting resumes only at the next daily arm, not on the next
call. A page Lock of one project's daily token likewise stops that
project's daily mints until the next arm epoch. A locked per-change token
is never minted again.

**Stored item fields.** The item is an API Credential titled
`Cloudflare token: <project>`, its token in `credential` and its notes in
`notesPlain`. `opgate cf token` and `opgate cf run` answer `unsupported`
for a stored-mode project: its token is listed as a ref in `secrets`.

**A manifest may hold only a `cloudflare` entry.** A project that needs no
1Password secrets has no `secrets` list.

**A changed manifest entry is a new request.** When the entry no longer
matches the approved scope, the request answers `scope_changed` and queues
a row. The old approval stays valid for the old manifest content;
restoring the entry restores it.

**`cf request` needs a project.** It is refused without a manifest in the
working directory, which binds the change to that project. `--minter`
wins over a `minter` in the scope; a scope that names a different minter
than `--minter` is `bad_request`.

**An approved change holds its minter until it ends.** A per-change
request holds the minter in memory from approval until it ends or is
locked, whether or not a token was minted, so a failed mint can be retried
with the seal closed. The page lists such a change with its mint error and
a Lock that ends it by its ID.

**Expiry updates are detected per minter.** Whether Cloudflare accepts a
new expiry in place is found at runtime: opgate updates the token, reads it
back, and records the result for the minter as its expiry-update mode.
When the expiry did not move, the token is replaced instead.

**Stored mode needs a vault one project token reaches.** The vault must be
reached by exactly one account's project service-account token and by no
shared or sensitive token. A vault more than one token reaches could be
read by more than the project.

**Unknown groups wait for verification.** A request that names a
permission group by ID, or by a name opgate doesn't know, is refused
`scope_unsupported` until the minter has been verified and its group list
can check it.

**Status is per origin.** `opgate status` shows only the tokens minted for
the caller's own origin: a remote machine sees its own, never this host's
or another remote's.

**A stored refresh needs the seal as well as the arm.** The refresh writes
1Password through the vault's project service-account token, which needs
the seal open. The replacement lives a full lifetime from the refresh, not
from the approval.

**The deny list and the minter's status are checked at every mint.** A
mint is refused before it reaches Cloudflare when the minter's last
verification is not active, or when a permission group in the approved
policies is on the deny list as configured now. A deny entry added by a
reload stops tokens approved before it.

**A minter in use can't be removed or moved.** A reload that removes a
minter, or changes its kind or account, is refused while an approval, a
change, a token record or a stored item still to delete names it. Its
tokens are deleted through that minter as configured. Revoke or lock first.

**A shorter stored lifetime replaces the token.** A stored re-approval
with a shorter lifetime ends the old token at once, as a new scope would;
the item stays and the new mint writes it. A stored mint that failed or
stopped, at approval or after a restart, is retried by the next armed pass
with the seal open.
