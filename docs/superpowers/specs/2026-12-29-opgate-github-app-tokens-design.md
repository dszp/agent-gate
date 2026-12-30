# opgate: minted GitHub App installation tokens

Status: built, not yet released; see [Decisions made during the build](#decisions-made-during-the-build). Date: 2026-12-29. Follows the pattern of
`2026-12-08-opgate-cloudflare-tokens-design.md`; terms defined there (daily
arm, per-change token, minter, sealed store, deny list) mean the same here.

## Why

An agent on the host pushes to GitHub with whatever credential the owner
left there: a `gh auth login` token, a `~/.git-credentials` file, or an SSH
key reachable through an agent socket. A standard `gh` login token carries
the `repo` scope, which covers every repository the owner can write to, and
any process running as the owner can read it with `gh auth token`. It is
the same problem the `wrangler login` had before Cloudflare tokens moved
behind opgate.

Personal access tokens can't fix this. Neither classic nor fine-grained
PATs can be created through the API, so opgate has nothing to mint them
with; it could only store one long-lived token and serve it.

A GitHub App can be minted from. The app's private key signs a short JWT,
and the JWT is exchanged for an **installation access token** that GitHub
expires after one hour. The exchange can narrow the token to named
repositories and to a subset of the app's permissions. This design has
opgate hold each app's private key and mint narrow, short-lived tokens on
demand, so the owner's GitHub logins can be removed from the host.

## Goals

- **Project tokens.** A project's token reaches only that project's
  repositories, with only the permissions its manifest asks for. It is
  served whenever the daily arm is on, so routine pushes, merges and
  releases need no extra approval.
- **Agents can run the whole flow.** Push branches, open and merge pull
  requests, push to the default branch, create releases. Per-repository
  limits are possible (narrower permissions in opgate, rulesets on GitHub)
  but not required.
- **Per-change tokens** for work outside a project's approved scope, and
  for the permissions a project scope can't hold (see Permission classes).
- No token outlives the window that produced it. Locking revokes the
  tokens the lock covers, at once.
- Works for the owner's own accounts (a personal account and organizations)
  and for client organizations that install an app the owner publishes.
- Every mint, serve, revoke and refusal is in the audit log.

## Non-goals

- GitHub Enterprise Server and hosts other than `github.com`.
- Stored mode. GitHub caps installation tokens at one hour, so there is no
  long-lived token to keep in a vault. Unattended jobs belong in GitHub
  Actions with their own `GITHUB_TOKEN`.
- Commit signing. opgate still signs tags only (`opgate-git-sign`).
- Managing apps or installations. The owner creates apps and installs them
  in GitHub's settings; opgate only verifies what it was told.
- Acting as the owner. Tokens act as the app's bot account, never as a
  user (see Approaches).

## Anti-goals (would make this a failure even if it works)

- An app private key reaching any caller. It is never served, printed or
  written outside opgate's sealed store.
- An agent widening its own token by editing a file in its repo.
- A minted token that keeps working after the owner locks it, or after its
  window ends.
- A token minted for an installation opgate wasn't configured with.
- A project scope that holds a per-change-only or never-grant permission,
  however it is spelled.

## Constraints

- **A token can't exceed its installation.** GitHub refuses a token whose
  permissions or repositories exceed what the installation was granted.
  The app's permission settings and the installation's repository selection
  bound everything opgate can grant.
- **One hour, fixed.** GitHub sets `expires_at` one hour after the mint;
  it can't be shortened or extended. opgate enforces shorter windows by
  revoking, and longer ones by minting again.
- **Revoking needs the token.** `DELETE /installation/token` is called
  *with* the token being revoked. There is no revoke-by-ID. opgate must
  hold a token's value for as long as it may need to revoke it.
- **No branch scoping.** A token with `contents: write` can push to any
  branch, including the default branch, and can force-push and delete
  branches. Only GitHub rulesets limit that, and rulesets on private
  repositories need a paid plan. Today the owner's personal account has
  one; the organizations don't.
- **Workflow files need their own permission.** GitHub refuses a push or a
  merge that changes `.github/workflows/` unless the token holds
  `workflows: write`.
- **Bot identity.** Pushes, pull requests, merges and releases made with
  an installation token show the app's bot (`<app-slug>[bot]`) as the
  actor. Commit author and committer still come from the agent's git
  config. Because the bot authors the pull requests, the owner can review
  and approve them.
- **git doesn't say fetch or push.** The credential helper learns the host
  and the repository path, not the operation. The token carries whatever
  the approved scope grants.
- **Restart locks everything**, as in the Cloudflare design.
- **Public repository.** Examples use placeholders only.

## Approaches considered

**Credential kind.**

1. **Installation access tokens from GitHub Apps (chosen).** Mintable,
   narrowable per repository and per permission, one-hour expiry,
   revocable.
2. **User-to-server tokens from the same app (rejected).** They act as the
   owner intersected with the app, last 8 hours and come with a refresh
   token that lasts months. The refresh token is a long-lived credential
   again, and pull requests opened as the owner can't be approved by the
   owner.
3. **A stored fine-grained PAT (rejected).** Not mintable; one long-lived
   token covering many repositories.

**App layout** (the owner's decision, 2026-12-29).

1. One public app installed on every account. Simplest; one key reaches
   everything, and opgate's installation allow-list is the only thing that
   refuses a stranger's install.
2. **One private app per own account, plus one public app per client
   (chosen).** Each of the owner's accounts (personal and each
   organization) owns its own app, set to install only on that account, so
   GitHub itself refuses any other install. Each organization's app lives
   in that organization's settings, where its other owners can see and
   revoke it, and it moves with the organization. Each account shows its
   own bot in audit logs. A leaked key reaches one account. For a client,
   the owner publishes one app (owned by one of the owner's accounts, set
   to install on any account) and the client installs it on their
   organization with the repositories they choose; offboarding is deleting
   that app. The cost is per-app upkeep: a new permission is added to each
   app and accepted on each installation.
3. A private app owned by every account, clients included. Clients would
   have to create the app and send the owner its private key.

None of these protects against a compromise of opgate itself, which holds
every key.

**Where it runs.** In opgate, for the reasons the Cloudflare design gives:
it reuses the passkey approval, daily arm, locks, sealed store and audit
log, and stays inactive until a minter is configured.

## What gets built

### Minters

A minter is one installation of one app. Each is configured in
`items.toml`, and its app's private key is enrolled into the sealed store:

```toml
[github.minter.personal]
label = "GitHub: personal account"
client_id = "<app-client-id>"          # JWT issuer
installation_id = 12345678
account = "<account-login>"            # the installation's account
account_type = "User"                  # or "Organization"
```

- Enrolment: `opgate-admin enroll-gh-minter <name>` reads the PEM private
  key on stdin, with the same sealing and PRF rules as
  `enroll-cf-minter`. The owner deletes the downloaded `.pem` afterwards.
- **Verification**, at enrolment and at each daily arm: opgate signs a JWT
  and calls `GET /app/installations/{installation_id}`. It records the
  account login and type, the granted permissions, the repository
  selection and whether the installation is suspended. If the account
  doesn't match `account` and `account_type`, opgate refuses all minting
  for that minter and says why. The page shows each minter's result.
- **Allow-list.** opgate mints only for configured installation IDs.
  Nothing it learns from GitHub (other installations of a public app, for
  example) becomes a minter without a config entry.
- **The key in memory.** As with Cloudflare minters, the key follows the
  PRF-only sealing rules. opgate keeps a decrypted key in memory only
  while the daily arm is on, or while a per-change window that needs it is
  open. Revoking needs only the tokens, not the key.
- **JWT.** RS256, `iss` = the client ID, `iat` 60 seconds in the past,
  `exp` at most 10 minutes ahead. Minted per exchange, never stored.

### Permission classes

GitHub permissions are a map of name to `read` or `write`. opgate sorts
them into three classes, compiled in. Configuration can move a permission
to a stricter class but never to a looser one.

- **Never grant.** No token, project or per-change, holds these:
  `administration`, every organization-level permission (`members`,
  `organization_administration`, `organization_secrets` and the other
  `organization_*` names), and `secrets` write. These change who can do
  what, delete repositories or replace credentials.
- **Per-change only.** A project scope can't hold these; a per-change
  request can: `workflows`, `environments`, `actions` write. Each one
  either runs code with repository secrets or changes where it runs.
- **Project.** An explicit allow-list: `contents`, `pull_requests`,
  `issues`, `checks`, `statuses`, `deployments`. `metadata: read` is
  always included, as GitHub requires.

The classes are allow-lists, not a catch-all (designer's call). A
permission named in no class, including any GitHub adds later and
sensitive ones such as `repository_hooks`, `dependabot_secrets`,
`codespaces_secrets` and `pages`, is refused with `scope_denied` until
the compiled lists name it. Organization-level permissions are matched by
GitHub's level, not by an `organization_` prefix, since some (such as
`team_discussions`) don't carry it. The builder confirms the names against
GitHub's current permission list.

**The app's own settings are the outer bound.** The owner grants each app
only what agents could ever need. Suggested: Contents, Pull requests and
Issues read and write; Workflows (write is its only level); Actions, Checks, Commit statuses and
Metadata read. No Administration.

### Project tokens

**Scope.** A project declares its GitHub access under a `github` key in
`.agents/vault.json`:

```json
{
  "github": {
    "minter": "personal",
    "repositories": ["<repo-name>"],
    "permissions": { "contents": "write", "pull_requests": "write" }
  }
}
```

- One minter per project scope. A project that spans accounts uses
  per-change tokens for the other account.
- `repositories` are names within the minter's account, at least one and at
  most 500 (GitHub's limit). An empty list is refused; there is no "all
  repositories" form in a project scope.
- The manifest is only a request, exactly as for Cloudflare: first use and
  every change queue a pending request; the owner approves it with a
  passkey; opgate mints from its approved copy; a manifest that no longer
  matches it gets `scope_changed`; never-grant and per-change-only
  permissions are refused with `scope_denied` before anything is queued.

**Drafting.** `opgate gh draft` reads `git remote get-url origin` (and any
other GitHub remotes) on the client side and prints a proposed entry: the
minter whose `account` matches the remote's owner, that repository, and
`contents` and `pull_requests` write. It notes on stderr any remote whose
owner matches no minter.

**Daily mode** (the only mode for project scopes):

- A call that needs a token while the daily arm is on mints one for the
  approved scope, or reuses the cached one if it has more than 10 minutes
  left. One cached token per project.
- When the cached token gets close to its expiry and the arm is still on,
  the next call mints a replacement. opgate revokes the old token once
  the replacement is served, or after a 15-minute grace period if a
  caller may still be using it.
- **Lock arm, Lock all, `lock gh`, or the arm ending:** opgate revokes
  every live daily token at once.

### Per-change tokens

- `opgate gh request --minter <name> --hours <n> -i scope.json`, with
  `OPGATE_REASON` set. The scope file has the manifest entry's shape
  (`minter` optional). It may list per-change-only permissions. It prints
  a request ID and returns; `opgate wait <id>` works as usual.
- The page shows the reason, the minter and its account, each repository,
  and each permission, and marks per-change-only permissions and any
  scope over 10 repositories. The owner can shorten the window but not
  widen the scope.
- Window: `default = "2h"`, `max = "12h"` under `[github]`. Across the
  window opgate mints a new one-hour token whenever the current one runs
  low, and revokes the last one when the window ends.
- Bound to the requesting project path. Used with `--change <id>` on
  `gh run`, `gh token`, and through the credential helper (below).
- **From outside a project** (the owner's decision, 2026-12-29): a request
  made where no manifest is found is allowed, and its token is bound to the
  calling user and host instead of a project path. This covers cloning a
  private repository before it has a manifest ("clone `<repo>`, 1 hour"),
  after which the agent writes the manifest, and the owner's own shell.
  The page marks such a request "no project". Open access does not serve
  GitHub tokens.
- Listed in Status with its end time and a Lock button. The daily arm
  ending doesn't affect it.

### Token custody and revocation

Revoking needs the token value, so opgate keeps every live token it minted
in two places:

- **In memory**, to serve and to revoke.
- **On disk, write-only**, with its minter, project or change ID, window
  end and GitHub `expires_at`. This copy exists only for revoking after a
  crash.

The disk copy must be writable while the seal is closed, because a
per-change window can outlast the arm that was on when it was approved,
and the sealed store's data key is dropped when nothing is unlocked
(designer's call). So each record is encrypted to a **revocation public
key** (an X25519 sealed box, or equivalent): opgate holds the public key
in plain config and can always write; the private key lives in the sealed
store and is only readable when the seal is open. Holding the data key
for a whole window would widen what every unlock exposes, and a separate
in-memory key wouldn't survive the crash the copy is for.

Lifecycle:

1. **Window end or lock:** revoke at once, even with time left. Then drop
   both copies.
2. **Clean stop** (`systemctl stop`, an install, a restart through
   `opgate-admin`): revoke every live token before exiting.
3. **After a crash:** the sealed copies can't be read until the seal opens.
   The next time it opens (arm, unlock or approval), opgate revokes every
   recorded token whose `expires_at` hasn't passed, then deletes the
   records. Until then a token can live out its last hour. Under
   `require_prf` the owner accepts this gap rather than keep the copies
   under a key available at boot.
4. **Hourly sweep:** drop records whose `expires_at` has passed; retry any
   revoke that failed.

opgate never stores token values anywhere else, and never in the audit
log.

### Delivering tokens to tools

**git, through a credential helper.** `opgate gh git-credential` speaks
git's credential-helper protocol. The host's git config sets it for
GitHub only, clears any helper set before it, and turns on
`useHttpPath` so git passes the repository path:

```ini
[credential "https://github.com"]
    helper =
    helper = !opgate gh git-credential
    useHttpPath = true
```

On `get`, the helper takes `owner/repo` from `path` and finds the project
from the working directory, as every project command does. In a linked
worktree whose tree has no manifest above it (the manifest is often
gitignored), it uses the main checkout's manifest (the owner's decision,
2026-12-29). opgate finds the main checkout by reading git's files (`.git`,
`commondir`, `gitdir`); it never runs git. The other project commands resolve
worktrees the same way.

- **Inside a project whose approved scope covers that repository:** it
  returns `username=x-access-token` and the token.
- **A live per-change token for this project covers it:** it returns that
  token instead. `OPGATE_GH_CHANGE=<id>` picks one when several match.
- **Otherwise:** it prints the reason on stderr (`not_approved`,
  `locked`, `scope_changed`, …) and returns `quit=true`, so git stops
  instead of falling back to `GIT_ASKPASS`, `core.askPass` or a terminal
  prompt. git only calls the helper after an anonymous request was
  refused, so public-repository fetches never reach it; a refused push to
  a public repository fails with opgate's reason.

**Fallback option.** `[github] helper_fallback` chooses what a refusal
does (the owner's decision, 2026-12-29):

- `"quit"` (default): return `quit=true`, as above.
- `"askpass"`: return no credentials, so git goes on to `GIT_ASKPASS`.
  Meant for an askpass that asks the owner in person, such as a Touch ID
  prompt on the owner's Mac. It hands git a credential opgate didn't mint
  and can't narrow or revoke, so the only control is the owner's prompt.
  An askpass that answers without asking (VS Code's GitHub login) must
  stay off either way; the page shows this setting while it is on.

`store` and `erase` are accepted and ignored.

**gh and other tools.** `opgate gh run [--change <id>] -- <cmd>` runs the
command with `GH_TOKEN` and `GITHUB_TOKEN` set, replacing inherited
copies. `opgate gh token [--change <id>]` prints the token for tools that
can't be started that way.

**Remote machines** use the same commands over the remote-clients path.
The helper runs on the remote machine and gets the token from opgate over
SSH.

### Client commands

| Command | Does |
|---|---|
| `opgate gh run [--change <id>] -- <cmd>` | Runs the command with `GH_TOKEN` and `GITHUB_TOKEN` set. |
| `opgate gh token [--change <id>]` | Prints a token. |
| `opgate gh git-credential <get\|store\|erase>` | git credential helper. |
| `opgate gh draft` | Prints a proposed `github` entry from the git remotes. |
| `opgate gh request ...` | Asks for a per-change token. |
| `opgate status` | Adds a `GitHub` line: live tokens and their window ends. |
| `opgate lock gh` | Revokes every daily and per-change token. `lock all` includes it. |

Failure words are the Cloudflare ones: `not_approved`, `scope_changed`,
`scope_denied`, `scope_unsupported` (GitHub refused a repository or
permission as outside the installation), `mint_failed` (GitHub's status
and message).

### Page changes

- **Pending:** project scopes and per-change requests, each with the
  account, every repository and every permission, and the marks above.
- **Status:** a GitHub group listing each live token (project or change,
  minter, window end) with a Lock button.
- **Minters:** account, verification result, granted permissions,
  repository selection, suspension, last mint failure.
- **Approved scopes:** per project, with Revoke.

### Audit

`gh-mint`, `gh-serve`, `gh-revoke`, `gh-refused`, `gh-scope-approve`,
`gh-scope-revoke`, `gh-minter-verify`. Each records the minter, project or
change ID, repositories, permissions and `expires_at`; never a token or a
key.

### Errors

- GitHub unreachable or 5xx: `mint_failed` with the status. opgate never
  falls back to another credential.
- Installation suspended, deleted or no longer covering a repository:
  `scope_unsupported` with GitHub's message; the page shows it on the
  minter.
- A failed revoke: keep both copies and retry in the sweep. GitHub's
  expiry ends the token within the hour regardless.

## GitHub-side setup (owner, outside opgate)

- **Personal account (paid plan):** a ruleset on every repository's default
  branch and on release tags (`refs/tags/v*`) that blocks force-pushes and
  deletion, with no bypass, the app included. Direct pushes and merges
  still work. A repository that should require review adds "require a pull
  request with one approval"; the bot can't approve its own pull request,
  so the owner approves and the agent merges.
- **Organizations on the free plan:** no rulesets on private repositories.
  opgate's approval is the only control, and a write token can force-push
  or delete the default branch.
- **Clients:** whatever their plan allows; the owner can suggest the same
  ruleset.

## Decisions the owner may revisit

- **`workflows` is per-change only.** Agents can't land a change to
  `.github/workflows/` with a project token; they request a per-change
  token for it. Moving it to the project class is a change to the
  compiled classes, not configuration, since configuration can only make a
  class stricter.
- **No force-push protection on free-plan organizations.** Accepted for
  now. The alternative is upgrading an organization; opgate can't add it,
  because the credential helper never sees which refs a push touches.

## Testing

- Unit and integration tests against a fake GitHub API (`httptest`) that
  checks the JWT, enforces the installation's permission and repository
  bounds, sets one-hour expiry, implements `DELETE /installation/token`,
  and can return 5xx and suspended installations.
- The credential helper is tested against real `git` with a local HTTPS
  test server, including the empty-helper reset and `useHttpPath`.
- Restart tests: a clean stop revokes everything; a simulated crash
  leaves sealed records that are revoked at the next seal open.
- One manual end-to-end run on a real installation: approve a project,
  push a branch, open and merge a pull request, push to the default
  branch, confirm the token can't reach a second repository, lock and
  confirm the token is refused by GitHub.

## Rollout

1. Create the personal account's app, enroll it, approve one project, and
   push through the credential helper.
2. Create each organization's app the same way and move the remaining
   projects.
3. Remove every other GitHub credential reachable by agents: `gh auth
   logout`, `~/.git-credentials`, any `GH_TOKEN`/`GITHUB_TOKEN` in shell
   profiles, editor-supplied GitHub logins (in VS Code, turn off
   `git.terminalAuthentication` and `github.gitAuthentication`, since VS
   Code sets `GIT_ASKPASS` in its terminals), and SSH access to GitHub (switch remotes to HTTPS; make sure
   no key with GitHub access is reachable from agent sessions, including a
   forwarded agent socket). Until this step is done, the minter guards one
   way in while others stay open.
4. Add the personal-account rulesets.
5. Clients, one at a time, as needed.

## Left to the builder

- The exact permission names in each class, confirmed against GitHub.
- How the helper chooses among several matching per-change tokens beyond
  `OPGATE_GH_CHANGE`.
- Which user-and-host identity a no-project token binds to for remote
  callers, following the remote-clients design.
- How `gh draft` handles remotes with non-`github.com` hosts or SSH URLs
  (propose the HTTPS form).
- Page layout within the sections listed above.

## Decisions made during the build

Where the product decisions differ from the text above, they apply. A decision
marked **Superseded** no longer holds; the note says what replaced it.

### Configuration and storage

- GitHub settings load from `[github]` in `items.toml`, beside Cloudflare's, so both minter kinds are configured in one place.
- Minters are `[github.minter.<name>]` tables, as this document says; an implementation instruction that said `minters` was wrong and was corrected.
- The per-change window keys are `change_default` and `change_max`, the same keys Cloudflare uses; "default" and "max" above are shorthand for them.
- The revocation key pair is stored in the seal (`gh-revoke-pub` readable while locked, `gh-revoke-key` readable only unsealed), both created at the first enrolment, so the owner has no extra file to manage.
- Each token record keeps a non-secret scope summary, so that audit events written after a restart can still name the scope.
- The audit log records the complete repositories and permissions, and the one-line summary is for display only, because the audit requirement needs the full scope.

### Projects and worktrees

- A linked worktree is resolved by reading git's files and never by running git, so the `git rev-parse --git-common-dir` wording this document first used was replaced.
- `gh draft` resolves a linked worktree the same way as the manifest search, because drafting would otherwise fail in the worktrees this design supports.
- A relative `gitdir` resolves against the directory of the `.git` file, as git does, and an unresolvable one counts as no worktree.
- **Superseded:** a hand-written `.git` file that names another project's worktree directory was first accepted, since the same user can already work in that checkout. Replaced by the next decision, as a cheap defence.
- A worktree counts only when its git directory names that `.git` file back.
- A `.git` that is a symlink is refused, because it would claim another checkout's repository.

### Tokens and revocation

- A replaced token usually expires before its 15-minute grace ends; that is accepted, because an expired token needs no revoke.
- When a replacement mint fails, the caller gets the error rather than the old token's last minutes, which keeps serving simple.

### Remote machines

- **Superseded:** a daily mint still in flight when its remote was withdrawn was first accepted as left unserved until it expired. Reversed: opgate refuses such a mint and revokes the token.
- A GitHub approval, change or token is bound to a digest of the remote's config entry (name, UID and label), so a re-defined remote inherits nothing, even across a restart.
- Removing or re-defining a remote withdraws its GitHub access in one store write before the reload has any other effect, and a failed write rejects the reload.
- A request that passed the remote check just before a withdrawal can still be approved for a re-defined remote; that is accepted, because it takes the owner's approval and delivery to the old machine is refused.
- **Superseded:** there was to be no startup sweep of records bound to an old remote entry, since they are never served or minted. Replaced by the next decision, after a review found that a remote removed while opgate is stopped and re-added with the same name, UID and label would keep its old access.
- **Superseded:** the startup sweep was recorded as being built in the final fix wave. It is built; the next decision states the final guarantee.
- opgate withdraws a remote's GitHub approvals, changes and tokens when it sees the remote's entry removed or changed: at a reload, against the new config, or at its next start, before it serves. A failed withdrawal write rejects the reload before any of its other effects, or stops the start. A remote removed and restored with the same name, UID and label entirely while opgate is stopped is indistinguishable from no change and keeps its grants.

### Page

- The page keeps the GitHub section while tokens or approvals remain with no minter configured, so the owner can still lock or revoke them, which differs from the Cloudflare section.

### Implementation and process

- On the owner's instruction, Codex reviewed the tasks in place of Claude reviewers.
- Commit trailers name the model that wrote the commit, for accurate attribution.
- The check that refuses a config change to a minter with live tokens was built with the daemon work rather than the config work, because it is daemon code.
- The `opgate-admin` path for `enroll-gh-minter`, which must carry a multi-line PEM, was a gap in the plan and was added as a follow-up.
- A race in the audit test hook was fixed in a seam that Cloudflare's tests share, because it changes no behaviour.
- The page tests written after the code were accepted once mutation checks showed that they fail when the code is broken.
- README.md and the how-it-works and security model documents gained GitHub coverage in addition to the planned documents, so that the documentation is current.
