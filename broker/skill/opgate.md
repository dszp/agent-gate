---
name: opgate
description: Get 1Password secrets, SSH signatures and short-lived Cloudflare and GitHub tokens through the opgate broker. Use when a task needs an op:// secret, pushes to GitHub or runs `gh`, runs `1p` or `opgate`, or an opgate command exits with a failure word such as not_approved, locked or no_reason.
---

# Using opgate

opgate holds the 1Password service-account tokens and SSH keys for this host. You never get a token or a key. You ask opgate for one secret value, one SSH signature, or one allowed 1Password operation, and it answers only within what the owner approved on the opgate page.

## `1p` and opgate

When opgate runs, `1p read`, `inject`, `whoami`, `item`, `document` and `environment` pass their arguments to `opgate` unchanged, and `1p -p <profile>` becomes `--account <profile>`. opgate supports a smaller set of commands than the old `1p` gate, as listed below. `item template` and every `environment` command return `unsupported`. `1p status` and `1p lock` still act on the old `1p` profiles, not on opgate. Use `opgate status` and `opgate lock` for opgate. Only the owner unlocks opgate, on the opgate page.

## On a remote machine

If `OPGATE_REMOTE` is set in your environment, you are on a remote machine, such as a Mac, and `opgate` reaches the owner's opgate over SSH. The commands, reasons, failure words and waiting rules on this page are the same. Your projects are separate from the host's: the owner approves refs for this machine's project paths on the same page, which labels them with this machine's name.

- `vault-pass` doesn't work here. It returns `unsupported` with "not available to remote callers". SSH groups don't work here either: `ssh` reports no agent, because the group's socket is on the host. Don't work around either; tell the owner. `opgate request-unlock <group>` still works, but it unlocks the group on the host, not here.
- Open access is per machine. If a command says `locked` and needs open access, ask the owner to open it for this machine, not for the host. `opgate status` shows this machine's window.
- `opgate lock all` and `opgate lock arm` also lock the host's grants. Lock only when the owner asks.
- If the SSH connection fails, `opgate` exits `unavailable`. Tell the owner; don't loop.

## Commands

| Command | Does |
|---|---|
| `opgate read <ref>` | Prints one secret value on stdout. The ref must name a field; an item-level ref returns `unsupported`. |
| `opgate inject [-i template] [-o file]` | Replaces each `{{ op://... }}` in the template, read from stdin without `-i`. `-o` writes a new mode-0600 file. |
| `opgate run [--env-file f]... -- <cmd> [args]` | Runs the command with each `NAME=op://...` line set to its secret value. Other `NAME=value` lines are set as written. |
| `opgate check` | Prints `available` if every field ref in this project's manifest can be served now. Item-level entries (`op://vault/item`) only declare which fields the project may read, so `check` skips them. |
| `opgate ref-id <ref>...` | Prints the ID form of each ref, one per line. Needs Daily Arm or open access. In a sensitive vault, the vault and item must be IDs. At most 64 refs per call. |
| `opgate ref-id --rewrite <file>` | Replaces every name ref in the file with its ID form, keeping the file mode. |
| `opgate ref-id --keep-field ...` | Same, but keeps the field name you wrote: `op://<vaultid>/<itemid>/<field name>`. Ask the user first (see below). |
| `opgate whoami` | Shows the service account. |
| `opgate status [--json]` | Shows what is unlocked and until when, one line each: `Daily arm`, `Open access`, `Items`, `SSH groups` (`off` when nothing is unlocked). Then it lists the items and SSH groups that are locked and can be requested, the per-use ones, and the opgate page address (`Page:`). `--json` prints the raw status. |
| `opgate request-unlock arm\|<item or SSH group>` | Asks the owner to turn on the daily arm, or to unlock one item or SSH group. Needs `OPGATE_REASON`. Prints the request ID and its link, and returns at once; see [Ask the owner to unlock](#ask-the-owner-to-unlock). |
| `opgate wait [--timeout <d>] <request-id>...` | Waits until the owner has decided every listed request, then prints `<id> <state>` for each: `approved`, `denied`, `expired`, `pending` (still open when the wait ended) or `unknown`. Exits 0 only if all were approved. Grants nothing. See [Wait for the owner's decision](#wait-for-the-owners-decision). |
| `opgate lock [arm\|open\|cf\|gh\|<item or SSH group>\|all]` | Locks now. With no argument it locks everything, including SSH groups. Locking never needs approval. |
| `opgate cf run\|token\|draft\|request` | Cloudflare tokens that opgate mints for this project. See [Cloudflare](#cloudflare). |
| `opgate gh run\|token\|draft\|request\|git-credential` | GitHub tokens that opgate mints for this project. See [GitHub](#github). |

Env files for `run`: one `NAME=value` per line. `export ` prefixes, surrounding whitespace and one pair of matching quotes are removed. Comments, blank lines and lines without `=` are skipped.

### Item and document commands (open access only)

Every item and document command needs `--vault <vault>` after the subcommand. Writes (create, edit, delete) also need `--set shared` or `--set project`.

| Command | Takes |
|---|---|
| `opgate item list --vault V` | No positional arguments. |
| `opgate item get <item> --vault V` | One item. |
| `opgate item create --vault V --set S [-\|--template F] [field=value]...` | An item JSON template from stdin (`-`) or a file (`--template F`), field assignments such as `username=deploy`, or both. |
| `opgate item edit <item> --vault V --set S [-\|--template F] [field=value]...` | One item, then a template, field assignments, or both. |
| `opgate item delete <item> --vault V --set S` | One item. |
| `opgate document list --vault V` | No positional arguments. |
| `opgate document get <document> --vault V` | One document. |
| `opgate document create - --vault V --set S --title T` | `-`: the contents come from stdin. A file path is refused. |
| `opgate document edit <document> - --vault V --set S` | The document, then `-` for stdin. |
| `opgate document delete <document> --vault V --set S` | One document. |

```bash
opgate document create - --vault 'Shared Vault' --set shared --title 'nginx.conf' < ./nginx.conf
```

#### Put secret values in a template, never in an assignment

A field assignment is a command-line argument, and every process on the host can read another process's arguments. Put only non-secret values in assignments. Pass passwords, tokens and keys in an item JSON template, which opgate carries in the request body and hands to `op` on stdin, so the value appears in no process's arguments.

```bash
# Create: the template sets the category, title and fields.
jq -n --rawfile pw ./new-password '{category: "LOGIN", title: "Example admin",
  fields: [{id: "username", type: "STRING", value: "admin"},
           {id: "password", type: "CONCEALED", value: ($pw | rtrimstr("\n"))}]}' \
  | opgate item create --vault 'Shared Vault' --set shared - 'notesPlain=Rotated by the deploy agent'

# Or from a mode-0600 file you wrote:
opgate item create --vault 'Shared Vault' --set shared --template ./item.json
```

To change a secret in an existing item, edit with a template. A template edit replaces the item's fields: any field the template leaves out is emptied or removed. So start from the whole item: get it as JSON (which includes concealed values), change the value, and pipe it back. Don't print the JSON or write it anywhere but a mode-0600 file.

```bash
opgate item get 'Example admin' --vault 'Shared Vault' --format json \
  | jq --rawfile pw ./new-password '(.fields[] | select(.id == "password")).value = ($pw | rtrimstr("\n"))' \
  | opgate item edit 'Example admin' --vault 'Shared Vault' --set shared -
```

Use `-` (stdin) or `--template <file>`, not both, and give `-` once. Field assignments after the template override its values. Remove any template file when you're done.

If a write reports an uncertain outcome, check the target before you retry.

### Flags

Flags go right after the verb, before any positional argument: `opgate read --wait 3m <ref>`, `opgate item --account <name> get ...`.

- `--wait <duration>` holds the request open until the owner approves or denies it, up to the server's cap (default 10m).
- `--once` asks for a one-time approval of this single request. It always waits; you don't need `--wait` with it.
- `--account <name>` picks the 1Password account when a vault name, `whoami` or a write could go to more than one.

### SSH

Connect through a group's socket: `ssh -o IdentityAgent=/run/opgate/ssh-<group>.sock user@host`. The key stays in opgate; it signs each login. What happens depends on the group's mode, which `opgate status` shows:

- **Window group** (the default): while the owner has the group unlocked, every login is signed. While it is locked, the login fails at once and nothing reaches the owner. Request the unlock with `opgate request-unlock <group>`.
- **Per-use group**: each login queues its own request on the opgate page and waits up to 5 minutes for the owner. You never request an unlock for it.

### Git tags

If the repository signs tags through opgate (`gpg.ssh.program` is `opgate-git-sign`), `git tag -s` (and `git tag -a` when `tag.gpgsign` is set) sends each tag to the owner for approval and blocks until they decide, up to 5 minutes. git shows you nothing while it waits. So before you run it, tell the owner in one line which tag needs approval, with the page address from `opgate status` on a line of its own. Don't run `git tag` again while it waits, and don't loop on a refusal: if the tag was denied or the wait ran out, the tag was not created, so ask the owner before you try again. When the command ends without an approval, its request is withdrawn from the page, and `opgate wait <id>` reports it `expired`. Denying one tag denies the item's other pending tags too. Only tags are signed; opgate refuses commits.

## Give a reason

Set `OPGATE_REASON` on every request that reads a secret in a project or reads a sensitive item. Without it, opgate refuses with `no_reason`. The owner reads the reason before approving, so say what the secret is for in one line. The limit is 300 characters unless the owner configured another:

```bash
OPGATE_REASON="deploy staging API: needs the database password" opgate read 'op://<vaultid>/<itemid>/password'
```

## Use ID-only refs

Write refs as `op://<vaultid>/<itemid>/<fieldid>`, with 1Password IDs (26 lowercase letters and digits). The field can also be a built-in name: `password`, `credential`, `username`, `notesPlain`, `private_key` or `public_key` (the field IDs; the labels `private key` and `public key` are names). An approval binds to the resolved account, vault, item and field, and an ID cannot be redirected by renaming an item. Projects and sensitive items refuse a vault or item name with `name_ref`.

The field may be a name, such as `op://<vaultid>/<itemid>/Client ID`, as long as the vault and item (and any section) are IDs. A field name only picks a field within the one item the IDs fix, and opgate resolves it to the field ID before anything is approved, so the approval binds to that ID. Resolving a field name inside a project needs Daily Arm, or for a sensitive item the item's own unlock (a per-use item needs none).

To turn a name ref into an ID ref, run `opgate ref-id 'op://Vault Name/Item Name/field'`. To convert every name ref in a file (a `.env`, a compose file, a template), run `opgate ref-id --rewrite <file>`; it fails without changing the file if any ref can't be resolved or parsed. `ref-id` returns only IDs, but it needs Daily Arm or open access, and fails with `locked` otherwise. In a sensitive vault it never resolves a vault or item name and answers `name_ref`: ask the owner for the item's ID ref. There a field name in an ID ref resolves only from a project the item lists, while the item is unlocked (a per-use item needs no unlock). Each caller can convert up to 256 refs a minute; past that it answers `unavailable` until the minute ends. Refs are at most 256 bytes.

A field created from an item JSON template keeps the ID the template chose, such as `client-id`, and `ref-id` prints that ID.

A ref names a section only by its 26-character ID. Custom fields added in the 1Password app without a named section sit in a section whose ID is `add more`; name those fields without a section: `op://<vaultid>/<itemid>/<fieldid>`. `ref-id` prints that form, and `ref-id --rewrite` converts an `op://<vaultid>/<itemid>/add more/<fieldid>` ref to it. `--keep-field` can't keep a field name looked up in such a section and fails instead.

Before saving a field name into a project file with `--keep-field`, ask the user whether that name is fine to commit. A field name rarely says more than the setting it fills (`API_KEY=op://…/API key`), but a name such as `Acme prod root token` can identify a customer or system. Without `--keep-field`, `ref-id` writes the field ID, which says nothing.

## Projects

A project lists the refs it needs in `.agents/vault.json` at its root:

```json
{ "secrets": ["op://<vaultid>/<itemid>/password"] }
```

opgate finds the nearest manifest above the working directory. In a linked git worktree with no manifest above it, opgate uses the main checkout's manifest, and both count as one project. The file must be a regular file you own, not a symlink, and not writable by group or others. Run project commands from inside the project. A project may only `read`, `inject`, `run` and `check`, and only refs in its manifest. The project label (the root path) is at most 256 characters.

There are two kinds of approval:

- **Project refs.** The owner approves each ref once for the project. After that it is served whenever the owner's daily arm is on. A new ref queues for approval the first time you ask for it.
- **Sensitive items.** The owner unlocks each item separately, and only for the projects the item lists. A locked item answers `locked` and queues nothing; request it with `opgate request-unlock`. Some items need an approval for every use; ask for those with `--once`.

Below a manifest, refs it lists follow the project rules above. A ref it doesn't list is served only under open access, as it would be outside the project; with open access off it is refused with `reference is not in the project manifest`. Item and document commands use open access.

## Suggest moving a settled project to the project vault

When a project reads secrets from a `shared` vault under open access and has settled into regular re-runs (deploys, scheduled jobs, a playbook run every week), suggest once to the owner, in one line, that its secrets move to the account's `project` vault with a manifest. Its runs then need only the daily arm instead of open access.

If the owner agrees:

1. While open access covers the `project` set, create each item in the account's `project` vault with `opgate item create --vault <project vault> --set project ...`. Copy each value without printing it.
2. Get each new ref's ID form with `opgate ref-id 'op://<vault>/<item>/<field>'`. Write `.agents/vault.json` with those refs, and switch the project's files to them.
3. Run the project once with `OPGATE_REASON` set. Each new ref is refused as `not_approved: queued as request <id>`. Give the owner the request IDs.
4. After the owner approves, the owner deletes the old copies in the `shared` vault. Don't delete them yourself.

Don't suggest this for one-off or still-changing work. If the owner declines, don't suggest it again for that project.

## Cloudflare

Get Cloudflare credentials from `opgate cf`, never from a login. Don't run `wrangler login` or `cf auth login`: either one stores the owner's full OAuth login where every agent can read it, and it bypasses opgate. If `opgate status` has no `Cloudflare` line, the owner has configured no minter; tell the owner instead of looking for another token. `Cloudflare: off` only means no tokens are live.

Run Cloudflare tools through `cf run`, from inside the project. It asks opgate for a token, sets `CLOUDFLARE_API_TOKEN` (and `CLOUDFLARE_ACCOUNT_ID` when the account is known) for the command only, and replaces any inherited copies. `wrangler` and `cf` both read these variables.

```bash
OPGATE_REASON="deploy the api worker" opgate cf run -- wrangler deploy
```

`opgate cf token` prints the token on stdout instead. Use it only for a tool you can't start through `cf run`, and keep the value out of chat, logs and commits.

### The project's deploy token

The owner approves a scope once; after that, `cf run` works whenever the daily arm is on. To ask for one:

1. Run `opgate cf draft` in the project. It reads `wrangler.jsonc`, `wrangler.json` or `wrangler.toml` and prints a `cloudflare` entry on stdout: Workers Scripts Write on the account, and Workers Routes Write on each route's zone. The account grant covers every Worker in the account, because Cloudflare's per-Worker scoping isn't usable yet. The command also prints notes on stderr. Read them: a zone guessed from a route's host may be wrong, and KV and R2 bindings need no permission to deploy. A D1 binding with a `database_id` needs none either. If it has only `database_name`, wrangler looks the database up through the API at deploy and fails with Authentication error 10000; add `database_id` to the config, or add "D1 Read" to `account`. Add `--env <name>` for an environment, or `--minter <name>` if the minter is not `main`. Drafting grants nothing.
2. Put the entry under the `cloudflare` key of `.agents/vault.json`:

   ```json
   {
     "cloudflare": {
       "minter": "main",
       "account": ["Workers Scripts Write"],
       "zones": { "example.com": ["Workers Routes Write"] }
     }
   }
   ```

   The keys are `minter`, `zones` (maps a zone name to permission-group names), `account` and `all_zones` (lists of group names that apply to the whole account or every zone), and `account_id`. A `workers` key is refused with `bad_request`. A minter of kind `user` needs `account_id` in a project scope. Ask only for what the deploy needs: opgate never widens a scope, and the page marks broad grants for the owner.
3. Run `cf run` with `OPGATE_REASON` set. The first run answers `not_approved` and queues the scope. Give the owner the link, as in [Tell the owner, with the link](#tell-the-owner-with-the-link), and run `opgate wait <request-id>`.
4. When the owner approves, run `cf run` again. Without the daily arm it answers `locked`; ask for the arm as in [Ask the owner to unlock](#ask-the-owner-to-unlock).

When you change the `cloudflare` entry, the next `cf run` answers `scope_changed` and queues a new request. Restore the old entry to use the existing approval again.

### A token for one change

For wider work, such as DNS or Access, ask for a token of its own. Write a scope file in the same shape as the manifest entry (the `minter` key is optional here) and request it:

```bash
OPGATE_REASON="add the staging DNS record" opgate cf request --minter main --hours 2 -i scope.json
```

The command prints the request ID on stdout and returns at once. Give the owner the link, then run `opgate wait <id>` in the background. After the owner approves, use the token:

```bash
opgate cf run --change <id> -- <command>
```

`--hours` is a whole number, from 1 up to the owner's limit (12 unless configured otherwise); without it, opgate asks for the default, 2 hours. The owner can shorten it. The token works only for callers in the project that asked. It ends at its end time, when anyone runs `opgate lock cf` or `opgate lock all`, and at a restart. The daily arm ending does not end it. After it ends, `--change` answers `expired` or `locked` and the token is never minted again: request a new change.

### Stored mode

If the owner chose stored mode for the project, `cf run` and `cf token` answer `unsupported`: opgate keeps the token in an item in a project vault, and serves it like any other secret. Ask the owner for the ref the page shows (`op://<vault>/<item>/credential`), list it in `secrets`, and use `opgate run`. An env file can set the account too:

```text
CLOUDFLARE_API_TOKEN=op://<vaultid>/<itemid>/credential
CLOUDFLARE_ACCOUNT_ID=<account-id>
```

```bash
OPGATE_REASON="deploy the api worker" opgate run --env-file .env.cloudflare -- wrangler deploy
```

opgate replaces the token in the same item before it ends, but only while the daily arm is on, so a project that is never armed runs out when the token does. `lock cf` doesn't touch stored tokens. If the owner deletes the item by hand, the next refresh creates a new one with a new ref.

### Cloudflare refusals

`cf` uses the failure words in [Failure words](#failure-words), plus these. Don't retry a `cf` command that failed until what the detail names has changed.

- `not_found`: the manifest has no `cloudflare` entry, no such minter is configured, or no such change exists for this project.
- `no_reason`: set `OPGATE_REASON`. A new scope and every `cf request` need one.
- `locked`: the daily arm is off, or `lock cf` or a restart ended the token. Ask for the arm, or for a change token, request a new change.
- `no_manifest` from `cf request`: the project needs a manifest. Run it from inside the project, or ask the owner to add `.agents/vault.json`.
- `bad_request` from `cf request`: `--minter` names a different minter than the scope file's `minter` key, or `--hours` is out of range. Make them agree, or drop the key from the file.
- `unsupported` from `cf run` or `cf token`: the project is in stored mode (above), or the command was malformed; read the usage line.

`opgate status` has a `Cloudflare` line listing live tokens and their end times, and any tokens awaiting cleanup. `opgate lock cf` deletes every daily and per-change token now; if it exits `unavailable`, the tokens are no longer served but some are not deleted yet, so tell the owner the count it gives. Run it only when the owner asks. Daily tokens then mint again only after the next daily arm.

## GitHub

opgate mints GitHub tokens for `git` and `gh`, so don't run `gh auth login`, don't store a personal access token, and don't switch a remote to SSH. If `opgate status` has no `GitHub` line, the owner has configured no GitHub minter; tell the owner instead of looking for another credential. `GitHub: off` only means no tokens are live.

A token acts as the owner's GitHub App, so pushes, pull requests and releases show the app's bot as the actor. It reaches only the repositories in the approved scope, and lasts at most one hour.

### git

git gets its token from opgate through a credential helper. The git config of the user who runs git needs this block:

```ini
[credential "https://github.com"]
    helper =
    helper = !opgate gh git-credential
    useHttpPath = true
```

The empty `helper =` removes any helper set before it, and `useHttpPath` makes git send the repository name. Remotes must use HTTPS (`https://github.com/<owner>/<repo>.git`).

With the block in place, run git as usual. Set `OPGATE_REASON` on the command, because a first use queues a request:

```bash
OPGATE_REASON="push the fix branch" git push -u origin HEAD
```

When opgate refuses, the helper prints `opgate: <word>: <detail>` and tells git to stop, so git asks no other helper, askpass program or prompt. If the owner set `helper_fallback = "askpass"`, git goes on to its askpass instead. git calls the helper only after GitHub refuses an anonymous request, so fetching a public repository needs no token.

### gh and other tools

Run `gh` through `gh run`, from inside the project. It sets `GH_TOKEN` and `GITHUB_TOKEN` for the command only, and replaces any inherited copies.

```bash
OPGATE_REASON="open the pull request" opgate gh run -- gh pr create --fill
```

`opgate gh token` prints the token on stdout instead. Use it only for a tool you can't start through `gh run`, and keep the value out of chat, logs and commits.

### The project's scope

The owner approves a scope once. After that, git and `gh run` work whenever the daily arm is on. Open access doesn't serve GitHub tokens. To ask for a scope:

1. Run `opgate gh draft` in the repository. It reads the git remotes and prints a `github` entry on stdout, with notes on stderr. The entry names one minter (`origin`'s, or else the first remote that matches one) and asks for `contents` and `pull_requests` write. Drafting grants nothing.
2. Put the entry under the `github` key of `.agents/vault.json`:

   ```json
   {
     "github": {
       "minter": "personal",
       "repositories": ["<repo-name>"],
       "permissions": { "contents": "write", "pull_requests": "write" }
     }
   }
   ```

   `minter`, `repositories` and `permissions` are all required. Repositories are bare names in the minter's account, from 1 to 500. A project scope can hold `contents`, `pull_requests`, `issues`, `checks`, `statuses` and `deployments` at `read` or `write`, `metadata` at `read`, and `actions` at `read`. Ask only for what the work needs.
3. Run the git or `gh run` command with `OPGATE_REASON` set. The first run answers `not_approved` and queues the scope. Give the owner the link, as in [Tell the owner, with the link](#tell-the-owner-with-the-link), and run `opgate wait <request-id>`.
4. When the owner approves, run the command again. Without the daily arm it answers `locked`; ask for the arm as in [Ask the owner to unlock](#ask-the-owner-to-unlock).

`gh run` and `gh token` take `--wait` to hold the request open. git can't wait.

When you change the `github` entry, the next call answers `scope_changed` and queues a new request. Restore the old entry to use the existing approval again.

### A token for one change

Ask for a token of its own when the work needs a repository or permission outside the project scope. `workflows`, `environments` and `actions` write are allowed only in a per-change token. A scope file has the same shape as the manifest entry (the `minter` key is optional here). For example, to push a change to a file under `.github/workflows/`, write this as `scope.json`:

```json
{
  "repositories": ["<repo-name>"],
  "permissions": { "contents": "write", "workflows": "write" }
}
```

Then request it:

```bash
OPGATE_REASON="push a change to the release workflow" opgate gh request --minter personal --hours 2 -i scope.json
```

The command prints the request ID on stdout and returns at once. Give the owner the link, then run `opgate wait <id>` in the background. After the owner approves, push with the token:

```bash
OPGATE_GH_CHANGE=<id> git push
```

To run `gh` or another tool with a change token, use `opgate gh run --change <id> -- <command>`.

git picks a change token by itself when the project scope doesn't cover the repository and exactly one live change does. If the project scope covers the repository, or several changes do, set `OPGATE_GH_CHANGE`. A push that changes a workflow file needs it.

`--hours` is a whole number from 1 up to the owner's limit (12 unless configured otherwise); without it, opgate asks for the owner's default, 2 hours unless configured otherwise. The owner can shorten it. The token works only for callers in the project that asked. It ends at its end time, when anyone runs `opgate lock gh` or `opgate lock all`, and at a restart. The daily arm ending does not end it. After it ends, request a new change.

### Outside a project (no project)

`opgate gh request` also works where there is no manifest, for example to clone a private repository that has none yet. The token is bound to your user and machine instead of a project, and the page marks the request "no project".

```bash
printf '%s' '{"repositories":["<repo-name>"],"permissions":{"contents":"read"}}' \
  | OPGATE_REASON="clone <repo-name> to add its manifest" opgate gh request --minter personal --hours 1 -i -
# After the owner approves:
git clone https://github.com/<account-login>/<repo-name>.git
```

The clone uses the helper, which finds your one live change that covers the repository. A directory with no manifest counts as outside a project, so later pushes and fetches there use the same change. Once the repository has a manifest, the change no longer matches: request the project's scope.

### Editors

VS Code sets `GIT_ASKPASS` in its terminals and can answer it with its own GitHub login, which bypasses opgate. Ask the owner to turn off `git.terminalAuthentication` and `github.gitAuthentication` in VS Code settings.

### GitHub refusals

`gh` uses the failure words in [Failure words](#failure-words), with these meanings. Don't retry until what the detail names has changed.

- `not_found`: GitHub is not configured, the manifest has no `github` entry, no such minter is configured, or no such change exists for this caller.
- `no_manifest`: you are outside a project and no live change covers the repository. Run the command in the project, or request a change.
- `no_reason`: set `OPGATE_REASON`. A new scope and every `gh request` need one.
- `locked`: the daily arm is off, or `lock gh`, a restart or a minter change ended the access. Ask for the arm, or for a change token, request a new change.
- `expired`: the change's window ended. Request a new change.
- `not_approved` with `does not cover` or `is not the account of`: the approved scope doesn't reach that repository, and nothing was queued. Add the repository to the entry, or request a change.
- `ambiguous`: several changes reach the repository. Set `OPGATE_GH_CHANGE` to one of the IDs in the detail.
- `scope_denied`: the scope names a permission that no token may hold, such as `administration` or an organization permission, one opgate doesn't list, or, in a project scope, a per-change permission.
- `scope_unsupported`: GitHub refused a repository or permission as outside what the app installation grants, or the installation is suspended. Tell the owner, with the detail.
- `mint_failed`: GitHub refused for another reason or couldn't be reached, or the minter is not verified. Tell the owner, with the detail.
- `unsupported` with `git sent no repository path`: set `useHttpPath = true`, as in [git](#git).

`opgate status` has a `GitHub` line listing live tokens and when they end. `opgate lock gh` revokes every daily and per-change token at GitHub; run it only when the owner asks. Daily tokens then mint again only after the next daily arm.

## Ask the owner to unlock

Some refusals queue a request on the opgate page; others queue nothing, and the owner learns of them only if you say so. Before you ask the owner for anything, run `opgate status` to see what is unlocked, what is locked, which items are per-use, and the page address.

| What you need | When it is locked | How to ask |
|---|---|---|
| A project ref the owner has not approved yet | `not_approved: queued as request <id>` | Already queued. Give the owner the request's link. |
| A per-use item or SSH group | Each use queues a request | Read with `--once`; an SSH login waits on its own. |
| A signed git tag | Each tag queues a request | `git tag -s` waits on its own; tell the owner first, with the page address. |
| The daily arm | `locked`; nothing is queued | `OPGATE_REASON="<why>" opgate request-unlock arm`, then give the owner the request's link. |
| A window or budget item, or SSH group | `locked`; nothing is queued | `OPGATE_REASON="<why>" opgate request-unlock <name>`, then give the owner the request's link. |
| Open access | `locked`; nothing is queued | Can't be requested. Ask the owner in chat, with the page address. |

`request-unlock` returns at once and grants nothing. The owner approves it on the opgate page with a passkey and chooses how long the unlock lasts. When the item or daily arm is unlocked, by this request or otherwise, the request disappears. Run your command again only after the owner says they approved it, after `opgate wait` reports it `approved`, or after `opgate status` shows it unlocked. Asking again while a request is pending adds to it rather than queuing a second one. A denied request can't be renewed until the owner's cooldown ends (`denied`).

```bash
OPGATE_REASON="deploy staging with Ansible: needs SSH to the web hosts" opgate request-unlock deploy-hosts
```

### Wait for the owner's decision

After you queue a request, whether with `request-unlock` or a project ref that answered `queued as request <id>`, you can learn the owner's decision without asking them. Run `opgate wait` with the request IDs as a background command, and carry on with other work. It returns as soon as the owner has approved or denied every listed request:

```bash
opgate wait Xq3vT8kLm2Pn5Rw7Yz1AbC Hd4fG6jK8mN0pQ2sT4uV6w
```

```
Xq3vT8kLm2Pn5Rw7Yz1AbC approved
Hd4fG6jK8mN0pQ2sT4uV6w denied
```

- **Without `--timeout`** it waits as long as the server allows (`wait_max`, 10 minutes by default). If any request is still open then, it reports `pending` and exits 77; run it again to keep waiting.
- **`--timeout 0`** reports where each request stands and returns at once.
- **Exit status:** 0 when every request was approved. Otherwise the code of the worst state: `denied` 78, `expired` 75, `unknown` 67, `pending` 77.
- **`approved` means the request was answered, not that you hold anything.** Run your command again to get the value or signature.
- **Don't use `wait` for per-use items.** A one-time approval goes only to the connection that asked for it, so read those with `--once` while the owner approves. If that connection has gone, `wait` reports the approval as `expired`.
- **`expired`** means the request timed out unanswered, its item can no longer be unlocked, or it was a one-time approval nobody could receive. **`unknown`** means opgate has no record of that ID: a wrong ID, or one decided more than an hour ago.
- Up to 32 IDs per call, and at most 8 waits at once across all agents.

In Claude Code, run it with `run_in_background`: you are notified when it exits, so you resume when the owner approves instead of polling.

### Tell the owner, with the link

Whenever you need the owner to approve or unlock something, say so in one line that names exactly what, then put the address on a line of its own, so the owner can open it with one tap:

- For a queued request, use the link opgate printed after `Approve the request at:`. It opens that request.
- For anything without its own link (open access, a `locked` answer, a reminder), use the page address: the `Page:` line of `opgate status`, or the line opgate prints after `Unlock on the opgate page:`.

```text
Approve the request to unlock deploy-hosts (SSH for the staging deploy) at:
https://<opgate page>/r/<request-id>
```

```text
I need open access to the shared set to create the new API item. Turn it on at:
https://<opgate page>
```

Copy the address exactly as opgate printed it; don't build one yourself. If opgate printed no address, the owner hasn't configured one: say "on the opgate page" instead.

Asking in chat is also how you remind the owner of something you will need soon, before you hit the refusal, such as "Please turn on the daily arm when you get a moment; the deploy is next." Use `request-unlock` only for the daily arm, items and SSH groups, and only when the work needs it now.

## When to wait

Use `--wait` only when the owner is in this session with you and has said they will approve. To learn the decision on a request you already queued, use `opgate wait` instead; it holds nothing open on the request. In an unattended run, take the refusal, tell the owner what is pending, and carry on with other work. At most 3 clients per machine can wait at once, fewer if the owner set `max_waiters` lower. Waiting may also send the owner a notification, subject to their settings and rate limits.

Use `--once` for a single read of a sensitive secret that the owner has agreed to approve now. A one-time approval is delivered only on the connection that asked for it. If that command ended (timeout, interrupt), the approval is gone: agree with the owner first, then make a new `--once` request.

## Failure words

opgate prints one line on stderr, `opgate: <word>: <detail>`, and exits with the word's code. Read the detail: it says which case you hit. Never retry in a loop: the answer will not change until something changes, and repeated requests notify the owner again.

| Word | Exit | Meaning | What you do |
|---|---|---|---|
| `not_approved` | 77 | See the next section. | Act on the detail, as described below. |
| `locked` | 69 | What you asked for is not unlocked: no daily arm, no open access, or the item or SSH group is locked. Nothing was queued. The next lines give the page address. | Run `opgate status`. For the daily arm or a locked item or SSH group, request it with `opgate request-unlock`. For open access, ask the owner in chat, with the page address. See [Ask the owner to unlock](#ask-the-owner-to-unlock). |
| `expired` | 75 | The unlock or one-time approval ended while you were using it. | Tell the owner. Ask again only after they renew it. |
| `denied` | 78 | The owner denied the request. The owner can deny from the page without a passkey. | Stop. Ask the owner in chat before you request it again. |
| `no_reason` | 65 | No reason, or one longer than the limit. | Set `OPGATE_REASON` to one short line and run the command once more. |
| `name_ref` | 68 | A project or sensitive ref named its vault, item or section. | Rewrite the ref with `opgate ref-id`, then run the command once more. For a sensitive vault, ask the owner for the ID ref. |
| `no_manifest` | 66 | The command needs a project and none was found above the working directory. | Run it from inside the project, or ask the owner to add `.agents/vault.json`. |
| `not_found` | 67 | The vault, item or command does not exist, or is outside what you can reach. | Check the ref. Don't guess other refs. |
| `bad_request` | 67 | A ref over 256 bytes, a project label over 256 characters, or invalid characters in a ref. | Fix the input. |
| `ambiguous` | 72 | More than one match: a vault name in several accounts, a `whoami` or write that could use more than one account, or a field name or ID that matches more than one field. | For accounts, use the vault ID or pass `--account <name>`. For fields, use the field ID, add the section ID, or ask the owner to give the field a unique ID; the detail says which. |
| `unsupported` | 64 | Bad arguments, an unknown verb, or something opgate does not allow, such as a write from a project or `item template`. | Fix the command. Don't work around the refusal with another tool. |
| `unavailable` | 71 | opgate is not running, its socket is not the opgate broker, 1Password could not be reached, or the approval queue is full. | Tell the owner. Don't loop. |
| `internal` | 70 | An opgate bug. | Tell the owner, with the full error line. |
| `scope_changed` | 79 | The manifest's `cloudflare` or `github` entry differs from the scope the owner approved. Where the detail says "approval requested", a request is queued. | Tell the owner what changed, with the link. Run `opgate wait <id>`, then run the command again. Each further edit queues another request; restore the old entry to use the existing approval. |
| `scope_denied` | 80 | The scope names a permission group or permission that opgate won't grant in this kind of request. Nothing was queued. | Remove it. If the work needs it, tell the owner that opgate can't grant it. Don't try another spelling. |
| `scope_unsupported` | 81 | Cloudflare or GitHub can't take the scope as written: the minter has no group by that name, a zone isn't in the account, or the service refused a resource, repository or permission. opgate never widens a scope to make it fit. | Read the detail and fix the name it points to, starting from `opgate cf draft` or `opgate gh draft`. If the detail names the minter, Cloudflare or GitHub, tell the owner. |
| `mint_failed` | 82 | Cloudflare or GitHub refused or couldn't be reached when opgate minted the token, or the minter is unusable, for example blocked by its own IP filter or not verified. The detail says which. | Tell the owner, with the detail. Don't loop. If the detail says the public IP changed and asks for a new change, request a new change. |

### `not_approved`

`not_approved` does not always mean a request is waiting for the owner. Check the detail:

- `queued as request <id>`, followed by `Approve the request at:` and its link (or `; approve on the opgate page` when no address is configured): a request is pending. Tell the owner what it is for and give the link on its own line, as in [Tell the owner, with the link](#tell-the-owner-with-the-link). Run the command again only after they say they approved it. A pending request that nobody waits on is dropped 24 hours after its last request.
- `reference is not in the project manifest`: nothing was queued, and open access is off. Add the ref to `.agents/vault.json`, or ask the owner to, before asking again; or ask the owner in chat for open access.
- `project is not listed for this item`: nothing was queued. The sensitive item does not list this project; only the owner can change that.
- `recently denied`: nothing was queued. The owner denied this ref a few minutes ago. Ask them in chat before asking again.
- `too many waiting clients`: nothing was queued. Try later without `--wait`, or ask the owner.
- `approval wait expired`: your `--wait` ended without an answer, and the error carries no request ID. A request may or may not be pending: with several refs, the wait can run out before the next one is queued. Ask the owner to check the opgate page before you treat it as pending. If it was a `--once` request, that approval can no longer be used; agree with the owner, then make a new request.
- From `check`: a ref is not available yet. `check` never queues anything.

Secret values appear only on stdout, in an `-o` file, or in a `run` child's environment. Keep them out of chat, logs and commits.
