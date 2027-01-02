# agent-gate

New here? Start with [docs/how-it-works.md](docs/how-it-works.md).

## What it is

agent-gate controls when an AI agent can use SSH keys, 1Password secrets, Cloudflare API tokens and GitHub tokens, and for how long. It has two parts:

- **opgate**, in [`broker/`](broker/), is a broker that runs as its own Unix user, so the agent never holds the keys and tokens that grant access. It holds the 1Password service-account tokens, SSH keys, Cloudflare minting tokens and GitHub App private keys, and answers an agent's request with one secret value, one SSH or git tag signature, or one Cloudflare or GitHub token minted for the job. The owner approves grants with a passkey on a web page that opgate serves on the tailnet, and chooses how long each lasts. opgate logs every decision and every serve. See [opgate](#opgate), and [Approval page examples](docs/client-approval-examples.md) for screenshots.
- **The passphrase gates** are the original shell commands: `unlock`, `lock`, `gate-ssh` and `1p`. The owner types a passphrase to unlock a gate for a limited time, and the agent uses it through the wrapper commands until it expires or the owner locks it. The SSH gate keeps its key inside `ssh-agent`; a 1Password or `secret` gate decrypts its token into a file the owner's user, and so the agent, can read while it is unlocked. While opgate runs, `1p` sends its requests to opgate, and `gate-ssh` can too. `secret` gates and gates you add yourself always use passphrases.

See [`docs/security-model.md`](docs/security-model.md) for what each part does and doesn't protect against.

## Requirements

### opgate

opgate has been tested only on AlmaLinux 10.3 (x86_64, systemd, SELinux enforcing). It needs:

- a Linux host with systemd, and a root login that does not come from the account your agents run as;
- a 1Password account whose plan includes service accounts, and the 1Password CLI on the host;
- a Tailscale tailnet where you can tag devices and edit the access policy, with MagicDNS and HTTPS certificates turned on;
- a browser with passkeys on each device you approve from. `require_prf`, which keeps the sealed tokens closed without your passkey, needs a successful PRF unlock from both an iPhone or iPad and a Mac;
- Bubblewrap, util-linux, the Go toolchain, and unprivileged user namespaces, so opgate can build itself in a sandbox;
- agents that load the opgate skill, [`broker/skill/opgate.md`](broker/skill/opgate.md) (see [For the agent](#for-the-agent)).

On other distributions, expect trouble with user namespaces (Ubuntu 23.10 and later restrict them through AppArmor), with kernels before 6.2 (no `dev.tty.legacy_tiocsti` setting), and with non-GNU or non-systemd systems. [Requirements in how-it-works.md](docs/how-it-works.md#requirements) has the details.

### Passphrase gates

Bash ≥ 4.4, GNU coreutils (`readlink -f`, `stat`, `shred`, `timeout`), `openssl`, and `ssh`. A systemd user session is optional but recommended — without it, autolock timers can't be scheduled and you should run `lock` by hand (see [`docs/security-model.md`](docs/security-model.md)). Running the tests additionally needs `python3`.

## Install

### opgate

As root, install opgate from a checkout you have reviewed, as [`broker/deploy/README.md`](broker/deploy/README.md) describes; it builds itself from source in a sandbox. To upgrade, pass `opgate-admin install` the commit that a signed release tag points to, after reading that release's **Before upgrading** list in [`CHANGELOG.md`](CHANGELOG.md).

Also install the passphrase gates below for each user whose agents use opgate through `1p` or `gate-ssh`. Agents that call `opgate` directly don't need them.

### Passphrase gates

```bash
git clone <this-repo> agent-gate && cd agent-gate
./install.sh
```

`install.sh` symlinks `unlock`, `lock`, `gate-ssh`, and `1p` into `~/.local/bin` (make sure that's on your `PATH`) and seeds `~/.config/agent-gate/config` from the example. For each of those names, it replaces an existing symlink but skips (and warns about) an existing regular file. After it runs, follow its own printed next steps:

1. Edit `~/.config/agent-gate/config` (key path, `op` binary, your name).
2. `ssh-keygen -t ed25519 -f ~/.ssh/agent-gate`. Set a passphrase, then add the `.pub` to the hosts the agent should reach.
3. `unlock ssh`, then the agent uses `gate-ssh user@host 'cmd'`.
4. `1p enroll <profile>`, optional: adds a 1Password service-account gate.

## Daily use

With opgate, the owner unlocks on the opgate page: the daily arm, open access, sensitive items and SSH groups (see [Unlocks](#unlocks)). `opgate status` shows what is unlocked and prints the page address. `opgate lock` locks everything at once, without a passkey. `opgate lock gh` revokes only the GitHub tokens.

For the passphrase gates, the owner runs these commands. `unlock ssh` and `unlock 1p` prompt for a passphrase; a `secret` gate prompts only when it can't read its value from 1Password.

| Command | Does |
|---|---|
| `unlock ssh 1h` | Loads the SSH key into a dedicated agent for 1 hour. |
| `unlock 1p` | Unlocks every enrolled 1Password profile with one passphrase. |
| `unlock all` | Asks for the `1p` passphrase, then the `ssh` passphrase, one right after the other, then unlocks `ssh`, `1p` and the `secret` gates. A `secret` gate prompts only if 1Password can't be reached and it falls back to its enrolled blob. Set `GATE_UNLOCK_ALL` in the config to cover only some gates. |
| `unlock status` | Shows every registered gate, locked or unlocked, and time remaining. |
| `lock` | Locks every gate immediately. Run `lock <gate>` to lock just one. |

Timeouts accept a bare number of hours (`5` is 5 hours) or `Ns`/`Nm`/`Nh`/`Nd`/`Nw` (`900s`, `15m`, `2d`). Leave it off to use `GATE_DEFAULT_TIMEOUT` from the config.

## For the agent

The agent never runs `unlock`. It calls the gated wrappers, which work only while the owner has unlocked the matching gate:

- `gate-ssh user@host 'cmd'`: SSH through the gated key. This is what serves the built-in `ssh` gate — there's no other command for it. It runs `ssh -F /dev/null`, so `~/.ssh/config` is ignored: host aliases, `ProxyJump` and per-host options don't apply. Use the full hostname.
- `1p read op://vault/item/field`: read a 1Password secret (also `inject`, `whoami`, and `item`/`document` get/list/create/edit/delete). `run`, `signin`, and the account-admin verbs stay blocked regardless of unlock state.

If opgate runs on the host, `1p` passes these verbs to it instead, unless the owner set `GATE_1P_OPGATE=off` (see [opgate](#opgate)). Agents also call `opgate` directly, for example `opgate run` to start a command with secrets in its environment, `opgate cf run` for Cloudflare tools, `git push` (through opgate's credential helper) and `opgate gh run` for GitHub, and `opgate request-unlock` to ask the owner for a locked item.

With opgate, give every agent the opgate skill, [`broker/skill/opgate.md`](broker/skill/opgate.md). It lists the commands, tells the agent to give a reason with each request and to use ID-only refs and project manifests, and says what each refusal (`not_approved`, `locked`, `no_reason` and the rest) means and whether to wait, retry or ask you. Without it, an agent has no way to act on those refusals. For Claude Code, link it as `~/.claude/skills/opgate/SKILL.md`; for other agents, add its contents to their instructions.

If a passphrase gate isn't unlocked, the wrapper refuses and names who to ask:

```
LOCKED — no key loaded. Ask the owner to run: unlock ssh [timeout]
```

## opgate

opgate, in [`broker/`](broker/), is a secrets broker that runs as its own Unix user, `opgate`. It holds the 1Password service-account tokens, SSH keys, Cloudflare minting tokens and GitHub App private keys, so no file the agent's user can read contains the ones it manages. Agents ask it over a Unix socket for one secret value, one SSH or git tag signature, one minted Cloudflare or GitHub token or one allowed 1Password operation. The owner approves with a passkey on a web page that opgate serves from its own tailnet name, and opgate logs every decision and serve. Root installs it; see [`broker/deploy/README.md`](broker/deploy/README.md).

opgate was inspired by [sesam](https://github.com/inlet/sesam), which gives coding agents only the 1Password entries approved for their project, asks for a reason with every request and logs each one. opgate uses none of sesam's code.

### Which path applies

- **1Password through `1p`:** while opgate is usable (see [How `1p` and `gate-ssh` reach opgate](#how-1p-and-gate-ssh-reach-opgate)), `1p` uses opgate. When opgate is not installed or not running, `1p` uses the old passphrase gate described above. To keep the old gate while opgate runs, for example for vaults opgate does not serve yet, set `GATE_1P_OPGATE=off` in `~/.config/agent-gate/config`. That setting covers `1p`, `unlock 1p` and `lock 1p` for your user only, and does not change SSH routing.
- **SSH through `gate-ssh`:** the old `ssh` gate applies unless you set `GATE_SSH_OPGATE_GROUP` and that group's opgate socket is usable.
- **`secret` gates and your own gates:** always the old gates. opgate does not replace them.

### How opgate works

#### Three vault sets per 1Password account

Each 1Password account that opgate serves has up to three sets of vaults. Each set has its own service account, and opgate holds one token per (account, set). 1Password enforces the separation: a token can reach only its own set's vaults.

| Set | Holds | Served by |
|---|---|---|
| `shared` | The account's existing agent vaults. | Open access; approved project refs under the daily arm. |
| `project` | Secrets that pre-approved projects read on every run. | Open access; approved project refs under the daily arm. |
| `sensitive` | High-value items: SSH keys, infrastructure API tokens, vault passwords. | Only opgate itself, through sensitive item unlocks. Open access never reaches it. |

Open access reads whole items, so keep anything whose exposure would bypass a stricter unlock out of `shared` and `project`. That includes SSH private keys and any credential that can administer the tailnet, DNS or the 1Password accounts.

#### Unlocks

The owner unlocks on the opgate page. Each unlock is one passkey approval that names exactly what it grants and for how long. Locking never needs a passkey: use the page or `opgate lock`.

| Unlock | Serves | Default / maximum |
|---|---|---|
| **Daily arm** | Project refs the owner has approved, read-only, from `shared` and `project` vaults. | 10h / 24h |
| **Open access** | Reads and writes (`read`, `inject`, `item`, `document`, `whoami`) in the `shared` set, the `project` set or both, as the owner chooses. No project needed. | 2h / 12h |
| **Sensitive items** | One item from `items.toml` each, such as a vault password or an API token. A preset unlocks several items at once. An item serves only the projects it lists, and only refs approved for them. | Per item |
| **SSH groups** | One SSH key per group. While unlocked, opgate signs logins through `/run/opgate/ssh-<group>.sock`. The key never leaves opgate. | Per group |

An item can also be set to a number of uses (`budget`) or to need an approval for every use (`per-use`). Restarting opgate locks everything.

Only some refusals reach the owner on their own. A project ref that isn't approved yet, and each use of a `per-use` item or SSH group, queue a request on the page. A locked window or budget item or SSH group answers `locked` and queues nothing, so the agent asks for it with `OPGATE_REASON="<why>" opgate request-unlock <name>`. That queues an unlock request, with a notification; the owner approves it on the page and chooses the duration, and the agent runs its command again. An agent can run `opgate wait <request-id>...` in the background to learn the decision as soon as it is made, instead of polling. `opgate request-unlock arm` asks for the daily arm the same way. Open access can't be requested; an agent asks for it in chat. `opgate status` lists which items and SSH groups are locked and which are per-use (git-sign items always are), and prints the page address. Every queued request prints its own link on the page, and a `locked` answer prints the page address, so the agent can pass on a link the owner can open with one tap.

#### Git tag signing

A `git-sign` item holds an SSH key that signs annotated git tags, in the `git` namespace only. Every tag needs its own approval on the page: there is no window or budget. The page shows the tag name, the full ID of the object it points to, the tagger and the first line of the message, each on its own line and all read from the data being signed. Each different tag gets its own request. opgate refuses commits and any other data.

Set it up once:

1. Add the item to `items.toml`:

   ```toml
   [item.git-sign]
   kind = "git-sign"
   label = "Git release tags"
   storage = "sealed"
   ```

2. As root on a terminal, create the key with `opgate-admin ssh-new git-sign` (or import one with `opgate-admin ssh-import git-sign`). It needs a page approval and prints the public key. Save that line.
3. Link the client under the name git runs: `ln -s /usr/local/bin/opgate ~/.local/bin/opgate-git-sign`. Called by that name, `opgate` acts as `opgate git-sign`. git takes `gpg.ssh.program` as one path, so it can't pass the `git-sign` verb itself.
4. Configure git (2.35 or later, for `key::`):

   ```bash
   git config --global gpg.format ssh
   git config --global user.signingkey "key::<public key line>"
   git config --global gpg.ssh.program opgate-git-sign
   git config --global tag.gpgsign true
   ```

   Leave `commit.gpgsign` off: git sends commits to the same program, and opgate refuses them.
5. Add the public key to GitHub as a **signing key**, and list it in a `gpg.ssh.allowedSignersFile` (`<email> namespaces="git" <public key line>`) so `git tag -v` can check it locally.

`git tag -s` (or `git tag -a` with `tag.gpgsign`) then blocks until you approve the tag on the page, up to 5 minutes. git hides the signing program's output unless signing fails, so opgate prints the waiting line and page address on the terminal, when there is one; Pushover, if enrolled, links to the request. An item named other than `git-sign` is chosen with `OPGATE_GIT_SIGN_ITEM`. The reason on the page is `OPGATE_REASON`, or by default the repository's `origin` URL. Verification (`git tag -v`, `git log --show-signature`) runs `ssh-keygen` directly.

#### Projects

A project lists the refs it needs in `.agents/vault.json` at its root:

```json
{ "secrets": ["op://<vault-id>/<item-id>/<field-id>"] }
```

Refs in a manifest name the vault and item by 1Password ID, so a committed manifest names no account, vault or item. The field may be a name; opgate resolves it to the field ID before approval. A section appears in a ref only by its generated 26-character ID; a field in a section without one, such as the 1Password app's default section, is named by its field ID alone. `opgate ref-id` converts name refs to their ID form, and `opgate ref-id --rewrite <file>` converts every name ref in a file in place (`--keep-field` keeps field names). It returns only IDs, but a successful lookup confirms that the named vault, item and field exist, so it needs Daily Arm or open access. In a sensitive vault it resolves no vault or item name: the ref must give both as IDs, and only a field name is looked up, in a project the item lists, while the item is unlocked or if it is a per-use item. Each caller may convert up to 256 refs a minute.

The first time a project asks for a ref, opgate refuses, queues the ref for approval and lists it on the page with the agent's reason. The owner approves each (project, ref) pair once. After that, opgate serves the ref whenever the daily arm is on, with no further prompt.

Inside a project's directory tree, refs in the manifest follow the project rules above. A ref the manifest doesn't list is served only under open access, the same as outside any project. With open access off, it is refused as not in the manifest and nothing is queued. Item and document commands use open access.

A project's identity is the path the client sends. Every agent runs as the same user, so any agent can claim any project. Approve a ref for a project only if you would let every agent on the host read it while the daily arm is on.

#### Cloudflare tokens

opgate can replace `wrangler login` with Cloudflare tokens that it mints for one job at a time. It holds a minting token (a minter) in its sealed store and never serves it. A project declares the Cloudflare access it needs under a `cloudflare` key in `.agents/vault.json`; the owner approves the scope once, by name, on the page; and `opgate cf run -- wrangler deploy` then mints a token for that scope while the daily arm is on. For wider work, `opgate cf request` asks for a token of its own, with a lifetime in hours and a Lock button. `opgate cf draft` proposes a scope from `wrangler.jsonc`, `wrangler.json` or `wrangler.toml`. Stored mode, for jobs that need a longer-lived token, writes it to a project vault. A built-in deny list refuses permission groups such as API tokens, billing and account roles. Cloudflare stays off until you configure a minter under `[cloudflare]` in `items.toml`; see [`broker/examples/items.toml`](broker/examples/items.toml), [How opgate works](docs/how-it-works.md#cloudflare-tokens), [`broker/deploy/README.md`](broker/deploy/README.md#11-add-cloudflare-minters-optional) and [Cloudflare minters](docs/security-model.md#cloudflare-minters).

#### GitHub tokens

opgate can replace `gh auth login`, stored git credentials and SSH keys for GitHub with GitHub App installation tokens that last at most one hour. It holds each app's private key in its sealed store and never serves it. A project declares its repositories and permissions under a `github` key in `.agents/vault.json`; the owner approves the scope once on the page; and git, through the `opgate gh git-credential` helper, and `opgate gh run -- gh ...` then get tokens for that scope while the daily arm is on. For other repositories, or for workflow changes, `opgate gh request` asks for a token of its own, with a lifetime in hours and a Lock button. `opgate gh draft` proposes a scope from the git remotes. Some permissions, such as `administration` and every organization permission, are never granted. GitHub stays off until you configure a minter under `[github]` in `items.toml`. See [the agent skill](broker/skill/opgate.md#github), [`broker/deploy/README.md`](broker/deploy/README.md#12-add-github-minters-optional), [How opgate works](docs/how-it-works.md#github-tokens) and [GitHub tokens in the security model](docs/security-model.md#github-tokens).

#### The approval page

[Approval page examples](docs/client-approval-examples.md) has screenshots. The page shows what is unlocked, the pending requests, the unlocks, the approved refs per project, the approved Cloudflare and GitHub scopes and their minters, recent activity and the registered passkeys. It opens only on the tailnet devices listed in opgate's configuration.

- Every pending request on the open tab is pre-ticked, including requests to unlock an item or turn on the daily arm, which carry their default duration. Untick what you don't want, one by one or with **Untick all**. The manual unlock controls (arm, open access, items) start off. An admin request is approved on its own: while one is pending, only the newest admin request is ticked.
- A sticky bar at the bottom shows a summary, built by opgate, of exactly what the passkey will sign. **Approve** (or Return when no field has focus) approves everything ticked with one passkey assertion.
- When a request arrives after the page has loaded, the bar holds **Approve** and Return off for a short wait (2 seconds by default), marks the new lines "New" and opens the summary. The initial page load and your own ticks never start the wait.
- **Deny selected** denies the ticked requests after a confirmation. Deny needs no passkey. A denied ref can't be requested again for 5 minutes.
- The page updates itself when requests arrive. In a browser that supports notifications, **Notify me** shows a notification for each new request while the page is open in a background tab. The notification stays until you click it, and closes by itself once the request is no longer pending. It does nothing once the page is closed.
- With a Pushover application enrolled, opgate also sends a push notification for new requests, linking to that request on the page.
- Requests from `opgate-admin` (installs, config changes, token enrolment) show their operation instead of a reason. Those started through the `deploy` SSH account are labelled "via deploy SSH".

#### Remote machines

A Mac, or another machine you develop on, can use this opgate over SSH. On the opgate host, give each machine a system user named `opgate-r-<name>` with one key restricted to `opgate relay`, and add a `[remote.<name>]` entry (`uid`, `label`) to `opgate.toml`. On the Mac, build the client with `GOOS=darwin GOARCH=arm64 go build ./cmd/opgate` and set `OPGATE_REMOTE=<ssh host alias>`. The commands are the same. Approvals stay on this page, which gets a tab per machine; a machine's projects are `remote:<name>:<path>`, kept apart from local ones; and open access is per machine. `vault-pass` is refused for remote callers, and SSH groups can't be reached from a remote machine (its key can't forward the agent socket). A remote `request-unlock <group>` still works and unlocks the group on this host. On the Mac, `opgate serve`, `opgate admin` and `opgate relay` print that they run only on Linux. See [`broker/deploy/README.md`](broker/deploy/README.md#10-add-a-remote-machine-optional) for the steps and [Remote clients](docs/security-model.md#remote-clients) for the trust model.

#### Logs

opgate appends every event to `/var/log/opgate/audit.jsonl`, which your user can read but not change; refusals past a per-caller rate limit are counted in one summary line instead. Approvals, unlocks, revokes, locks and admin actions are also copied to `decisions.jsonl` in the same directory, and every secret, signature and token served to `serves.jsonl`. Each file rotates on its own, so an agent using a grant cannot push your decisions out.

### How `1p` and `gate-ssh` reach opgate

When opgate is usable, `1p read`, `inject`, `whoami`, `item`, `document` and `environment` run the installed client, `/usr/local/bin/opgate`, with the same arguments. Usable means `/run/opgate/opgate.sock` is a socket that the `opgate` user owns and you can write, and `GATE_1P_OPGATE` is not `off`. `1p -p <profile>` becomes `--account <profile>`; don't combine `-p` with `--account`. Name your opgate accounts after your `1p` profiles if you use `-p`. opgate supports fewer item and document commands than the old gate; [`broker/skill/opgate.md`](broker/skill/opgate.md) lists them. `1p unlock` and `1p enroll` point to the opgate page and `opgate-admin`. `1p internal-token` exits 2: read secrets with `opgate read` instead. `1p status` and `1p lock` still act on the old `1p` profiles; use `opgate status` and `opgate lock` for opgate. When opgate stops, its socket goes away and `1p` uses the old gate again.

Your user must be in the `opgate-clients` group to reach the socket. If `/run/opgate` exists but `1p` finds no usable socket, it warns once and uses the old gate. If you were just added to the group, log out and back in. An error from opgate itself, such as `unavailable`, does not fall back.

`gate-ssh` can use an opgate SSH group instead of the old `ssh` gate. Set `GATE_SSH_OPGATE_GROUP=<group>` in `~/.config/agent-gate/config`. While opgate is usable and `/run/opgate/ssh-<group>.sock` is a socket that the `opgate` user owns, `gate-ssh` uses that socket as its agent and runs `ssh` with the same options. It selects the key with `-i <GATE_SSH_KEY>.pub`, or `-i <GATE_SSH_KEY>` if no readable `.pub` file exists, so the group must hold the same key. If neither file is readable, `gate-ssh` exits 2 without running `ssh`. The group route needs the fixed `/run/opgate/opgate.sock`; an `OPGATE_SOCKET` override does not count. There is no `LOCKED` check: when the group is locked, opgate refuses to sign, `ssh` exits 255, and `gate-ssh` adds a line telling you to unlock the group on the opgate page. If the group's socket is not usable, `gate-ssh` says so in one line and uses the old gate. A group name that is not 1 to 64 letters, digits, `_`, `.` or `-`, starting with a letter or digit, is ignored with a warning. While the route is active, `unlock status` shows the `ssh` row as `OPGATE <group>` with the group's state.

Messages that send you to the opgate page end with ` Page: <url>` when `/etc/opgate/opgate.toml` has an `origin = "https://..."` line. The first such line whose value is `https://` with a host and an optional port is used; other values are skipped. A config file that contains a NUL byte gives no URL.

## Adding your own gate

Copy `examples/gates.d/example-token.sh` to `$GATE_DIR/<name>.sh` (default `~/.config/agent-gate/gates.d/`) and edit it. Each gate file is one `gate_register` line:

```bash
gate_register <name> secret ref='op://Vault/item/field'
```

Then write the encrypted fallback blob once. It's needed only if 1Password can't be reached at unlock time:

```bash
unlock <name> enroll
```

After that, `unlock <name> [timeout]` and `lock <name>` work like any built-in gate, and `unlock status` lists it.

## Config

All settings live in `~/.config/agent-gate/config`. The file itself is optional — every key has a built-in default — and it's only seeded from [`examples/config`](examples/config) on first install as a convenience, commented out, for you to edit.

## Security model

Read [`docs/security-model.md`](docs/security-model.md) before pointing this at an agent you don't fully trust: what makes the SSH gate a hard boundary, why the SSH passphrase must never be stored in 1Password, what the command allowlists do and don't stop, and what opgate protects and what it needs from the host.

## Tests

```bash
bash tests/run.sh
```

The shell tests are dependency-free: every external binary the gates touch (`ssh-agent`, `ssh-add`, `op`, `systemctl`, `systemd-run`) is stubbed on a temporary `PATH`. When `go` is on the `PATH`, the script also runs opgate's Go tests, builds the client for macOS on arm64 and amd64, and vets the client packages for macOS.

## Changelog

[`CHANGELOG.md`](CHANGELOG.md) lists what changed in each release, and what to check before upgrading. Releases are signed tags, `vX.Y.Z`.

## License

MIT. See [`LICENSE`](LICENSE).
