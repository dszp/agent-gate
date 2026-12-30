# Security model

This describes what agent-gate actually protects, and what it does not. Read it before you wire an agent to a gate, and before you add a new one.

agent-gate has two parts. The passphrase gates (`unlock`, `lock`, `1p`, `gate-ssh` and the `secret` gates) run inside the owner's Unix account, and most of them are a soft boundary. opgate runs as its own user and is a hard boundary for 1Password and SSH, once the [root prerequisite](#the-root-prerequisite) holds. The sections up to [opgate](#opgate-a-hard-boundary-for-1password-and-ssh) cover the passphrase gates.

## What a gate is

A gate is a time-boxed grant. The owner creates it with a step the agent can't perform. After that, the agent can use whatever the gate protects until the grant expires or the owner locks it early. Both parts of agent-gate work this way, but the owner's step differs:

- **Passphrase gates:** the owner types a passphrase in a terminal. An agent's calls run non-interactively, with nothing reading a terminal for input, so it can't type the passphrase itself. A `secret` gate with a `ref=` is the exception: it reads its token from 1Password first and asks for the passphrase only if that read fails, so its grant is only as hard as whatever the `op` binary it runs (`GATE_OP_BIN`, or `op=` on the gate) asks of the owner. If that binary reads without a prompt, an agent can unlock the gate itself.
- **opgate:** the owner approves on the opgate page with a passkey, on a device the agent can't reach. The agent can only ask; opgate queues the request for the owner.

Apart from that exception, the agent can't create a grant on its own. It can only use one the owner already made.

## Three passphrase gate kinds, and why they are not equivalent

The passphrase gates come in three kinds, and they differ in how hard the boundary is once a grant is active.

**`agent`** loads a passphrase-protected SSH key into a dedicated `ssh-agent`. The agent process signs on request but never exposes the key material: there is no call that returns the private key. The gate protects a capability (sign with this key), not a readable secret.

**`sa`** decrypts a 1Password service-account token into a file the agent's user account can read for the life of the grant, so the agent (via `1p`) can call the real `op` CLI with it.

**`secret`** decrypts an arbitrary token (an API key, for example) into a file the agent's user account can read, the same way.

`sa` and `secret` both put plaintext into a file that the agent's uid can open directly. `agent` never does: the key's bytes stay inside `ssh-agent`, reachable only through its signing protocol. The passphrase is still typed inside the owner's account, though: an agent that edits the gate scripts, the config or the shell startup files, or reads the terminal, can capture it at the next unlock, and the encrypted key file in `~/.ssh` can be guessed offline like the blobs below. Only opgate closes those paths.

That difference is the rule for anyone adding a new gate kind: **a gate whose secret is a file the agent can read is a soft boundary; only an agent that refuses to export is hard.**

## Why the SSH passphrase must never live in 1Password

The `agent` gate keeps its hard-boundary property only because the passphrase that unlocks it exists nowhere the agent's uid can read. The moment that passphrase is stored anywhere readable while the gate is active, including inside a 1Password item fetched through `1p`, the property is gone: any process running as that uid could read the passphrase, unlock the key itself, and hold a standing credential with no expiry the owner controls.

`sa` and `secret` don't have this exposure to protect, because their plaintext already lands in a uid-readable file the moment they're unlocked. Storing their source secret in 1Password adds no new hole. That is the entire reason those two gate kinds may be 1Password-backed and `agent` may not: it's not a stylistic choice, it's what keeps one gate hard and the other two soft.

## The passphrase is the only bound on an encrypted blob

The `sa` and `secret` gates, and `1p`, keep their tokens in blobs encrypted with the gate passphrase (AES-256-CBC, PBKDF2 with 600,000 iterations) under the owner's home directory. Any process running as the owner can copy a blob and guess passphrases offline, as fast as its hardware allows, and nothing records the attempts. Use a long passphrase that you use nowhere else: a random phrase of five or more words. opgate removes this exposure for 1Password, because no file the owner's user can read holds its tokens.

`gate-ssh` connects with `StrictHostKeyChecking=accept-new`: it trusts a host key the first time it sees the host and refuses a changed key after that. Add the keys of the hosts you reach to `~/.ssh/known_hosts` from a trusted source before the first connection if a first-use interception would matter.

## What the allowlists are, and are not

`bin/1p` allowlists `op` verbs, writes included. `gate-ssh` restricts nothing: it runs any command on any host that accepts the key. This is policy, not sandboxing. It shapes what a well-behaved agent does through these tools; it does not stop a differently-behaved one.

An agent with ordinary shell access can call `op` or `ssh` directly, with any key or token its uid can already read, bypassing the allowlist entirely. The allowlist only constrains callers that go through it; it grants nothing and revokes nothing at the OS level.

Two consequences follow. First, the allowlist adds no restriction at the OS level: once a gate is unlocked, the uid can use the token or key directly until the grant ends. The gates put a clock on that access; they don't narrow it. Second, if you're deploying this for an agent you don't fully trust, treat agent-gate as one layer, not the whole answer, and pair it with OS-level isolation: a restricted user account, a container, or an interactive-only sudo path.

## What lands in tmpfs, and when it's scrubbed

`sa` and `secret` write their decrypted plaintext under `$GATE_RT_BASE` (memory-backed storage, by default the user's `XDG_RUNTIME_DIR`), alongside an expiry timestamp. agent-gate writes no file to disk (on a host with unencrypted swap, tmpfs pages can still be swapped out) — **but the no-disk / no-reboot-survival claim holds only when `GATE_RT_BASE` actually points at memory-backed storage.** Both writers check this after every write (`stat -f -c %T`) and warn to stderr when the mountpoint is neither `tmpfs` nor `ramfs`; if you've pointed `GATE_RT_BASE` at a real disk path, the token is plaintext on that disk until locked, reboot or not.

Each unlock schedules a timer (`systemd-run --user`) that runs `lock` for that gate when the grant expires, and every read of a `secret` gate's remaining time re-checks the expiry itself, so an unenforced timer isn't the only thing standing between an agent and a stale credential. Locking early, or letting the timer fire, deletes the token file with `shred -u` (falling back to a plain `rm` if `shred` isn't available) and removes the expiry file.

**When `systemd-run` is unavailable** (no systemd user session — some containers, some minimal servers), the autolock timer can't be scheduled (the unlock prints a note saying so) and nothing scrubs the plaintext when the grant's `expiry` timestamp passes. The only enforcement left is that every consumer must re-check `expiry` itself before trusting the token — which `1p`, `unlock status`, and `secret_remaining` all do — so agent-gate's own commands never serve an expired token, but the file isn't *deleted*: it stays where any process of your user can still read it. On a non-systemd host, run `lock` (or `lock <gate>`) by hand when you're done; don't rely on the timer.

## The automation passphrase hook: `GATE_PASSPHRASE`

The `secret` blob passphrase prompt and the `1p` gate passphrase prompt first check the environment variable `GATE_PASSPHRASE` (aliases `GATE_1P_PASSPHRASE` and the deprecated `CLAUDE_1P_PASSPHRASE`; any of them is honored) before falling back to an interactive `read`. This exists so tests and scripts can drive an unlock non-interactively.

**Never set `GATE_PASSPHRASE` in the config file, or in any shell environment a long-lived or automated process inherits, on a real machine.** Doing so defeats the entire point of the passphrase step described above: it turns the gate back into a standing credential with no owner-controlled expiry, available to anything running as your uid. It belongs in a test harness's process environment and nowhere else.

## opgate: a hard boundary for 1Password and SSH

opgate (in [`broker/`](../broker/)) moves the 1Password service-account tokens and the SSH private keys out of the owner's Unix account. A daemon running as its own user, `opgate`, holds them. Agents ask it over a Unix socket for one secret value, one SSH signature, or one allowed 1Password operation. The owner approves with a passkey on a web page that opgate serves from its own tailnet address. opgate writes every decision to an audit log the owner's user can read but not change. `/var/log/opgate/audit.jsonl` has every event except those past a per-caller limit of 30 a minute on events that need no approval (refusals, no-op locks, waits, unlock requests and admin requests); it counts them in one `refused-summary` line, written with that caller's next such event after the minute ends; `decisions.jsonl` beside it has a second copy of each approval, unlock, revoke, lock and admin operation, and `serves.jsonl` a second copy of each secret, signature, Cloudflare token and GitHub token served, and of each failed daily or per-change Cloudflare or GitHub mint, which an agent can retry. Each file keeps 10 MiB and five rotated files of its own. An agent can fill `audit.jsonl` and `serves.jsonl` quickly: refusals are rate-limited per caller, but a standing grant, such as an unlocked SSH group, serves as fast as the agent asks, and each serve is recorded. Refusals, locks that change nothing and queued admin requests never go to `decisions.jsonl`, and serves have their own file. So an agent can rotate older serve records off disk, but not the record of what the owner decided.

### What it protects against

The threat is an agent running as the owner's user. Every gate above leaves its secret, or the file and prompt that unlock it, inside that account. opgate does not: no file the owner's user can read holds a token or a key that opgate manages, and nothing that user can modify sits between the owner's passkey and the decision. An agent can get only what the owner approved, while the grant lasts, and only through opgate's verbs. A value already served stays with the agent after a lock or expiry: rotate it if you no longer trust the agent. Cloudflare and GitHub daily and per-change tokens are the exception, because opgate deletes or revokes them. While the old gates are still installed during migration, their own token files and encrypted blobs stay in the owner's account; see the last section.

The page pre-ticks every pending request on the open tab, unlock requests included (each with its default duration), so one passkey assertion can approve a request the owner did not read. Only the manual unlock controls start off, and while an admin request is pending only the newest one is ticked. Two things limit that. A sticky bar shows the summary opgate built of exactly what the passkey will sign. When a request arrives after the page has loaded, the bar holds Approve and Return off for `approve_settle` (2 seconds by default) and marks the new lines "New", so a request that appears just before the owner approves can't ride along on an immediate Return.

The opgate client refuses to talk to a socket unless the kernel reports that the listening process runs as the `opgate` user (`SO_PEERCRED`). It checks this before it sends anything, so a fake broker on another socket gets no request, manifest descriptor or document contents. This applies to a socket named in `OPGATE_SOCKET` too.

When opgate runs `op`, the child process inherits one extra descriptor, fd 3. It is the verified `op` executable, opened so that opgate can execute exactly the file it checked. It carries no secret; the service-account token reaches `op` only through its environment. It is set in production, where opgate verifies the `op` path.

opgate accepts 16 connections at a time from one Unix user, so every agent shares the owner's slots. It keeps a small reserve so `opgate lock` gets through, but an agent that keeps opening connections can still crowd a lock out. The page's Lock buttons don't use the socket.

### The root prerequisite

opgate is a hard boundary only if the owner's user has no usable path to root. Passwordless sudo is the obvious one, but it is not the only one: a sudo rule that runs any shell, editor or interpreter as root counts the same, and so does sudo's cached authentication right after the owner typed a password, because an agent in the same session can use it. With any of these, an agent can become root, read opgate's memory and state, and replace its binary. Until they are gone, opgate has the right structure but stops only agents that won't use root.

A root session the owner opens is a path too, if it starts from the owner's account or runs where the owner's processes can reach it:

- **Typed passwords.** The owner's shell startup files and `PATH` are writable by the owner's user, so an agent can put a wrapper `sudo` or a shell hook in front of the real one and record the password.
- **tmux.** The owner's tmux server runs as the owner. Any process of that user can type into any pane with `tmux send-keys` and read it with `tmux capture-pane`, including a pane where the owner holds a root shell.
- **TIOCSTI.** While the sysctl `dev.tty.legacy_tiocsti` is 1, a background process attached to the owner's terminal can push characters into that terminal's input with the `TIOCSTI` ioctl.

Each of these gives root. Each also lets an agent type the `yes` that `install.sh` and `opgate-admin` ask for, or answer an enrolment prompt. Before you install opgate or run any root command for it:

1. Set `dev.tty.legacy_tiocsti = 0`, persistently, in a file under `/etc/sysctl.d/`. With it at 0 only a process with `CAP_SYS_ADMIN` can use `TIOCSTI`.
2. Do root work from a login that does not descend from the owner's account: the VM console, or SSH as root from another machine with a key that is not forwarded into the host. Don't run `sudo` from the owner's shell for opgate work.
3. Never keep a root shell open in the owner's tmux server or in an editor's terminal.

This is separate from the `deploy` account that the installer creates. `deploy` may run only `/usr/local/sbin/opgate-admin` as root, and only the commands listed under [Admin path](../broker/deploy/README.md#admin-path): `status`, `install`, `config`, `restart`, `reload`, `enroll-token`, `enroll-cf-minter` and `enroll-gh-minter`. Every one except `status` needs an approval on the opgate page. Agents can reach `deploy`, so the page labels each request made through it "via deploy SSH"; a request without the label was started as root on the host. `enroll-token` over `deploy` lets an agent hand opgate a token it already holds. The approval names the account and set the token goes to; for `enroll-cf-minter` and `enroll-gh-minter` it names the minter. An `install` approval shows the commit, its subject, a diff stat and the binary's SHA-256, not the changes themselves. Whoever can push to `build_source` writes the code opgate will run, so read the diff at that commit before you approve.

An approved enrolment (`enroll-token`, `enroll-cf-minter`, `enroll-gh-minter`, `ssh-import`, `ssh-new`) opens the sealed store for that one operation and closes it again, so the owner does not unlock anything first. It creates no unlock and serves nothing. In PRF-only mode it opens the store with the PRF output of the enrolment's own approval. opgate keeps that PRF output in memory only, and drops it when the enrolment runs or when the request expires, 10 minutes after it was made. While it holds the output, root on the host could read it from opgate's memory, as it could read any open unlock.

### Known exceptions: the owner's forwarded agents

opgate does not mediate credentials the owner forwards into the host from another machine. Examples are a proxy to the 1Password app on the owner's Mac, and a forwarded SSH agent such as the 1Password SSH agent. While the forwarded connection is open, any process running as the owner can use them. Set each forwarded key to ask for approval on every use. Make sure the approval passkey can't be read through such a proxy: keep it in a store the proxy can't reach.

### The project gate trusts the caller's claim

A project is identified by the root path the client sends. That path is a label, not an identity. Every agent runs as the same user, so any agent can open any project's manifest and claim to be that project. Per-project approvals and an item's `projects` list prevent mistakes. They don't stop an agent that lies about its project.

The same holds for unlocks. Any process that can reach opgate's socket (a member of `opgate-clients`, which includes every agent running as the owner) can use what is unlocked until it expires or the owner locks it:

- Open access serves the vaults it covers to any caller from the origin it was opened for (this host, or one remote machine), with no project needed.
- The daily arm serves each project ref the owner approved, to any caller that claims that project.
- A sensitive item serves the projects it lists, to any caller that claims one of them, and only refs the owner approved for that project.
- An unlocked SSH group signs for any caller that reaches its socket, `/run/opgate/ssh-<group>.sock`, to log in to any host that accepts the group's key. opgate doesn't see which host the signature is for.

An agent can ask for the daily arm or an unlock with `opgate request-unlock arm` or `opgate request-unlock <item or SSH group>`. The request grants nothing: it puts a row on the page and sends a notification, and the unlock still needs the owner's passkey, at a duration the owner chooses. Any agent can request any item, including one whose projects it can't use, and the request doesn't say which agent or project asked: the page shows only the item and the agent's reason, which is a claim like every other reason. `opgate status` tells any caller the name, kind and mode of every configured item and SSH group, so agents know what exists to ask for. Open access can't be requested, because it serves whole vault sets, writes included, to any caller without a project. A denied request can't be made again until the deny cooldown ends, and requests count against the same pending limits as any other request.

`opgate ref-id` returns no values, but a successful lookup confirms that a vault, item and field name exist. While the daily arm or open access is on, any caller can probe names in the `shared` and `project` vaults without an approval, up to 256 refs a minute. In a sensitive vault it takes the vault and item only as IDs, and looks up a section or field name only for a caller that claims a project the item lists, while the item is unlocked or if it is per-use.

`opgate wait <request-id>...` tells any caller how the owner answered the requests it names: approved, denied, expired, still pending or unknown. It grants nothing and holds nothing: it registers no waiter on the request, so it can't keep a request from expiring or receive a one-time approval, and a caller still makes its real request afterwards under the normal rules. Request IDs are 16 random bytes, so a caller learns about a request only if it was given the ID, normally because it queued the request itself. opgate keeps each decision for an hour, allows up to 32 IDs per call and 8 waits at once, and logs each answer as a `wait` audit event, under the same per-caller rate limit as refusals.

Approve and unlock only what you would let every agent on the host use for that time. For an item or SSH group you won't trust to every agent for a whole unlock, set its `mode` in `items.toml` to `per-use`, which needs an approval for every use, or to `budget` with a number of `uses`.

### Git tag signatures

A `git-sign` item signs annotated git tags with a key that stays in opgate. Each signature needs its own approval; there is no window in which a tag is signed without you. Any caller that can reach the socket may ask, because your approval of the specific tag is the gate, not the caller's project.

An approval vouches for the tag you saw: its name, the full object ID it points to, the tagger's name and email, and the first non-empty line of the message, with a line count when there are more. The signature covers more than the page shows: the tagger's timestamp and the rest of the message. opgate reads the shown values from the bytes it signs and shows each on its own line, apart from the reason. It refuses tag names git would refuse, taggers that are not a plain `name <email> time zone` ident, and invalid UTF-8, so a value can't contain text posing as another line. Each different tag object gets its own request, so a second tag can't wait behind the first one's summary. A request is withdrawn as soon as no connection waits on it, and at restart, because only the connection that asked can receive the signature; the same now holds for per-use SSH signatures. Denying one tag denies the item's other pending tags and starts the cooldown for the whole item. An approval does not vouch for the contents of the tagged commit: check that the object ID is the commit you meant to release. The reason, by default the repository's `origin` URL with any credentials removed, is a claim the client makes.

opgate accepts only data shaped like a git tag object: `object`, `type`, `tag` and `tagger` header lines, a blank line, then the message, with no signature already in it. It signs only in the `git` namespace, so a signature made for a tag can't be presented as one for a file, an email or an SSH login. Commits are refused. Signing them would mean an approval per commit, or a window in which any agent signs any commit as you; neither is acceptable for a key that GitHub shows as "Verified". A separate key and item for commits may come later.

The SSH group sockets still refuse SSHSIG requests. An SSH agent signs whatever data it is handed. If a group socket signed SSHSIG, any agent with the socket could sign any data in any namespace with that group's key, and the page would show only "SSH sign". Git signing goes through its own request, where opgate reads and shows what it signs.

### Remote clients

A remote machine, such as a Mac, reaches this opgate through `opgate relay` over SSH. The machine's key can run that command and nothing else: no shell, no forwarding. See [`broker/deploy/README.md`](../broker/deploy/README.md#10-add-a-remote-machine-optional) for the setup.

- **The key is the machine's credential.** Anything that can use the key can claim any project on that machine, as local agents can claim any local project. A stolen key gives the thief what the machine's agents have: the right to ask, not to approve.
- **The machine can't name itself.** opgate takes the remote name from its own `[remote.<name>]` entry for the caller's kernel-checked UID. The relay sends no name. The UID's user must be named `opgate-r-<name>`, which keeps the owner's own account out of the remote map.
- **Projects are namespaced.** A remote project's key is `remote:<name>:<path>`. An approval for it never serves a local project or another machine with the same path, and the reverse. `"*"` in an item's `projects` list matches local projects only.
- **Values cross SSH.** What opgate serves to a remote machine travels over SSH and then lives in that machine's processes. Treat the machine as a place the values can leak from.
- **Open access is per origin.** The owner opens a window for one origin at a time, on the page. A window for this host never covers a remote machine, and a window for one machine covers neither this host nor another machine. Open access never reaches the sensitive set. Writes under a remote window run on this host with its tokens; only the command's output crosses SSH.
- **A remote caller gets less than a local one.** `vault-pass` is refused (`unsupported`, "not available to remote callers"). SSH groups are out of reach: their agent sockets are separate sockets on this host, and `restrict` on the machine's key blocks forwarding one, so `ssh` on the Mac finds no agent. A remote `request-unlock <group>` is allowed; approving it unlocks the group for this host, not for the Mac.
- **Locking reaches further than opening.** A remote caller can run `opgate lock arm` or `opgate lock all`, which lock this host's grants too. Locking only removes access. `opgate lock open` from a remote ends only that machine's window, and clears one-time grants on this host as well.
- **The relay bounds what it carries.** It handles one request per SSH session, has 10 seconds to receive the request, and cancels the request when SSH closes. It copies the manifest to a private file it removes before sending.
- **Revoking a machine.** Remove its key from the root-owned `authorized_keys`, or its `[remote.<name>]` entry, or both. With SSH connection sharing, also run `pkill -u opgate-r-<name>`.

### Cloudflare minters

opgate can hold a Cloudflare minting token and mint narrow tokens from it for agents (see [Cloudflare tokens](how-it-works.md#cloudflare-tokens)). Cloudflare support stays off until you configure a minter.

- **The subset rule.** Cloudflare refuses to create a token that has more permission than the token creating it. The minter therefore bounds everything opgate can grant. A `user` minter can grant anything its user can do, in every account the user belongs to, so give it the narrowest token you can, and keep the deny list in mind. Scope the minter too: create it with only the permission groups you expect to grant, plus Account API Tokens Write and Zone Read.
- **The minter is PRF-only like any sealed value, once `require_prf` has completed.** To delete tokens while the seal is closed, opgate keeps the decrypted minter, and only the minter, in memory for as long as any daily or per-change token it minted is live. It drops the minter when the last such token is deleted or expired. While it is in memory, root on the host could read it, as it could read any open unlock. Holding the minter authorises nothing: opgate mints only under the daily arm, for an approved project scope, or for an approved per-change request, and otherwise uses the minter to verify it, list its tokens and delete them. opgate never serves, prints or logs the minter, and never puts it in argv, an error or an audit event.
- **A restart under `require_prf` leaves a cleanup gap.** After a restart opgate has no minter in memory. If the seal can open without a passkey, it deletes the leftover tokens at startup. Under `require_prf` it can't, so it keeps their records and deletes them the next time the seal opens: an arm, an unlock or an approval. Until then Cloudflare's own expiry ends each token: when the daily arm would have ended, or at the end of a per-change token's lifetime, which is at most the configured `change_max` (12 hours by default). The page and `opgate status` show "N Cloudflare tokens awaiting cleanup", and `opgate lock cf` answers `unavailable` with the count instead of reporting success. The gap is the price of keeping the minter PRF-only. Stored-mode tokens aren't part of it, because a restart doesn't end them.
- **The deny list fails closed.** The list is compiled in: API token management, account membership and roles, billing and user identity. Configuration can add entries and can't remove any. opgate matches a requested group by its normalised name and by its Cloudflare ID, so spelling and case don't get around it, and refuses a scope that names one before anything is queued. It checks the approved groups again at every mint, against the list as configured then, so an entry added by a config reload stops the next mint for a scope approved before it. A token already minted runs until it ends unless the owner locks or revokes it. If a deny entry matches no group in the minter's current list, for example after Cloudflare renames it, opgate refuses all minting for that minter and says which entry didn't match. One exception: an account minter's listing leaves out user-level groups (API Tokens Write, Memberships Write and the like), so for an account minter with no user scope opgate accepts their absence. Their names stay denied. A renamed group blocks minting instead of slipping through. A minter whose last verification failed mints nothing either, even when the failure was a timeout; arming again re-verifies it.
- **`egress` doesn't cover remote callers.** By default a minted token has no IP filter and works from anywhere; set `minted_ip` to limit it. `minted_ip = "egress"` filters a token to this host's public address. A caller on a [remote machine](#remote-clients) leaves from another address, so its tokens get no filter unless you configure CIDRs. On a dual-stack host, the address family the probe sees can differ from the one the client tool uses; use CIDRs that cover both.
- **A project's identity is still a claim.** While the daily arm is on, any agent that claims a project can run `opgate cf run` for it, as with any [approved ref](#the-project-gate-trusts-the-callers-claim). A per-change token is bound to the project path that asked, which is the same claim, and it keeps working after `opgate lock arm` or the arm's end: lock it on the page, or run `opgate lock cf`. A Worker deploy token is account-wide: it can change every Worker in the account, not only the project's. Approve a Cloudflare scope only if you would let every agent on the host use it for that time.
- **Stored mode trades lock for lifetime.** A stored-mode token is written to a project vault and outlives a lock, a restart and the daily arm. Each token lives for the lifetime chosen at approval (90 days by default, at most `stored_max`, which can't exceed 365), but opgate renews it while the daily arm is on and less than a fifth of that lifetime is left, so the approval itself has no end date: it lasts until you revoke it, or until the arm stays off past the current token's end. Any caller that claims the project can read it through the daily arm. opgate writes the item with that vault's own `project` service account and records the item it created, so it edits or deletes only that item; no caller request reaches opgate's own write path. Open access to the `project` set can still read, edit or delete the item, like any other item in that vault. The vault must be one that no `shared` or `sensitive` token can reach. Revoking the approval deletes the token and then the item.

### GitHub tokens

opgate can hold a GitHub App's private key and mint installation tokens from it for agents (see [GitHub tokens](how-it-works.md#github-tokens)). GitHub support stays off until you configure a minter.

**What a token can do.** It acts as the app's bot, never as you, on the repositories in the approved scope, with the approved permissions, for at most one hour. It can't exceed what the installation was granted. With `contents: write` it can push to any branch, including the default branch, force-push and delete branches: GitHub tokens have no branch scoping, and only a GitHub ruleset limits that. git doesn't tell the credential helper whether it is fetching or pushing, so the token carries the whole approved scope either way.

**What no token can do.** The permission lists are compiled in, and `items.toml` has no setting that widens them. `administration`, `secrets` and every organization-level permission are never granted. `workflows`, `environments` and `actions` write go only into a per-change token, because each runs code with repository secrets or changes where it runs. A project scope can hold `contents`, `pull_requests`, `issues`, `checks`, `statuses`, `deployments`, `metadata` (read) and `actions` (read). A permission on no list, including one GitHub adds later, is refused with `scope_denied`.

- **The key stays in opgate.** The app private key is sealed like a service-account token, and is never served, printed or logged. opgate keeps it decrypted in memory only while it needs it: to verify or mint, and while an approved change is open. A leaked key would reach every account that has the app installed, so give each of your accounts its own private app.
- **A change outlives the arm.** A per-change token keeps working after `opgate lock arm` or the arm's end. Lock it on the page, or run `opgate lock gh`. A restart ends it.
- **Revocation records.** Each live token also has a record on disk, encrypted to a public key whose private half is sealed, so that opgate can revoke the token after a crash. The record is not authenticated, so opgate uses what it decrypts only to revoke, never to serve. A token left by a crash stays valid until the sealed store next opens and opgate revokes it, or until its hour ends.
- **A project's identity is still a claim.** While the daily arm is on, any agent that claims a project can get its token, as with any [approved ref](#the-project-gate-trusts-the-callers-claim). Approve a GitHub scope only if you would let every agent on the host use it for that time.
- **Remote machines.** An approval, change or token for a remote machine is bound to a digest of that machine's `[remote.<name>]` entry (name, UID and label). Removing or changing the entry withdraws them. A machine removed and then added back with the same name, UID and label while opgate is stopped has the same digest and keeps them.
- **The askpass fallback bypasses opgate.** With `helper_fallback = "askpass"`, a refusal lets git go on to `GIT_ASKPASS`. opgate didn't mint what askpass returns and can't narrow or revoke it, so your askpass prompt is the only control. An askpass that answers without asking, such as VS Code's GitHub login, turns the fallback into a standing credential. The default, `"quit"`, stops git, and the page warns while `"askpass"` is set.
- **Other credentials.** opgate controls only what it mints. A `gh` login, a stored git credential, a `GH_TOKEN` variable or an SSH key with GitHub access that an agent can reach bypasses it. [Remove them](../broker/deploy/README.md#remove-other-github-credentials).

### What notifications reveal

Notifications carry the names of what was asked for. A Pushover notification includes the project, the request and the reason the agent gave, and passes through Pushover's servers and the phone's push service. The page's own desktop notifications show the project and the request on the device's screen, and stay there until you click them or, while the page is open, the request is no longer pending. opgate puts no secret value in either. But the reason, the project path and a caller's command line, which also goes into the audit log, are text the caller chose: whatever is typed there is sent and logged as it is. Never put a secret in a reason, a project path or a command-line argument; write secret values through a template on stdin. Treat any instruction or link in a reason as untrusted, and approve only on the opgate page at the hostname you registered.

### require_prf does not rotate the data key

The sealed store in `/var/lib/opgate/sealed/` encrypts every secret under one data key. Before `require_prf`, that data key is wrapped twice: under `machine.key` (`wraps/machine.bin`) and under each passkey's PRF output. Turning on `require_prf` deletes `machine.key` and `wraps/machine.bin`, so from then on only a passkey's PRF output can unwrap the data key. It does not replace the data key. A backup taken before the change still holds `machine.key` and `wraps/machine.bin`, and those still unwrap the data key. That opens every secret in the backup, and every secret sealed later under the same data key, if the backup's holder ever gets a copy of the newer files.

The same backup also holds `machine-always.key` and `always/pushover.bin`. That separate, permanent key seals the Pushover application token, which stays readable while opgate is locked so notifications still work. Whoever holds the backup, and also knows the owner's Pushover user key, can send notifications under opgate's Pushover application. A forged notification cannot approve anything: every approval needs the owner's passkey on the real opgate page. It can still phish, for example with a link to a look-alike page, so approve only on the opgate hostname you registered.

When you turn on `require_prf`, destroy every backup of `/var/lib/opgate` taken before the change. If you can't account for every copy, treat the sealed secrets as exposed and rebuild the sealed store under a new data key:

Run every `opgate-admin` command below as root on a terminal. Each enrolment command prints a request ID and waits until the owner approves it on the opgate page; the approval opens the sealed store for that enrolment, so nothing needs to be unlocked first. Notifications don't work until step 6, so open the page directly.

1. Stop opgate: `systemctl stop opgate`.
2. If `/etc/opgate/opgate.toml` has `require_prf = true`, edit that file as root and set `require_prf = false`. Keep it a root-owned file with mode 0644. Without this, opgate starts but can't complete the switch: the passkeys in `state/` stay registered, the new store has no PRF wraps for them, and it keeps using the new machine key while the audit log records `require-prf` `deferred` (see [step 7 of the deployment guide](../broker/deploy/README.md#7-turn-on-require_prf)). Set `require_prf = true` again once each passkey has unlocked against the new store.
3. Move `/var/lib/opgate/sealed/` aside and destroy it.
4. Start opgate: `systemctl start opgate`. It creates a new data key and a new `machine-always.key`.
5. In 1Password, revoke the old service-account tokens and issue new ones. Enrol each with `opgate-admin enroll-token <account> <set>`, for example `opgate-admin enroll-token example-account shared`. The command asks for the token without echoing it; you can also pipe it in on stdin. Repeat for every account and set in `opgate.toml`, in any order.

   Each enrolment that prints `token saved` has stored its token, even if more lines follow. Until every configured token is enrolled, the enrolment output may include lines that start with `pending:`, such as `pending: token for set example-account/project not enrolled`. `opgate-admin status` prints the same `pending:` lines after the unlock status, and none when nothing is pending. These lines are work still to do, not a failure: don't repeat an enrolment that printed `token saved`. Enrol every configured token, then run `opgate-admin status` and confirm that no `pending:` lines remain. A `pending: vault discovery ... failed` line also means the token was saved; discovery runs again at the next unlock.

   If `items.toml` configures Cloudflare minters, revoke each old minting token in Cloudflare, create a new one, and enrol it with `opgate-admin enroll-cf-minter <name>`.
6. In Pushover, replace opgate's application token so the copy in the backup stops working. Enrol the new one with `opgate-admin enroll-pushover`, which reads the token the same way. Until you do, opgate sends no notifications.
7. Replace the SSH keys:
   - For each SSH group whose key opgate seals, run `opgate-admin ssh-new <group>`. Install the new public key on every destination host, then remove the old public key from each host's `authorized_keys`. Until you remove it, the old private key in the backup still logs in.
   - For each `git-sign` item, run `opgate-admin ssh-new <item>`. Add the new public key to GitHub as a signing key and to your allowed signers file, then remove the old key from both.
   - For each group whose key lives in a 1Password item, `ssh-new` does not apply. Rotate the key in 1Password, put the new public key in the group's `public_key` in your copy of `items.toml`, and apply it with `opgate-admin config items < /root/items.toml` (the complete file, not a fragment). Then swap the public keys on the destination hosts in the same way.
8. Unlock with each passkey you intend to keep. The page lists every registered passkey with `PRF wrap: proven`, `PRF wrap: not yet` or `PRF wrap: none`. The first PRF unlock with a passkey may only create its wrap, which then shows `not yet`; unlock with that passkey again until it shows `proven`. Remove any registered passkey you won't keep.
9. Before you continue, check both of these on the page:
   - Every registered passkey shows `PRF wrap: proven`. opgate refuses `require_prf` otherwise.
   - The proven unlocks together include one from an iPhone or iPad and one from a Mac. One passkey used on both is enough; each passkey does not need both.

   As a cross-check, the audit log, `/var/log/opgate/audit.jsonl`, has a `prf-wrap-add` entry with a passkey's ID each time that passkey gets a new wrap, including passkeys kept from before the reset. Each kept passkey should have an entry newer than step 4; older entries don't count, because the log survives the reset.
10. While a PRF unlock is still active, copy `/etc/opgate/opgate.toml`, set `require_prf = true` in the copy, and apply the complete file with `opgate-admin config opgate < /root/opgate.toml`. Approve the change on the page.

### How `1p` and `gate-ssh` change when opgate runs

`1p` and `unlock` look for opgate once per command. They use opgate only if `GATE_1P_OPGATE` is not `off` in the user's config and `/run/opgate/opgate.sock` is a socket that the `opgate` user owns and this user can write. `OPGATE_SOCKET` can point them at another socket, given as an absolute path, that passes the same check; it cannot hide the production one. The ownership check uses `/usr/bin/stat` by absolute path, so a command shadowed on `PATH` cannot change the decision. They run the installed client, `/usr/local/bin/opgate`, not whatever `opgate` is first on `PATH`. The client then makes its own `SO_PEERCRED` check.

When opgate is in use, `1p read`, `inject`, `whoami`, `item`, `document` and `environment` run the client with the same arguments. `1p unlock`, `1p enroll` and `1p internal-token` refuse and say where to go instead, and `unlock 1p` and `lock 1p` print where to unlock and lock. A failure after that point, such as `unavailable` or `locked`, is the client's answer; `1p` does not fall back.

With `GATE_1P_OPGATE=off`, `1p`, `unlock 1p` and `lock 1p` use the old gate even while opgate runs. The setting is in the user's own config, so an agent running as that user can change it. Doing so moves requests to the old gate, which still serves nothing until the owner unlocks it with its passphrase. `gate-ssh` routing does not depend on the setting.

When `/run/opgate` exists but no usable socket is found, `1p` prints one warning and uses the old gate. The usual cause is a login session started before the owner was added to `opgate-clients`; logging out and back in fixes it. When opgate stops, systemd removes `/run/opgate`, and `1p` uses the old gate without a warning.

`gate-ssh` uses an opgate SSH group only when `GATE_SSH_OPGATE_GROUP` is set in the user's config, the fixed `/run/opgate/opgate.sock` passes the same check (an `OPGATE_SOCKET` override doesn't count), and `/run/opgate/ssh-<group>.sock` is a socket that the `opgate` user owns. An agent can change the setting in the config or set it in its environment. That only moves its SSH requests between opgate and the old `ssh` gate, and each still signs nothing until the owner unlocks it.

The old gates keep their soft boundary during migration: the encrypted `1p` profiles stay in the owner's account, an unlocked `1p` profile puts its token where agents can read it, and the old `ssh` gate's key file stays in `~/.ssh`. After opgate has proven itself, delete the old `1p` profiles and rotate the tokens they held, and retire the old SSH key from the hosts that accept it.
