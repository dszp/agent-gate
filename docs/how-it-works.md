# How opgate works

opgate lets an AI coding agent use 1Password secrets and SSH keys without ever holding a 1Password service-account token or an SSH private key. The agent asks opgate for one thing at a time, and you approve on a web page with a passkey.

The screenshots on this page come from the real approval page running against made-up data. Every account, vault, item, project and ID in them is fictional.

## Requirements

Check these before you set opgate up. opgate has been tested on one host only: AlmaLinux 10.3 on x86_64, with kernel 6.12, systemd 257, Bubblewrap 0.10, SELinux enforcing, and 1Password CLI 2.42.0.

You need all of the following:

- **A Linux host with systemd**, where your agents run under your own Unix user. You need root on it, and a root login that does not come from your account: the VM console, or SSH as root from another machine.
- **A 1Password account** where you can create vaults and service accounts. Your 1Password plan must include service accounts. Each account opgate serves needs up to three service accounts, one per vault set. The host needs the 1Password CLI, `op`, at `/usr/bin/op`, or at the path you set with `op_bin`.
- **A Tailscale tailnet** where you can tag devices and edit the access policy, with MagicDNS and HTTPS certificates turned on. opgate joins the tailnet as its own device, with Tailscale built in, so the host doesn't need `tailscaled` for the page. Every device you approve from must be on the tailnet.
- **A browser with passkeys** on each device you approve from.
- **Build tools for the installer:** Bubblewrap and util-linux (`bwrap`, `setpriv`, `unshare` and `findmnt` in `/usr/bin`), the Go toolchain version named in `broker/go.mod` at `/usr/local/go`, and unprivileged user namespaces turned on. opgate builds itself from source in a Bubblewrap sandbox.
- **An agent that can load the opgate skill**, or take its contents as instructions. See [The agent skill](#the-agent-skill).
- **Optionally, a Pushover account** for notifications when the page is closed.

### Passkey PRF needs an iPhone or iPad and a Mac

`require_prf` makes the sealed store open only with your passkey, so root or a copy of the VM can't decrypt the tokens. opgate switches to `require_prf = true` only after every registered passkey has unlocked with PRF, and PRF unlocks have succeeded from both iOS and macOS. Approvals have been tested with 1Password passkeys in Safari on iOS (in a tab and as a Home Screen app) and on macOS, and in a Chromium browser on macOS.

If you approve only from Windows, Android or Linux, opgate runs, but you can't turn on `require_prf`. A machine key on the host then stays able to open the sealed store.

### Other distributions

opgate hasn't been tested on any other distribution. Expect these differences:

- **Ubuntu 23.10 and later** block unprivileged user namespaces through AppArmor by default. The installer's Bubblewrap check then fails. Allow Bubblewrap with an AppArmor profile, or change `kernel.apparmor_restrict_unprivileged_userns`.
- **Kernels before 6.2** have no `dev.tty.legacy_tiocsti` setting. This includes Debian 12 and the Ubuntu 22.04 release kernel. Without it, a process running as your user can type into your terminal, and the [root prerequisite](security-model.md#the-root-prerequisite) can't be met that way.
- **Other paths and tools:** the installer calls fixed paths such as `/usr/bin/bwrap`, `/usr/sbin/useradd` and `/usr/bin/getent`, and needs GNU coreutils. Distributions that place these elsewhere, or use BusyBox or a non-systemd init (Alpine, for example), need changes to the scripts.
- **Sandbox settings:** `opgate.service` sets strict systemd sandbox options, including `MemoryDenyWriteExecute`. If `op` fails under them, [the deploy guide](../broker/deploy/README.md) says which line to remove.
- **SELinux and AppArmor** policies other than AlmaLinux's default targeted policy are untested, as are ARM64 hosts and WSL.

## What opgate does

opgate is a small daemon that runs on the same host as your agents, under its own Unix user, `opgate`. It holds the 1Password service-account tokens and the SSH private keys. No file that your agents' Unix user can read contains them.

An agent never gets a service-account token or a private key. Through the `opgate` command (or `1p`, which forwards to it while opgate is running, and `gate-ssh`, if you point it at an SSH group), it asks for one of these:

- one secret value, such as `op://<vault-id>/<item-id>/password`
- one SSH signature, to log in to a host with a key that stays inside opgate
- one signature on a git release tag, approved tag by tag
- one allowed 1Password operation, such as listing or creating an item
- a scoped Cloudflare API token, for a scope you approved (see [Cloudflare tokens](#cloudflare-tokens))
- a GitHub token that lasts at most one hour, for a scope you approved (see [GitHub tokens](#github-tokens))

opgate answers only within what you have approved. You approve on a page that opgate serves on its own tailnet name, for example `https://opgate.example.ts.net`, and only to the devices you list. Each approval is one passkey assertion that covers exactly what the page showed you. Locking never needs a passkey, and restarting opgate locks everything.

### Vault sets

Each 1Password account that opgate serves has up to three sets of vaults. Each set has its own service account, so 1Password itself keeps the sets apart.

| Set | Example vault | Holds |
|---|---|---|
| `shared` | `Agents-Shared` | The vaults your agents already use. |
| `project` | `Agents-Projects` | Secrets that approved projects read on every run. |
| `sensitive` | `Agents-Sensitive` | High-value items: SSH keys, infrastructure API tokens, vault passwords. Open access never reaches this set. |

### What you can unlock, and for how long

| Unlock | Serves | Default / maximum |
|---|---|---|
| **Daily arm** | Project refs you have already approved, read-only, from the `shared` and `project` sets. Also needed to mint or refresh approved Cloudflare tokens, to mint approved GitHub project tokens, and to run `opgate ref-id`. | 10h / 24h |
| **Open access** | Reads and writes in the `shared` set, the `project` set or both, for any agent, without a project. | 2h / 12h |
| **Sensitive items** | One named item each, such as an Ansible vault password, and only for the projects that item lists. A preset unlocks several at once. | Set per item |
| **SSH groups** | One SSH key per group. opgate signs logins while the group is unlocked. | Set per group |

An item can also be limited to a number of uses, or need an approval for every use.

Every unlock happens on the page, with your passkey. An agent that finds the daily arm, a sensitive item or an SSH group locked can ask you with `opgate request-unlock arm` or `opgate request-unlock <name>`: the request shows on the page, ticked like the others, and approving it unlocks for the default time, unless you pick another duration under Unlock or tick a preset that covers the item. Agents can't request open access; they ask you in chat and give you the page address. An agent that queued a request can run `opgate wait` in the background and resume as soon as you approve or deny it.

### Signing git tags

A `git-sign` item holds an SSH key that signs annotated git tags. git runs opgate as its signing program (`gpg.ssh.program`), so `git tag -s` sends the tag to opgate and waits. opgate checks that the data is a tag object, queues a request, and shows you the tag name, the type and full ID of the object it points to (normally a commit), the tagger and the first line of the message. Each tag gets its own request and needs its own approval; nothing unlocks git signing for a while. When you approve, opgate signs that one tag and git writes it. If you deny it, or the wait passes 5 minutes, the tag isn't created.

opgate signs only tags, and only in git's namespace. It refuses commits, so leave `commit.gpgsign` off. The setup is in the [README](../README.md#git-tag-signing).

### Projects

A project is a directory with a manifest, `.agents/vault.json`, that lists the refs the project needs:

```json
{ "secrets": ["op://demovaultprojects000000001/demoitemstagingdb000000001/password"] }
```

Refs in a manifest name the vault, item and any section by 1Password ID, so a committed manifest names no account, vault or item; the field may be a name. `opgate ref-id` converts a name ref to its ID form, and needs the daily arm or open access. The first time a project asks for a ref, opgate refuses and queues a request for you. You approve each (project, ref) pair once. After that, opgate serves the ref whenever the daily arm is on, without asking again. A ref in a sensitive item follows that item's rule instead: the item must be unlocked, and a per-use item needs an approval every time.

Every agent on the host runs as the same Unix user, so any agent can claim to be any project. Approve a ref for a project only if you would let every agent on the host read it while the daily arm is on.

### The agent skill

Your agents need to know how to work with opgate, and they learn it from [`broker/skill/opgate.md`](../broker/skill/opgate.md). Without it, an agent sees a refusal such as `not_approved` or `locked` and has no way to tell whether to wait, retry or ask you. The skill tells the agent:

- which `opgate` and `1p` commands exist, and which work only under open access
- to pass a reason with each request, so the page shows you why it asked
- how to write ID-only refs, convert name refs with `opgate ref-id`, and write a project's `.agents/vault.json` manifest
- when to wait for your approval, and what to tell you while it waits
- which refusals queue a request for you on their own, and how to request the daily arm or an unlock for a locked item or SSH group with `opgate request-unlock`, and how to wait for your decision with `opgate wait`
- to give you the request's link, or the page address, on a line of its own whenever it needs you to approve or unlock something
- what each failure word means and what to do about it
- when to suggest moving a settled project's secrets into the `project` vault
- how to get Cloudflare tokens with `opgate cf`, instead of `wrangler login`
- how to use git and `gh` with opgate's GitHub tokens, instead of `gh auth login`

The file is a Claude Code skill. For Claude Code, link it as `~/.claude/skills/opgate/SKILL.md`, so it stays current when you update the checkout. For another agent, add its contents to that agent's instructions.

## The pieces

```mermaid
flowchart LR
  subgraph host["Agent host"]
    agent["AI agent<br/>runs as your Unix user"]
    client["opgate, 1p or gate-ssh<br/>client commands"]
    sock[("Unix sockets in /run/opgate<br/>opgate-clients group only")]
    daemon["opgate daemon<br/>runs as user opgate"]
    sealed[("Sealed tokens and SSH keys<br/>/var/lib/opgate")]
    log[("Audit log<br/>/var/log/opgate")]
  end
  op["1Password<br/>one service account per vault set"]
  push["Pushover<br/>optional"]
  device["Your phone or desktop<br/>with a passkey"]
  page["Approval page<br/>opgate's own tailnet node"]

  agent --> client --> sock --> daemon
  daemon --> sealed
  daemon --> log
  daemon -- "reads and writes" --> op
  daemon -- "new request" --> push -- "notification" --> device
  device -- "HTTPS over the tailnet<br/>listed devices only" --> page
  page --- daemon
```

Two layers decide which devices can open the page: your tailnet policy, and the `allowed_nodes` list in opgate's configuration. Set the tailnet policy so the agents' host can't reach the page at all. Even a device that can open the page needs a registered passkey to approve anything.

## Remote machines

A second machine, such as a Mac you develop on, can use this opgate without running its own. Approvals stay on one page, with the same passkeys and audit log.

The Mac runs the same `opgate` commands with `OPGATE_REMOTE=<ssh host alias>` set. Each command runs `ssh` to a system user on the opgate host named `opgate-r-<name>`. That user's only key is restricted to `opgate relay`, which passes one request to the local socket and the answer back. The daemon sees an ordinary local caller. It names the machine from its own `[remote.<name>]` entry for that user's UID, never from anything the Mac sends.

What differs for a remote caller:

- **Projects are namespaced.** A Mac project is `remote:<name>:<path>`. An approval for it serves no local project and no other machine. In an item's `projects` list, `"*"` means local projects only, `remote:<name>:*` means every project on that machine, and `remote:<name>:/<path>` names one.
- **The page shows the origin.** With remote machines configured, the page has one tab per origin, "This host" first. Each tab holds that origin's pending requests and its open-access window, and the tab label counts what is pending. The approve and deny bar acts only on the active tab. A row whose machine is no longer configured shows on "This host" as `(remote, not configured)`.
- **Open access is per origin.** The Unlock section opens a window for this host and one for each machine, each with its own sets and duration. `opgate status` on the Mac shows its own window.
- **Some things are not available.** `vault-pass` returns `unsupported`, "not available to remote callers". SSH groups can't be reached at all: their agent sockets are on this host, and the machine's key is `restrict`ed, so it can't forward one. `ssh` on the Mac reports that it has no agent. A remote `opgate request-unlock <group>` is allowed, and an approval unlocks the group for this host.

[`broker/deploy/README.md`](../broker/deploy/README.md#10-add-a-remote-machine-optional) has the setup and the revocation steps. [Remote clients](security-model.md#remote-clients) covers the trust model.

## Cloudflare tokens

Owners who deploy Workers with `wrangler login` leave a long-lived OAuth login in their home directory. It carries broad OAuth scopes, and any agent running as the owner can read it. opgate replaces that login with tokens it mints for one job at a time, so an agent that deploys a Worker can't edit DNS or manage your Access apps. A deploy token still covers every Worker in the account, because Cloudflare's per-Worker scoping isn't usable yet.

opgate holds a **minter**: a Cloudflare token whose only permission is creating other tokens. It keeps the minter sealed like a service-account token and never serves it. Cloudflare refuses a token that has more permission than the token that created it, so the minter's own permissions bound everything opgate can grant. Cloudflare support stays off until you configure a minter.

Agents get tokens through `opgate cf` in two ways:

- **A project's deploy token.** The project declares the access it wants under a `cloudflare` key in `.agents/vault.json`: permission groups for the account, and for the zones each applies to. A deploy token holds Workers Scripts Write on the account, so it covers every Worker there; Cloudflare's per-Worker scoping isn't usable yet. The first time a project asks, and whenever that entry changes, opgate queues a request. The page lists every permission group and resource by name and marks broad ones, such as all zones, any Access or Zero Trust permission and account-level writes. You approve it with a passkey and choose the mode. From then on, `opgate cf run -- wrangler deploy` mints a token for the approved scope, as long as the daily arm is on. The token ends when the arm ends, or when you lock. If the manifest stops matching the approved scope, opgate answers `scope_changed` and queues a new request.
- **A token for one change.** For wider work, the agent runs `opgate cf request --minter <name> --hours <n> -i scope.json`. The page shows the reason, the scope and the lifetime. You can shorten the lifetime but not widen the scope. After you approve, opgate mints the token and only callers in the requesting project can use it, with `opgate cf run --change <id>`. The lifetime defaults to 2 hours and is at most `change_max` (12 hours unless you configure another); the token has its own Lock button. The daily arm ending doesn't end it. If the mint fails, Status lists the change with the error and a Lock that ends it.

`opgate cf draft` reads the project's `wrangler.jsonc`, `wrangler.json` or `wrangler.toml` and prints a proposed `cloudflare` entry, so the agent doesn't have to guess permission group names. It grants nothing.

A built-in deny list refuses permission groups for API tokens, account membership and roles, billing and user identity, in every scope and mode. If a deny entry matches no group in Cloudflare's current list, opgate refuses to mint for that minter until you look into it. A scope that names a denied group is refused with `scope_denied` before anything is queued. opgate checks again at every mint, so a deny entry you add later stops the next mint for a scope you approved before it. A token already minted runs until it ends; lock or revoke it to stop it sooner. If the minter check fails, even on a timeout, opgate mints nothing for that minter until a later check passes, at the next daily arm or when you enrol the minter again.

Every minted token is named `opgate <host-label> <project> daily <date>`, `opgate <host-label> change <request-id>` or, for stored mode, `opgate <host-label> <project> stored <date>`, so you can spot it in the Cloudflare dashboard. Every mint, expiry change, delete and serve is in the audit log, which never holds a token value.

### Choose where tokens may be used

Each minter's `minted_ip` setting puts a client IP filter on the tokens it mints. `"none"` (the default) sets no filter. A list of CIDRs is always applied. `"egress"` filters to this host's public address, which opgate learns from Cloudflare's trace endpoint and trusts for 5 minutes before the next mint or serve checks it again: a daily token is replaced when the address changes, and a per-change token is deleted and answers `mint_failed`, so the agent requests a new change. Callers on a remote machine leave from another address, so `"egress"` doesn't filter their tokens; configure CIDRs for them.

When you arm again while a daily token is live, opgate moves the token's expiry to the new arm's end. Cloudflare's update replaces the whole token, so opgate sends the policies you approved and the filter it recorded at mint, never what Cloudflare returned. If the token read back afterwards doesn't show the new expiry and the recorded filter, opgate mints a replacement and deletes the old token after a short grace period.

On a host with both IPv4 and IPv6, the address the probe sees may belong to the other family from the one the client tool uses. The `/32` or `/128` filter that `"egress"` sets then refuses the token. Use CIDRs that cover both families.

### Locking and restarts

opgate accepts 16 connections at a time from one Unix user. Agents run as your user, so up to four connections past that limit are still read, for a quarter of a second each, and served only if they ask for a lock. That lets `opgate lock` through when an agent holds every slot. The socket can't tell your shell from an agent, though, so an agent that keeps opening connections can still crowd a lock out; the page's Lock buttons don't use the socket and always work.

`opgate lock cf` and `opgate lock all` delete every daily and per-change token at Cloudflare before they return. If a delete fails, or a token can't be deleted yet, the command exits `unavailable` and says how many tokens are left; opgate has already stopped serving them. Every other lock that ends daily tokens, such as `opgate lock arm` or a lock on the page, stops serving them at once and deletes them in the background; the page's Cloudflare section lists a token until Cloudflare has confirmed the delete. Stored-mode tokens survive every lock: revoke the approval to end one. Restarting opgate ends daily and per-change tokens: it keeps no unlock in memory, so it deletes the leftover tokens as soon as the sealed store can open. Under `require_prf` the store opens only with a passkey, so the tokens wait for the next arm, unlock or approval, and Cloudflare's own expiry ends them first if that comes sooner. Until they are gone, the page shows "N Cloudflare tokens awaiting cleanup", `opgate status` shows the same count, and `lock cf` exits `unavailable` with it. opgate also sweeps expired tokens every hour.

opgate deletes tokens through the minter that minted them, so it refuses a config reload that removes a minter, or changes its kind or account, while an approval, an unlocked change, a token or a stored item still uses it. Revoke or lock those first.

opgate still starts when `items.toml` already lacks such a minter, or gives it another kind or account, because refusing to start would block every secret. It keeps the records, mints nothing for an approval or change made for the minter's old account (`mint_failed`), and sends no delete for a token made under the old kind or account: the new one would answer "not found", which opgate would take as deleted. It logs one `cf-minter-missing` event per minter and shows the minter on the page. To clear it, restore the minter in `items.toml` and reload; a reload that moves the minter back is allowed. When no token is left, revoking what uses it also clears it. A token record that no configured minter reaches is dropped, with no delete sent, once its expiry has passed, because Cloudflare has ended the token.

### Stored mode

Stored mode is for a project that needs a Cloudflare token longer than a day, such as a scheduled job. You choose it per project when you approve the scope. You pick a project vault and a lifetime in whole days: 90 by default, up to `stored_max` (at most 365).

opgate mints the token and writes it as an API Credential item in that vault, with the token in `credential`, the project and minter in the notes and the `stored_tags` tags. The page shows the item's ref, `op://<vault>/<item>/credential`. The project lists that ref in `secrets` and runs `opgate run`. `opgate cf run` and `opgate cf token` answer `unsupported` for a stored project. Locking doesn't delete stored tokens; that is what you trade for the longer life.

- **Refresh.** While the daily arm is on and less than 20% of the token's lifetime is left, opgate mints a replacement with the minter's current `minted_ip` filter and the approved scope. It writes the replacement into the same item, then deletes the old token. Refresh needs the seal open, so a project that never sees an arm runs out at the end of the token. If the item update fails, opgate deletes the new token, keeps the old one and tries again in an hour; the page's "Last failure" shows why.
- **Revoke.** Revoking the approval on the page deletes the token first and then the item. The audit log records `cf-scope-revoke` when you decide and again when both are gone. Moving a project to daily mode or to another vault does the same for the old token and item. A new approval into the same vault keeps the item and writes the new token into it. If the new approval shortens the lifetime, the old token is deleted at once. A stored mint that fails or stops, at approval or after a restart, is retried by the next armed pass while the seal is open; until it lands the page says the token is not written yet.
- **Items not yet deleted.** If an item delete fails, the page lists "1Password item <ref> is not deleted yet" under the approved scopes. opgate retries whenever the seal is open, at most hourly after a failure. You can also delete the item in 1Password; the entry clears at the next retry.
- **Unclear writes.** When `op` times out, opgate can't tell whether it wrote the item, so it keeps the new token and records it. Each hour that `op` keeps timing out leaves one more live stored token, all recorded, and the first successful write retires every one. An unclear item create can leave a duplicate item that holds a dead token; delete it by hand. A crash can leave a stored-named token at Cloudflare until it expires.

The audit log records a failed stored mint as `cf-mint failed` with a fixed detail. 1Password errors appear only as a class, such as `op timed out` or `item not found`, never as `op`'s output.

## GitHub tokens

A `gh auth login` token, a `~/.git-credentials` file or an SSH key for GitHub is a standing credential that any agent running as you can use. opgate replaces it with GitHub App **installation tokens**, which GitHub expires after one hour.

opgate holds a **minter** for each installation of a GitHub App: the app's private key, sealed like a service-account token and never served, with the app's client ID, installation ID and account from `items.toml`. The app's permissions and the installation's repository selection bound everything opgate can grant. opgate checks at enrolment and at each daily arm that the installation belongs to the configured account and isn't suspended. Pushes, pull requests and releases made with these tokens show the app's bot as the actor.

Agents get tokens in two ways:

- **A project's token (daily mode).** The project declares its repositories and permissions under a `github` key in `.agents/vault.json`. The first use, and every change to the entry, queues a request that you approve with a passkey. After that, opgate mints a token for the approved scope while the daily arm is on. It serves the same token again while more than 10 minutes remain, and then mints a new one. When the arm ends or you lock, opgate revokes the token at GitHub. A manifest that no longer matches the approval answers `scope_changed`.
- **A token for one change.** `opgate gh request --minter <name> --hours <n> -i scope.json` asks for wider or different work, including the `workflows`, `environments` and `actions` write permissions that a project scope can't hold. The window defaults to 2 hours and is at most `change_max` (12 hours at most); you can shorten it. Only the requesting project can use the token, or, for a request made outside any project, the same user on the same machine. opgate mints a new one-hour token as needed until the window ends. A change has its own Lock button and outlives the daily arm, but not a restart.

git gets its token from `opgate gh git-credential`, a credential helper for `https://github.com`. git passes it the repository path, and the helper returns the project's token, or a change token, only if its scope covers that repository. Otherwise it tells git to stop, so git asks no other helper or prompt, unless you set `helper_fallback = "askpass"`. `gh` and other tools run through `opgate gh run`, which sets `GH_TOKEN` and `GITHUB_TOKEN` for that command.

**Custody and revocation.** GitHub revokes a token only when the call is made with that token, so opgate keeps each live token in memory, and an encrypted copy on disk for revoking after a crash. The copy is encrypted to a public key; the private key is in the sealed store, so the copies can be read only while the store is open. `opgate lock gh`, `lock all`, the end of an arm or a change window, and a clean stop revoke the tokens. After a crash, opgate revokes what is left the next time the store opens, and GitHub ends each token within the hour regardless. A revoke that fails is retried.

**On the page.** A GitHub request shows the project, the minter and account, the agent's reason, and one line per permission and repository. A permission that only a per-change token can hold carries a PER-CHANGE mark, and a scope over many repositories is marked too. A per-change request adds chips for its window. Status lists each live token with a Lock button, Approved GitHub scopes lists each approval with Revoke, and GitHub minters shows each installation's verification, account, repository selection and permissions. A minter's line turns red when GitHub has suspended the installation or its last mint failed, and the card says why. [Approval page examples](client-approval-examples.md#github) has screenshots.

**A renamed or moved repository.** An approval names repositories, not GitHub's repository IDs, so it doesn't follow a rename or a transfer. The next mint for the approved scope fails, and the minter shows "Last mint failure: scope_unsupported", with GitHub's message that a repository does not exist or is not accessible to the installation. Update the project's `github` entry to the new name and approve the new scope, then revoke the old one.

[`broker/deploy/README.md`](../broker/deploy/README.md#12-add-github-minters-optional) has the setup, and [GitHub tokens](security-model.md#github-tokens) in the security model covers the limits.

## One request, start to finish

This is the path of a project ref the first time an agent asks for it.

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant C as opgate client
  participant D as opgate daemon
  participant N as Pushover
  participant O as You, on the page
  participant P as 1Password

  A->>C: opgate read op://vault-id/item-id/password
  C->>D: request with the project and OPGATE_REASON
  D->>D: ref is in the manifest but not approved, so queue it
  D-->>C: not_approved with a request ID
  C-->>A: opgate: not_approved: queued as request ID
  D->>N: new request, linking to /r/request-id
  N->>O: notification
  O->>D: open the page
  D-->>O: pending request, pre-ticked
  O->>D: begin an approval for the ticked selection
  D-->>O: challenge and summary for the sticky bar
  O->>O: review the summary, press Approve, confirm the passkey
  O->>D: passkey assertion
  D->>D: verify the assertion, record the approval and any unlock
  A->>C: you say it is approved, so the agent runs the command again
  C->>D: same request
  D->>P: read with the project set's service account
  P-->>D: secret value
  D-->>C: secret value
  C-->>A: value on stdout
```

The passkey signs a challenge for the exact payload opgate built when the page asked for it. opgate then carries out that stored payload, never anything sent with the signature.

## Walkthrough: approving a request

The example below follows an agent working in `/home/alex/projects/webshop`. Its manifest lists two refs, `staging-db / password` and `smtp-relay / credential`, in the `Agents-Projects` vault of the `example-org` account. Nothing is approved yet, and the daily arm is off. [Approval page examples](client-approval-examples.md) shows more kinds of request, such as git tags, Cloudflare scopes and remote machines, in the dark theme.

### 1. The agent asks and is refused

The agent sets a one-line reason and asks for the secret:

```console
$ OPGATE_REASON="run the staging migration: needs the staging database password" \
    opgate read 'op://demovaultprojects000000001/demoitemstagingdb000000001/password'
opgate: not_approved: queued as request Qd7mWx2PbR9kTn4sLh8vZa
Approve the request at:
https://opgate.example.ts.net/r/Qd7mWx2PbR9kTn4sLh8vZa
$ echo $?
77
```

Nothing waits by default: the command fails at once, and the request stays queued for you. The agent tells you what the secret is for and passes on the link, which opens this request on the page, then carries on with other work. If you're in the session and say you'll approve now, the agent can add `--wait 3m` to hold the request open until you decide.

If Pushover is enrolled, opgate sends a notification that links straight to the request, at `https://opgate.example.ts.net/r/<request-id>`. If the page is already open in a background tab with **Notify me** turned on, the browser shows a notification too.

### 2. Review the pending requests

Open the page. Each pending request shows the project, the readable name of the ref, the raw ID-only ref and the agent's reason. Pending requests are already ticked; while an admin request is pending, only the newest admin request is. Untick any you don't want, one at a time or with **Untick all**.

![The opgate page on a desktop browser. Status says everything is locked. Two pending requests from /home/alex/projects/webshop are ticked: smtp-relay / credential and staging-db / password in Agents-Projects, each with the agent's reason. The Unlock section starts below them, and a sticky bar at the bottom reads "2 items to approve" with Deny selected (2) and Approve (2) buttons.](images/how-it-works/desktop-pending.png)

On a phone the same page stacks into one column, with the sticky bar at the bottom of the screen:

![The opgate page at phone width. Three ticked pending requests from /home/alex/projects/webshop are listed one under another, and the sticky bar at the bottom shows "3 items to approve", Deny selected (3) and Approve (3).](images/how-it-works/phone-pending.png)

### 3. Choose any unlocks

An approved project ref from the `shared` or `project` set is served only while the daily arm is on. If the arm is off, tick **Daily arm** in the Unlock section and pick a duration. Unlocks are never ticked for you.

![The Unlock section. Daily arm is ticked with 10h selected. Below it are Open access with Shared, Project and Both scopes, the sensitive items "Ansible vault password" and "Deploy SSH key", and an "Ops" preset, each unticked with duration chips.](images/how-it-works/desktop-unlock.png)

The other rows work the same way:

- **Open access** lets any agent read and write in the chosen set, without a project. Choose **Shared**, **Project** or **Both**.
- **Sensitive items** unlock one item each, for the projects that item lists.
- **Presets** unlock a group of sensitive items together.

### 4. Check the summary bar, then approve

The sticky bar shows what the passkey will sign. opgate builds this summary from the exact payload, so it is the authority, not the cards above it. Open it to see each line.

![The sticky bar expanded. Under "Unlock" it lists "Daily arm for 10h". Under "Approve" it lists the two webshop refs, each with account example-org, the vault, item and field names, and the raw op:// ref. The Approve (3) button is enabled.](images/how-it-works/desktop-summary-bar.png)

Press **Approve**, or press Return when no field, button or link has focus. Your browser or operating system then shows its passkey prompt for `opgate.example.ts.net`, for example Face ID, Touch ID or a password manager. Confirm it. One passkey assertion approves everything in the summary.

The screenshots can't show the passkey prompt, because it belongs to the browser and the operating system rather than to the page.

If a new request arrives while the page is open, opgate holds **Approve** and Return off for a short wait, 2 seconds by default. The bar opens, marks the new lines **New** and shows "New request added — review before approving.", so a request that arrived a moment ago can't be approved by a keypress you meant for something else. Loading the page and your own ticks never start this wait.

![The sticky bar during the wait. A third request, payment-sandbox / credential, is marked NEW. The bar says "New request added — review before approving." and the Approve (3) button is greyed out.](images/how-it-works/desktop-new-request-settle.png)

To refuse instead, leave the requests ticked and press **Deny selected**. The browser asks you to confirm, for example "Deny 2 requests from /home/alex/projects/webshop?". Denying needs no passkey. A waiting agent gets `denied` at once, and the same ref can't be requested again for 5 minutes.

### 5. See what is now served

After the approval, Status shows the daily arm and when it ends. Each unlock has its own **Lock** button, and **Lock all** locks everything.

![The Status section showing "Daily arm, until 01:00 AM (10h 0m left)" with a Lock button, and a Lock all button below.](images/how-it-works/desktop-status-armed.png)

Approved refs starts folded behind its heading, which counts the refs and projects; open it to see every approval by project. Approved Cloudflare scopes and Approved GitHub scopes fold the same way. Each ref has one status line: "Served now" with what serves it and until when, or "Not served" with what is missing, such as "Daily arm off".

![The Approved refs section. /home/alex/projects/infra has monitoring-api / credential in Agents-Shared, and /home/alex/projects/webshop has smtp-relay / credential and staging-db / password in Agents-Projects. Each ref shows "Served now · Daily arm until 01:00" and a Revoke button.](images/how-it-works/desktop-approved-refs.png)

**Revoke** removes a single approval. Revoking needs a passkey, like any other approval.

### 6. The agent runs the command again

Once you tell the agent the request is approved, it runs the same command again and gets the value on stdout:

```console
$ OPGATE_REASON="run the staging migration: needs the staging database password" \
    opgate read 'op://demovaultprojects000000001/demoitemstagingdb000000001/password'
<the secret value>
```

From now on, this project gets this ref whenever the daily arm is on, with no new request. opgate records the approval and every value it serves in `/var/log/opgate/`: `audit.jsonl` has every event, and decisions and serves are also copied to `decisions.jsonl` and `serves.jsonl`. The page's Activity section lists the decisions and serves from the last 3 days.

## What you set up

You set opgate up once per host, as root, from a login that does not come from your own account. [`broker/deploy/README.md`](../broker/deploy/README.md) has the steps in order:

1. In each 1Password account, create the vaults and one service account per vault set.
2. Install opgate, which creates the `opgate` user, its systemd units and the admin tools.
3. Start opgate so it joins your tailnet, restrict the page to your approval devices, and register the first passkey.
4. Enrol the service-account tokens. opgate keeps them in its sealed store, and each enrolment needs a page approval.
5. Add sensitive items, SSH groups, git-sign items and presets.
6. Optionally, enrol a Pushover application for notifications.
7. Turn on `require_prf`, so the sealed store opens only with a passkey.
8. Connect your own account: log in again so you're in the `opgate-clients` group, and point SSH at any SSH groups you use.
9. Set up projects: the agent writes each project's `.agents/vault.json` manifest, and you approve its refs once.
10. Give your agents the opgate skill, [`broker/skill/opgate.md`](../broker/skill/opgate.md), as described in [The agent skill](#the-agent-skill).
11. Optionally, [add a remote machine](#remote-machines).
12. Optionally, [add Cloudflare minters](../broker/deploy/README.md#11-add-cloudflare-minters-optional) (see [Cloudflare tokens](#cloudflare-tokens)), so agents deploy with minted tokens instead of `wrangler login`.
13. Optionally, [add GitHub minters](../broker/deploy/README.md#12-add-github-minters-optional) (see [GitHub tokens](#github-tokens)), so agents push and use `gh` with minted tokens instead of a stored login.

Before you point opgate at an agent you don't fully trust, read [`docs/security-model.md`](security-model.md). It covers what opgate protects, what it needs from the host, and what it can't stop.
