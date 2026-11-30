# opgate: a secrets broker that runs as its own user

Status: design, not yet built. Date: 2026-11-29.

## Why

agent-gate today gives an agent time-boxed access to secrets, but every gate's
plaintext ends up somewhere the agent's own Unix user can read. The `sa` and
`secret` gates decrypt into a tmpfs file owned by that user. Any process running
as the owner (every coding agent, every script it writes) can read the
1Password service-account token directly and call `op` with the token's full
scope, skipping the verb allowlist. The `agent` (SSH) gate keeps the key inside
`ssh-agent`, but the encrypted key file and the passphrase prompt both live in
the owner's account, where an agent can copy the file and replace the client
that asks for the passphrase. `docs/security-model.md` already says this: the
allowlists are policy, not a boundary.

opgate moves every secret behind a second Unix user, `opgate`. Agents ask for
secrets over a Unix socket; opgate decides, logs, and answers. The owner
approves things with a passkey (Face ID on a phone, Touch ID on a Mac, through
whatever passkey manager they use) on a web page opgate serves from its own
tailnet address. Nothing the owner's user can modify sits between the owner's
finger and the decision.

Prior art: [sesam](https://github.com/inlet/sesam) (per-project manifests of
`op://` refs approved at unlock, a required reason, and an audit log, all
running as the same user). opgate takes that request/approve/log model and puts
it behind a user boundary.

## Goals

- Agents never hold a long-lived credential: no service-account token, no SSH
  private key, no token-minting key. They get individual secret values, SSH
  signatures, or short-lived tokens, and only within what the owner unlocked
  (apart from the known exceptions listed under Constraints).
- Per-project scoping. A repo lists the refs it needs; the owner approves each
  ref for that project once, and it is served while the daily arm is on.
- A free-form timed mode for exploratory work: reads and writes to the
  ordinary vaults, through opgate, for a duration the owner picks.
- Sensitive items (SSH key groups, an Ansible vault password, an
  infrastructure API token, and items added later) unlock individually, each
  with its own duration, and never as part of the daily arm or free-form mode.
- Approval from phone or computer with the same passkey and the same page.
- Every unlock, approval, secret served, signature, refusal and configuration
  change is logged by `opgate`, where the owner's user can read but not alter
  the log.
- New sensitive items and SSH key groups are added through configuration,
  without code changes.

## Non-goals

- Protecting secrets from root. While opgate is unlocked, root can read its
  memory. Until the owner's passwordless sudo is removed, opgate is the right
  structure but not yet a boundary against an agent willing to use sudo. The
  install docs must say so plainly.
- Verifying which project a request really comes from. All agents run as the
  same user, so the project is the caller's claim (see Constraints).
- Replacing the owner's own interactive `op` use on their Mac.
- A native mobile app. The web page saved to the home screen is the client.

## Anti-goals (would make this a failure even if it works)

- Approvals the owner clicks through by reflex. Requests must show project,
  ref and reason in plain text, and the per-project model must keep routine
  work from prompting at all.
- A broker that is less reliable than today's gates. If opgate is down, agents
  get a clear refusal, never a hang.
- Secrets in logs, in argv, or in any file the owner's user can read.
- Any path where the agent's user can change what opgate does: its binary, its
  configuration, its approval list, or the hostname its page is served on.

## Constraints and threat model

- **Adversary:** a process running as the owner's user (an agent, or something
  an agent wrote) that wants more than the owner approved. It can read and
  write everything the owner's user can, start processes, open sockets, and
  edit the owner's dotfiles and repos. With `kernel.yama.ptrace_scope=1` it
  cannot attach to processes it did not start.
- **Not in scope:** root, the passkey provider, Tailscale's control plane,
  1Password's servers, physical access.
- **Known exceptions the owner keeps for now (owner's decision):** paths on
  the reference host that reach secrets without opgate, each gated by a
  prompt on the owner's Mac. They stay as they are in phase 1 and are listed
  in the install docs so the "no standing credential" claim is stated with
  them:
  - an `op` proxy that resolves refs through the owner's Mac 1Password over
    forwarded sockets (`op-mode mac`); 1Password prompts on every request or
    very frequently;
  - a forwarded 1Password SSH agent socket, which prompts on the Mac the same
    way;
  - the wrangler OAuth login (a refresh token in the owner's home), removed
    when the phase-2 Cloudflare tokens replace it.
  An agent request through the Mac paths looks the same as the owner's own on
  the Mac prompt, so reflexive approval there is the residual risk.
- **Same-user project identity:** opgate learns the caller's UID and PID from
  the socket (`SO_PEERCRED`). The project is the manifest path the client
  sends, checked to exist and to be owned by the caller's UID. An agent that
  wants project B's secrets can claim to be project B. The log records every
  claim with the PID (from the socket) and the client-supplied path and
  working directory, which are labels, not evidence; per-project
  scoping limits accidents and confused agents, and anything that must hold
  against a hostile agent goes in the sensitive tier, where every unlock is a
  fresh owner decision.
- **Everything opgate executes is root-owned:** the binary in
  `/usr/local/libexec/opgate/`, the configuration in `/etc/opgate/`, and the
  `op` CLI it calls. opgate must never execute anything from the owner's home
  (for example a Node or Go toolchain under `~/.nvm` or `~/.local`).
- **The approval page's origin must not be controllable by the owner's user.**
  On the target host the owner's user is the Tailscale operator, so it can
  reconfigure `tailscale serve` on the host's own name. opgate therefore joins
  the tailnet as its own node, with its own hostname and certificate (see
  Approaches).
- **WebAuthn facts established by a test on 2026-11-29** (throwaway page,
  iPhone Safari, 1Password as the passkey provider):
  - the passkey provider asks for biometrics on every assertion, even when the
    provider app is already unlocked;
  - the passkey is synced (backup-eligible and backed-up flags set), so the
    same passkey works from the owner's other devices;
  - the sign count is always 0, so it cannot be used to detect a cloned
    passkey;
  - a home-screen web app works;
  - an app's in-app browser that reaches the page through a forwarded
    `127.0.0.1` address cannot work, because WebAuthn refuses IP origins;
  - the signed client data carries the full origin including the port, so a
    page on another port of the same host cannot produce an approval opgate
    accepts.

## Approaches considered

1. **Go, one static binary, joining the tailnet through Tailscale's `tsnet`
   library (chosen).** `tsnet` makes the program its own tailnet node with its
   own hostname and TLS certificate, so there is no second `tailscaled` to run.
   `golang.org/x/crypto/ssh/agent` implements the SSH agent protocol and is
   maintained by the Go team. The result is a single root-owned binary.
   Weakness: Go cannot reliably wipe secrets from memory; this matters little,
   because root can read the process while it is unlocked anyway.
2. **TypeScript on Node.** The owner reads it most fluently and the WebAuthn
   test page is Node. Rejected because it needs a root-owned Node and npm
   dependencies trusted at root level, has no `tsnet` equivalent (a second
   `tailscaled` running as `opgate` would be needed), and has thinner SSH agent
   libraries.
3. **Rust.** Best memory safety and secret wiping, mature `webauthn-rs`.
   Rejected because `tsnet` is Go-only (Rust reaches it only through a C
   wrapper around the Go code, or via a second `tailscaled`), its SSH agent
   crates are smaller community projects, and development is slower for a
   design the owner expects to revise after using it.

The owner chose Go.

## What gets built

### Users, files and processes

- System user and group `opgate`, no login shell for interactive use, home
  `/var/lib/opgate` (mode 0700).
- A group `opgate-clients` containing the owner's user. Client sockets are
  `0660 opgate:opgate-clients` in `/run/opgate/` (mode 0750).
- `/usr/local/libexec/opgate/opgate`: the broker binary, root-owned 0755.
- `/usr/local/bin/opgate`: the client CLI (can be the same binary dispatching
  on `argv[0]` or a subcommand), root-owned.
- `/etc/opgate/opgate.toml` and `/etc/opgate/items.toml`: configuration,
  root-owned 0644. Contains no secrets.
- `/var/lib/opgate/`: state owned by `opgate` (sealed secrets, approvals,
  `tsnet` state, audit log).
- A systemd system unit `opgate.service`, `User=opgate`, with sandboxing
  (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=true`,
  `PrivateTmp`, `ReadWritePaths=/var/lib/opgate /run/opgate /var/log/opgate`,
  `CapabilityBoundingSet=` empty, `MemoryDenyWriteExecute` if `op` tolerates
  it, `LockPersonality`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
  AF_NETLINK`). `ProtectHome=true` matters: opgate must not even read the
  owner's home, so it cannot be tricked into executing or trusting files there.
- An install script that the owner reviews and runs as root. It is the only
  part that needs root.

### Vault sets and service accounts

Three kinds of vault, each reached by its own 1Password service accounts, so
1Password enforces the separation:

| Set | Contents | Reached by |
|---|---|---|
| `shared` | Today's per-account agent vaults (one per 1Password account) | daily arm (project refs), open access |
| `project` | New per-account vaults holding only secrets for pre-approved projects | daily arm (project refs), open access |
| `sensitive` | New vault(s) for high-sensitivity items: SSH key material, infrastructure API tokens, the token-minting key | sensitive unlocks only, and only by opgate itself; never by open access |

Each (set, account) pair has its own service-account token. Account names,
vault names and token counts are configuration. On the reference host this is
3 accounts × (shared + project) plus one sensitive service account.

Open access reads whole items, so nothing whose exposure would break another
tier may live in `shared` or `project` vaults: no SSH private keys, no
token-minting keys, nothing whose own tier is `sensitive`.

### Secrets at rest

Service-account tokens and other sealed values (SSH keys if stored locally)
live in `/var/lib/opgate/sealed/`, encrypted with AES-256-GCM. The key that
decrypts them depends on which passkeys are registered:

- **Machine key (always available):** a random key in
  `/var/lib/opgate/machine.key` (0600 opgate). Protects against the owner's
  user (file permissions) but not against root or a copy of the disk.
- **PRF key (when the passkey supports the WebAuthn PRF extension):** the
  passkey returns a fixed 32-byte secret for a salt opgate chooses, only after
  user verification. opgate derives a key-encryption key from it (HKDF-SHA256)
  and wraps the data key with it. Once PRF is the only wrap (below), the
  sealed tokens cannot be decrypted while locked without the owner's passkey,
  even by root or from a VM backup. 1Password's PRF support on Apple
  platforms was unconfirmed as of 2026-11-29.

**Owner's decision: PRF-only is the goal, but only once PRF is proven on
every device the owner approves from (iOS and macOS).** Until then both wraps
exist:

- The data key is wrapped under the machine key and under each PRF-capable
  passkey. Arming uses the PRF unwrap when the assertion returns a PRF value
  and the machine key otherwise, so a device without PRF still works.
- opgate records, per passkey and per platform (from the user agent), whether
  each assertion returned a PRF value and whether it unwrapped. The page's
  Passkeys section shows this, so the owner can see when PRF has worked on
  both platforms.
- `require_prf = true` (default `false`) is the switch the owner flips once
  satisfied. Flipping it re-seals the data key without the machine wrap and
  deletes `machine.key`. From then on arming fails without a PRF value, and
  losing every PRF-capable passkey means re-enrolling tokens and SSH keys as
  root. opgate refuses the flip unless PRF has succeeded on at least one iOS
  and one macOS assertion, so it cannot be set before it is proven.
- The first build step is a PRF probe on the test page, run from both
  devices, before the sealing code is written.
- **Probe result (2026-11-29):** 1Password returned a PRF value on iOS
  (Safari and home-screen app) and macOS. The value was stable across
  approvals on each platform and identical across platforms for the same
  synced passkey. 1Password reported `prf.enabled` as false/absent at
  registration, so support must be detected at assertion time. The
  passkey-extraction check (review item 8) is still open.

Decrypted tokens live only in opgate's memory, and only while some unlock that
needs them is active. They are dropped (best effort: overwritten, references
released) on lock or expiry.

Enrolling a token: `opgate enroll-token` reads the token from stdin of a
process run by root or by `opgate` (via the install script, or `sudo -u opgate
opgate enroll-token <set> <account>`), never from the owner's user. A token
pasted into the owner's terminal would be readable by agents.
(2026-11-30) `enroll-token <account> <set>` is also allowed through the
deploy SSH forced command, with the token on stdin, for a token the agent
already holds; it still needs the page approval, which names the account
and set. Every admin request made through deploy SSH carries a signed
`via = "deploy-ssh"` field; the page titles it "… · via deploy SSH" and
the summary shows "Requested via deploy SSH", so the owner can tell an
agent-started request from one they started as root. Only account names that pass the SSH character filter (lowercase,
digits, inner hyphens) can be enrolled this way.

Enrolments that write sealed data (`enroll-token`, `ssh-import`, `ssh-new`)
open the seal themselves; the owner does not unlock first. When an unlock,
grant or held `--once` already keeps the seal open, the enrolment uses it.
Otherwise the seal opens for that one operation and closes again right
after: with the machine wrap until `require_prf` has run, and afterwards
with the PRF output of the enrolment's own page approval. The page requests
PRF on such an approval (the begin response carries the salt), and the
broker keeps that output in memory, attached to the approved request, until
the request is consumed, cancelled or expires; a restart drops it. Opening
the seal this way creates no unlock, grant or window, and is audited as
`seal` `open-for <operation> <arguments>`, only after the request
credential checks out. The output is kept only in PRF-only mode, and is
dropped if the approving passkey is removed before the enrolment runs. In
PRF-only mode with the seal closed, an approval that carries no PRF output,
or one that does not open the approving passkey's wrap, is refused on the
page with that cause and the request stays pending. If the seal was open at
approval and has closed since, the enrolment fails with the cause and
writes nothing. When no
registered passkey has a PRF wrap and the seal is closed, the request is
refused before it is queued. `enroll-pushover` writes under the permanent
machine key and never needs the seal.

### Unlock tiers

| Tier | Grants | Default / max | Notes |
|---|---|---|---|
| **Daily arm** | Approved project refs, read-only, from `shared` and `project` vaults | 10h / 24h | Required for the project gate to serve anything. |
| **Open access** | `read`, `inject`, `item get/list/create/edit/delete`, `document get/create/edit/delete`, `whoami` against `shared`, `project`, or both (chosen at unlock) | 2h / 12h | Today's `1p`, through opgate. Writes allowed. |
| **Sensitive items** | Each item in `items.toml` individually | per item | Each unlocked item expires on its own timer. Presets (for example "deploy" = an SSH key group plus the Ansible vault password) tick several at once. |

Every unlock is a passkey assertion whose challenge covers exactly what is
being unlocked and for how long (see Approval protocol). The owner picks the
duration on the page before approving; the page offers the item's default and
enforces its maximum.

Lock is always available without a passkey: from the page, and from the
client CLI (`opgate lock [tier|item]`). Locking never needs a passkey, because
the safe direction must stay easy. An agent locking things is a nuisance, not
a breach; it is logged.

### Project gate

- **Manifest:** `.agents/vault.json` at the repo root, sesam's format, so a
  project is portable between the two:
  ```json
  { "secrets": ["op://Vault/Item/field", "op://Vault/Item"] }
  ```
  An entry with a field covers that field; an entry without one covers every
  field of the item.
- **ID-only references.** Manifests and `.env` files may be committed by
  mistake, so project refs use 1Password IDs, not names:
  `op://<vault-id>/<item-id>/<field-id>`. IDs name no account, sign-in
  address, vault or item, and are useless without access. References carry no
  account, so opgate keeps the mapping itself: at startup and on each arm it
  lists the vaults every service account can see and builds
  `vault-id → (set, account, token)`. A vault ID that no service account can
  see is refused as `not_found`.
  - `opgate ref-id <op://name-ref>` converts a name-based ref to the ID form
    (field ID included; built-in fields keep their standard names such as
    `credential` or `password`, which reveal nothing). It works during open
    access, which is when new projects get set up.
  - `require_id_refs = true` (default) makes opgate refuse name-based refs
    from the project gate with `name_ref`, telling the agent to convert them.
    Open access still accepts names, since that is interactive work.
  - The approval page shows the vault, item and field names that opgate
    resolves from the IDs, so the owner approves readable names while the
    repo holds only IDs. The audit log records both.
  - Whether `op` accepts field IDs in references everywhere opgate needs them
    is to be confirmed in the first build step; if it does not, opgate
    resolves the field ID itself from `op item get --format json`.
- **Project identity:** the canonical absolute path of the repo root (the
  directory containing `.agents/`). opgate runs with `ProtectHome=true` and
  a different UID, so it cannot open files under `/home` or read the
  caller's `/proc/<pid>/cwd`. The client therefore opens the manifest itself
  and passes the open file descriptor over the socket (`SCM_RIGHTS`) with the
  path as a label. opgate `fstat`s the descriptor (regular file, owned by the
  caller's UID, not group- or world-writable) and reads from it. The path and
  cwd are recorded as client-supplied labels; PID and UID come from the
  socket, and the command line from `/proc/<pid>/cmdline`. Renaming a project
  directory means its approvals don't apply until re-approved (acceptable;
  the log shows why a ref was refused).
- **Approval list:** `/var/lib/opgate/approvals.json`, written only by
  opgate. A (project, ref) pair is approved by passkey and stays approved
  until the owner revokes it on the page. The manifest is only a request.
- **Requests:** when a project asks for a ref that is in its manifest but not
  approved, opgate refuses at once (exit code and one-line reason, as sesam
  does), records it as pending with the agent's reason, and the page lists it.
  By default agents never block waiting for approval; see Waiting for
  approval for the opt-in exception.
- **Reason:** required for every request from an agent (`OPGATE_REASON`, or
  `SESAM_REASON` for compatibility). Not verified; logged.
- **Sensitive refs in a manifest:** a manifest may list a sensitive item (for
  example the infrastructure API token). It must be approved for that project
  like any ref, and it is served only while that sensitive item is also
  unlocked.

### SSH key groups

- Each group (`vultr`, `office`, `azure`, `home`, ... as configured) has its
  own key and its own agent socket, `/run/opgate/ssh-<group>.sock`.
- The owner's `~/.ssh/config` routes host patterns to sockets with
  `IdentityAgent`. One socket per group avoids "Too many authentication
  failures" when one agent offers many keys, and makes routing explicit.
- A locked group's socket stays present and answers the agent protocol with
  an empty key list and refuses signing, so ssh fails fast with a normal
  authentication error. Every signature request is logged with the group,
  the key fingerprint, and the caller's PID; the host is logged when the
  client wrapper supplies it.
- Keys are sensitive items. They are never exported. opgate supports
  `opgate ssh import <group>` (the first group reuses the existing agent key
  so no server changes are needed) and `opgate ssh new <group>`, which
  generates an Ed25519 key inside opgate and prints the public key.
- Key storage: sealed in `/var/lib/opgate/sealed/` (default), or fetched from
  the `sensitive` vault at unlock if configured per group. Decided per group in
  `items.toml`.

### Other sensitive item kinds

Defined in `items.toml`, each with a name, label, kind, default and maximum
duration, and allowed projects:

- `ssh-group`: as above.
- `op-ref`: a single 1Password ref, usually in the `sensitive` vault (Ansible
  vault password, infrastructure API token). Served to allowed projects while
  unlocked. Ansible reads its vault password through a root-owned helper,
  `/usr/local/bin/opgate-vault-pass`, set as `vault_password_file`, which asks
  opgate over the socket.
- `vault-set`: exists only so open access can be extended later; not used in
  phase 1.
- Phase 2 kind `cloudflare-token`: see Phase 2.

```toml
[item.ssh-vultr]
kind = "ssh-group"
label = "SSH: Vultr fleet"
default = "4h"
max = "12h"
storage = "sealed"

[item.ansible-vault]
kind = "op-ref"
label = "Ansible vault password"
ref = "op://<sensitive-vault>/<item>/vault-pass"
default = "4h"
max = "12h"
projects = ["/home/<owner>/workspace/<playbooks-repo>"]

[item.vultr-token]
kind = "op-ref"
label = "Vultr API token"
ref = "op://<sensitive-vault>/<item>/credential"
default = "1h"
max = "4h"
projects = ["*"]   # any project that lists it and has it approved

[preset.deploy]
label = "Deploy (Vultr SSH + Ansible)"
items = ["ssh-vultr", "ansible-vault"]
```

Configuration changes take effect on `systemctl reload opgate` (SIGHUP).
Removing an item locks it.

### Approval web app

- Served by opgate over HTTPS on its own `tsnet` node, for example
  `https://opgate.<tailnet>.ts.net`, with the certificate `tsnet` obtains.
  Two layers decide which devices can even see the page (and so the pending
  requests and the agents' reasons):
  - **Tailnet policy:** `tag:opgate` gets one grant, `tcp:443` from a
    `hosts` alias or device list naming only the owner's chosen devices (or
    a custom posture attribute such as `custom:opgateApprover` set on those
    devices through the Tailscale API). Personal devices are not tagged.
  - **opgate itself:** every HTTP request is checked with tsnet's `WhoIs`
    on the remote address; the node's stable ID must be in
    `allowed_nodes` in `opgate.toml`, otherwise 403 and an audit event.
    This keeps the page closed even if the tailnet policy is later loosened.
  The passkey still decides every approval; these layers only control who
  can view.
- Works on phone and desktop, standalone home-screen app included
  (`manifest.webmanifest`, an icon, `display: standalone`). Static assets are
  embedded in the binary.
- Sections, top to bottom:
  1. **Status:** what is unlocked, until when, with a Lock button each, and
     a Lock all.
  2. **Pending:** ref requests and one-time actions waiting for approval
     (project, ref or action, reason, age, request count, and whether an
     agent is waiting on it), each with a checkbox. Admin requests are titled
     from their signed operation (for example "Enrol token · account / set",
     "Config change · items.toml", "Install · <commit>") and show no reason;
     SSH signature requests are titled "SSH sign · <group>". The section
     header has "Untick all" (and "Tick all" once anything is unticked) and,
     for a project with more than one request, "Deny all N from <project>".
     Deny answers a waiting agent at once and removes the request; the next
     request re-adds it after the cooldown. No Deny button sits on a card.
  3. **Unlock:** daily arm, open access (shared / project / both), sensitive
     items and presets, each with a duration control.

  Duration controls are tappable chips (for example 30m, 1h, 2h, 4h, 8h,
  12h, 24h), showing only values up to the item's maximum, with the item's
  default preselected and a Custom chip for anything else. Each pending
  request shows the reason the agent gave, in full, under its ref.

  Everything ticked across Pending and Unlock is submitted as one payload,
  approved with one passkey assertion. A pending sensitive ref whose item is
  locked can be approved and its item unlocked in the same submission.

  There is no separate confirmation sheet. A sticky bar at the bottom of the
  page shows what the passkey will sign:
  - Whenever the selection changes (after a 300 ms pause), the page calls
    `/api/begin` and shows the summary from that response: grouped by kind,
    sensitive first, with the account, operation, ref, credential ID, SPKI
    hash and admin fields, and "not yet verified" where it applies. The
    summary collapses to a one-line count and is open by default when it
    holds anything sensitive or an admin request. Begin is not an approval;
    the page renews the challenge 20 seconds before it expires while the
    page is visible (a hidden tab renews when it is shown again) and
    discards it on any change, on expiry, and after a reload (the stream's
    `reset` event; a reload replaces the challenge table). An expired
    revoke or passkey summary is withdrawn and the owner starts it again.
    `/api/begin` allows 60 calls a minute for the selection, with a
    separate budget for revoke and passkey changes, and returns the
    challenge's remaining seconds (`ttl`) so the page does not rely on its
    own clock.
  - Approve, or Return when no text field, button or link has focus, calls
    the passkey prompt directly with that challenge, so Safari keeps the
    user gesture. Approve stays disabled until the summary shown matches the
    current selection.
  - Settle guard (2026-11-30): a request that arrives after the initial
    page load holds Approve and Return off for `approve_settle` (default
    2 s, 1–5 s). Arriving means a pending request the page ticks after a
    refresh (pushed in) or a change to a ticked request's displayed fields
    (reason, title, ref). It applies whether or not the owner has touched
    the selection yet, so a request pre-ticked while the owner is idle
    cannot be signed by an immediate Return. Its new lines are marked
    "New", the summary opens, and the note "New request added — review
    before approving." shows. The initial page load and the owner's own
    ticks, unticks, "Tick all" and duration choices never start the wait:
    ticking the daily arm alone, with nothing arriving, gives a live
    Approve at once. While a wait runs, time behind a passkey prompt, a
    confirm dialog or a hidden tab does not count: the full wait starts
    again when the bar is back in view, and after a prompt when the new
    summary is drawn, not while the bar says "Preparing…". Deny is never
    held. An agent that re-requests a ticked request with a different
    reason changes its card and so restarts the wait each time; the owner
    can untick or deny that request.
  - "Deny selected" denies the ticked pending requests, sent in batches of
    50 after one confirmation. It and "Deny all" ask
    `window.confirm("Deny N request(s) from …?")` before calling
    `/api/deny`.
  - Revoke and passkey add or remove show their own summary in the same bar
    with Cancel. They carry no pending requests, so their Approve is never
    held and shows no "New request added" note. A wait running for the
    selection is not used up behind them: it restarts in full when the
    selection returns (Cancel, after the action's prompt, or its expiry).
    An owner's own untick of an arrived request clears its arrival, so
    ticking it again later does not start a wait.

  The page learns of changes from `GET /api/events`, a server-sent event
  stream behind the same node check as `/api/state`. It carries only a
  "changed" ping (and a comment every 25 seconds); the page then reads
  `/api/state`. At most 8 streams are open, 2 per node. A third from the
  same node replaces that node's oldest, which first receives a `replaced`
  event: that page stops listening and relies on the 30-second poll until
  it is shown again, so pages on one device do not evict each other in
  turn. A reload or shutdown sends `reset` to every stream and ends it
  so pages reconnect under the new `allowed_nodes`, and a stream checked by
  a page that a reload replaced is refused. The 30-second poll stays as a
  fallback. The page does not redraw while a passkey prompt is open or a
  text field has focus; it redraws afterwards.

  A "Notify me" toggle in the header (hidden where the browser has no
  Notification API, such as an iOS Safari tab) asks for notification
  permission on click and is remembered in `localStorage`. While it is on
  and the tab is hidden, a pending request that arrives by push shows one
  local notification ("opgate: <title>", tagged with the request ID);
  clicking it focuses the tab. There is no service worker and no web push,
  so this works only while the page is open. In the Home Screen app
  (standalone display mode), which has no browser pull-to-refresh, a pull
  of about 70 px at the top of the page refreshes it; it never arms in a
  browser tab, while typing or during a passkey prompt.
  4. **Approved refs:** per project, with Revoke. Each ref has one status
     line computed by the server in `/api/state` from the project-serving
     rules: "Served now · Daily arm until HH:MM" for a ref outside any
     sensitive item; for a ref of an `op-ref` item, "Served now · <item
     label> until HH:MM" (budget items add the uses left), because the
     item's unlock alone serves it and the daily arm is not consulted.
     Otherwise "Not served · <what is missing>" ("Daily arm off", "<item
     label> locked", the item does not list the project, a per-use item,
     a sensitive vault without an item). Times are local; the line
     re-renders on every pushed refresh.
  5. **Activity:** collapsed by default, headed "Activity — N in the last 3
     days"; opened, it lists those decisions, newest first, at most 200.
     `/activity` is a separate view of the same page that pages back through
     `decisions.jsonl` and its rotated files 100 at a time with "Older".
  6. **Passkeys:** registered passkeys (label, provider, PRF yes/no, last
     used), add and remove.
- Registration of the first passkey must not be open to anyone on the
  tailnet: it requires a one-time enrollment code that `opgate
  passkey-enroll-code` prints when run as root or `opgate`. Later passkeys are
  added by approving with an existing one.
- Each pending request has its own URL (`/r/<request-id>`), which opens the
  page with that request selected. Notifications link there.

### Notifications (Pushover)

- opgate sends Pushover notifications itself, through a Pushover application
  created only for opgate. The owner already uses Pushover for other agent
  tools; those application tokens are readable by agents, so opgate must not
  share one. Its own application gives its notifications a distinct name and
  icon, and only opgate can send as it.
- The application token is sealed in `/var/lib/opgate/sealed/` like the
  service-account tokens, enrolled as root. The owner's Pushover user key is
  configuration.
- A notification is sent when a request becomes pending (coalesced: one
  notification per 60 seconds per project, superseding the previous one),
  when an agent starts waiting (high priority), and 30 minutes before an
  active unlock expires if it was used in the last hour (as sesam does).
- Content: project, ref or action, reason, and a URL to `/r/<request-id>`.
  Never a secret value. Tapping opens the page in Safari, where the passkey
  works.
- The link is trustworthy because only opgate can send through its Pushover
  application. The origin check in the approval protocol is still what
  protects the approval if a link is ever forged elsewhere.
- opgate needs outbound HTTPS to `api.pushover.net`; it already needs
  outbound access for 1Password.

### Waiting for approval

- Default: a request that is not approved fails at once and is queued.
- Opt-in: `opgate read --wait 3m ...` (cap 10 minutes, `wait_max` in
  `opgate.toml`) holds the request open, sends a high-priority notification,
  and returns as soon as the owner approves or denies, or `not_approved` on
  timeout. A waiting client that disconnects leaves the request pending.
- Agent guidance (in the skill and the session-start text): wait only when
  the owner is actively present in that session; in unattended runs, take
  the refusal and carry on with other work.

### One-time approvals

- An approval that is consumed on first use and expires 10 minutes after
  approval if unused. Used for single operations: installing an opgate build
  (see Admin path), flipping `require_prf`, adding a passkey, revoking, and a
  single read of a sensitive ref without unlocking the item
  (`opgate read --once <ref>`).
- The approval protocol already signs one exact payload; a one-time approval
  adds a `uses = 1` field to it, and opgate deletes the grant when it is
  used.

### Admin path (deploy and update)

Whoever installs opgate's binary as root controls opgate. Builds are made in
the owner's home, which agents can write to, so the owner approves a specific
build, never general root access.

- A system user `deploy` with no password. Its `authorized_keys` entry is
  `restrict,command="/usr/local/sbin/opgate-admin"` with the owner's admin
  public key. A sudoers line lets `deploy` run `/usr/local/sbin/opgate-admin`
  as root and nothing else. `opgate-admin` is root-owned and accepts only:
  `install <artifact>`, `restart`, `reload`, `status`, `enroll-code`, and the
  root-only enrollment commands (`enroll-token`, `ssh import`); since
  2026-11-30 `enroll-token` is also accepted over SSH (Enrolling a token).
- **Before opgate runs (bootstrap):** the admin key is in the owner's
  1Password on their Mac. The agent reaches `deploy@localhost` through the
  forwarded 1Password SSH agent, so every connection needs Touch ID on the
  Mac. The agent tells the owner in chat what it is about to install (commit
  and SHA-256) before connecting, because the Mac prompt names only the key.
- **Once opgate runs:** `opgate-admin install` additionally requires a
  one-time approval on the page whose payload is the commit, its subject line,
  and the artifact's SHA-256. `opgate-admin` asks opgate (over
  `/run/opgate/admin.sock`) whether that hash is approved and refuses
  otherwise. The Mac SSH path stays as bootstrap and break-glass.
- When the owner later removes passwordless sudo, this is the only way root
  changes to opgate happen.
- The initial install script (users, groups, directories, units, sudoers
  line, `opgate-admin`) is run once by the owner as root after reading it.

### Approval protocol

1. The page asks opgate to begin an action (`approve`, `unlock`,
   `revoke`, `add-passkey`) with its parameters.
2. opgate builds a canonical JSON payload (the action, the exact items,
   projects, refs and durations, an expiry 2 minutes out, a 32-byte nonce),
   stores it under `challenge = SHA-256(payload)`, and returns the challenge
   and the payload for display.
3. The page shows the payload in plain language and calls
   `navigator.credentials.get` with `userVerification: "required"` and, if
   PRF is in use and the action needs tokens decrypted, the PRF extension
   with opgate's salt.
4. opgate verifies: challenge known, unexpired, unused (deleted on first use);
   `clientDataJSON.type == "webauthn.get"`; origin equals the configured
   origin exactly; `rpIdHash` matches; UP and UV flags set; signature valid
   for the registered credential. Then it executes exactly the stored
   payload, never parameters from the finishing request.
5. PRF output, when present, is used to unwrap the data key and then
   discarded. The one exception is an approved enrolment that writes sealed
   data: its output stays in memory with the request until the enrolment
   runs (see Enrolling a token).

The test page's verification logic (Node) is the reference implementation;
use a maintained Go WebAuthn library (`github.com/go-webauthn/webauthn`) or a
small hand-written verifier matching the test page, the builder's call.

### Client side (the owner's user)

- `opgate` client CLI talking to `/run/opgate/opgate.sock` with a small
  JSON-lines protocol (one request, one response per connection):
  - `opgate read <ref>`, `opgate inject`, `opgate run --env-file f -- cmd`
    (opgate resolves the refs and returns values; the client sets them in the
    child's environment and execs; output masking as sesam does it is
    optional, builder's call);
  - `opgate item get|list|create|edit|delete`, `opgate document ...` (open
    access only);
  - `opgate status`, `opgate lock [...]`, `opgate check` (are this project's
    refs available now);
  - errors are one line on stderr with a fixed word and exit code, modelled
    on sesam's table (`locked`, `not_approved`, `no_manifest`, `no_reason`,
    `expired`, `unsupported`, `unavailable` when opgate is not running).
- `bin/1p` becomes a thin wrapper over the client for the existing verbs, so
  agent instructions and skills keep working. `1p unlock` and `1p enroll`
  print where to go instead (the page; the root enroll command).
- `1p internal-token` is removed. Its consumer, the owner's `op-mode auto`
  resolver, calls `opgate read` instead; the token never leaves opgate.
- The `ssh`, `ansible` and `vultr` gates in agent-gate are retired in favour
  of opgate items once their replacements are verified. Until then both run
  side by side and the old gates are not deleted.
- `unlock` / `lock` in agent-gate print a pointer to opgate for migrated
  gates.

### Audit log

- `/var/log/opgate/audit.jsonl` (added to `ReadWritePaths`), appended by
  opgate only; directory 0750
  `opgate:opgate-clients`, file 0640, so the owner's user can read but not
  write or delete it.
- One line per event: time, event type, tier or item, project, ref, reason,
  caller UID and PID (from the socket), command line (from
  `/proc/<pid>/cmdline`), client-supplied cwd and project path (labels), passkey id and label for approvals, result (served, refused + word),
  duration for unlocks. Never a secret value.
- Events: unlock, lock, expiry, approve, revoke, dismiss, served, refused,
  ssh-sign, config-reload, passkey-add/remove, key-generate, startup/shutdown,
  deny, wait-start/wait-end, one-time grant used/expired, notification sent
  (no content beyond project and ref), admin install (commit and SHA-256).
- Rotation at a size threshold (keep N files). Later destinations (phase 2):
  journald/syslog, and an R2 bucket with a retention lock so a compromised host
  cannot rewrite history.

### Errors and availability

- opgate not running: the client fails at once with `unavailable` and exit
  code 69-style, never hangs. Socket timeouts are short (2s connect, 30s for
  `op` calls).
- `op` failures (network, 1Password outage) return `unavailable` with the
  first line of `op`'s error, scrubbed of anything token-like.
- Restarting opgate locks everything (memory is gone). Persisted: approvals,
  passkeys, sealed data, pending requests, log. Not persisted: unlocks.

## Settled during review (builder's-eye read, 2026-11-29)

Calls made by the designer, not the owner; the owner can overturn any of
them.

- **Account selection.** Project refs are ID-only, and vault IDs map to one
  account (see Project gate). Open access also accepts vault names: opgate
  builds a name → account table from the vaults each service account can
  see. A name visible in more than one account is refused as `ambiguous`
  unless the caller passes `--account`. Approvals and log lines record the
  resolved account with every ref.
- **The owner's own `op` use on the host** (`op-mode auto` resolving a plain
  `op read`) is just another client, because opgate cannot tell the owner
  from an agent. Outside a project with a manifest it is served only under
  open access, as today's resolver only works while `1p` is unlocked. Inside
  a project it goes through the project gate like any agent request.
- **Credentials that could take over opgate's surroundings are sensitive.**
  Anything that can administer the tailnet (a Tailscale API key), the
  1Password accounts, or DNS for the tailnet name must not live in `shared`
  or `project` vaults: with open access an agent could read it, remove the
  opgate node, register its own node under the same name, and serve a page
  at the exact origin while relaying real challenges. Such items move to the
  `sensitive` vault before opgate goes live. The opgate node is tagged
  (`tag:opgate`), and the tailnet policy grants only the owner's personal
  devices `tcp:443` to it; servers, including the host opgate runs on, get
  no grant. Device approval (or Tailnet Lock) stays on so a new node cannot
  join silently.
- **SSH import is root-only.** `opgate ssh import <group>` runs as root,
  reads the key file path given on its command line, prompts for the key's
  passphrase on the controlling terminal, and hands the decrypted key to
  opgate over a root-only channel (`/run/opgate/admin.sock`, 0600 root).
  After import, the owner deletes the key file from their home. The reused
  key is treated as exposed (its encrypted copy and passphrase prompt were
  reachable by agents for its whole life) until the phase-2 rotation, which
  should be the first phase-2 task.
- **Serving a sensitive `op-ref`** needs all of: the item unlocked, the
  project in the item's `projects` list, and the (project, ref) pair
  approved. The daily arm is not required; a sensitive unlock is its own
  owner decision. `opgate-vault-pass` finds the project from its working
  directory (the nearest `.agents/vault.json` upward), sends the fixed reason
  `ansible vault password` plus the parent's command line, and is otherwise
  an ordinary client.

## Changes from the second review (2026-11-29)

An independent review found the problems below. Where this section and an
earlier section disagree, this section wins.

1. **Installs are bound to a commit, built by root.** The agent supplies the
   commit, subject and binary, so approving a hash it also supplied proves
   nothing. Instead `opgate-admin install <commit>` fetches that commit by
   hash into a root-owned clone (`/var/lib/opgate-build/agent-gate`, from
   the owner's working copy or the public remote; the hash makes the source
   irrelevant), reads the subject and diff stat from root's own copy, and
   builds with a root-owned Go toolchain (`/usr/local/go`, pinned version)
   using `-trimpath`. The one-time approval shows the commit hash, the
   subject and the diff stat as read by root, and the built SHA-256. The
   binary installed is the one root built. No agent-written file is ever
   copied into place.
2. **Every admin verb except `status` needs a page approval once opgate
   runs.** That includes `enroll-code`, which is refused outright while any
   passkey is registered unless approved. `ssh-import` reads only from
   stdin, never a caller-chosen path. The forwarded Mac SSH agent is the
   bootstrap path only; break-glass is a separate root login (VM console or
   a key that is not in the forwarded agent). The owner sets 1Password's
   SSH agent to ask for approval on every use (no remembered approvals) for
   the admin key.
3. **The manifest is read through a passed file descriptor** (fixed inline
   under Project gate): `ProtectHome=true` and a different UID mean opgate
   cannot open the manifest path or read the caller's cwd.
4. **One-time grants are bound to the request that asked.** Creating a
   pending request returns a random request secret to the requesting client
   only. A one-time grant is redeemable only with that secret, and is
   delivered on the held-open `--wait` connection when there is one.
   Another process of the same user cannot redeem it. `install` grants are
   consumed atomically inside `opgate-admin` (via the admin socket).
5. **Sensitive unlocks are host-wide; the doc now says so.** While an item is
   unlocked, any agent on the host can use it, and an item's `projects` list
   is a filter against mistakes, not a control (the project is claimed).
   Items gain an optional `mode`: `window` (default; as before), `budget`
   (`uses = N` reads or signatures, then it locks), and `per-use` (every read
   or signature is a one-time approval bound to its request). Defaults in the
   example config: SSH groups `window`, 4h; Vultr token `per-use`.
6. **What must work while locked is not sealed under PRF.** The Pushover
   application token is sealed under a separate, permanent machine key,
   since it is low value and notifications must work while locked. Vault
   names, the vault → account map and ID → display-name lookups are a
   non-secret cache in `/var/lib/opgate/state/names.json`, refreshed at each
   arm or open; a ref not in the cache shows "name unresolved until armed".
   The service-account tokens remain the only things that need an unlock.
7. **Limits on what agents can put in front of the owner.** Global limits:
   at most 10 notifications per 10 minutes and 3 concurrent waiting clients
   (excess waits fail at once as `not_approved`). Deny sets a 5-minute
   cooldown (`deny_cooldown`, owner chose 3–5 minutes; default 5m) per (project, ref) during which requests are refused without
   notifying. Reasons are limited to 300 characters and shown escaped. On
   the page every pending request is pre-ticked, including requests that
   arrive while the page is open (owner decision, 2026-11-30). An admin
   request is approved on its own, so while any admin request is pending
   only the newest admin request is pre-ticked and agent requests wait
   unticked until no admin request is left (controller ruling,
   2026-11-30); "Tick all" follows the same rule. The owner
   unticks what they do not want, one by one or with an "Untick all"
   control in the Pending header (for a visit that is only an unlock). Unlocks (arm, open access, items, SSH
   groups) are never pre-ticked, by the page or by a URL. A sticky bar at
   the bottom of the page shows the server-built summary of exactly what
   the passkey will sign, grouped by kind with sensitive items first and
   styled distinctly, next to the Approve button; Approve, or Return when
   no field has focus, goes straight to the passkey prompt. There is no
   separate confirmation step after Approve. Because a request can arrive
   just before the owner approves, the bar's settle guard (see the page
   section) keeps Approve and Return off for `approve_settle` (default 2 s)
   when a request arrives after the page loaded, and marks the arrived
   lines "New". Deny acts on the ticked requests from the same bar and asks for
   confirmation first.
8. **The approval passkey must not be extractable through paths agents can
   reach.** The owner's Mac `op` proxy is reachable by agents (a known
   exception). Before building, test whether `op item get <passkey item>
   --format json --reveal` returns private key material. If it does, the
   approval passkey moves to a credential agents cannot reach that way (an
   iCloud Keychain passkey, which also supports PRF on iOS 18+ and macOS 15+,
   or a vault the proxy's account cannot read), and the spec records which.
   The relying-party ID is the full opgate hostname
   (`opgate.<tailnet>.ts.net`), never the tailnet domain.
9. **Audit log moves to `/var/log/opgate/`** (fixed inline under Audit log),
   so `/var/lib/opgate` stays 0700.
10. **Configuration changes go through an approval, and the page is not the
    only unlock path in phase 1.** `opgate-admin config <file>` (stdin)
    stages a new `opgate.toml` or `items.toml`; the page shows the diff as a
    one-time approval, and only then is it written and reloaded. A plain
    SIGHUP reloads the file already in `/etc/opgate`, which root alone can
    write. The old agent-gate gates stay installed and usable until the page
    has survived a certificate renewal, a Tailscale outage and a restart.
    They are the phase-1 fallback when the page is unreachable. No second
    approval channel (such as an SSH unlock) is added in phase 1.

## Phase 2 (designed for now, built later)

- **Cloudflare tokens.** A token-minting Cloudflare token (permission to
  create API tokens) lives in the `sensitive` vault and is only ever used by
  opgate. Item kind `cloudflare-token` defines account(s), permission groups,
  optional client-IP restriction and a lifetime. Unlocking it makes opgate
  create a fresh token with `expires_on` set to the unlock's end and serve it
  as `CLOUDFLARE_API_TOKEN`; Cloudflare enforces the expiry. A second mode
  creates longer-lived project tokens (for example 90 days) and stores them
  as items in the `project` vault with the owner's USAGE-section convention,
  approved for one project, so routine deploys use the daily arm. Every mint
  is logged. The owner's wrangler OAuth login (a long-lived refresh token in
  their home) is removed once this works.
- **SSH key rollout:** `opgate ssh new <group>` plus a playbook that pushes
  the public key to `authorized_keys` on the group's hosts and registers it
  with the cloud provider for new deployments, then removes the old key.
- **Log shipping** to journald/syslog and R2.
- **Unlock over SSH** (`ForceCommand` to an `opgate` login) as a fallback if
  the page is unreachable. Not needed while the page works from both devices.

## Future option: Cloudflare Tunnel with Access (not built now)

Keep the listener pluggable so the page can also be served through a
Cloudflare Tunnel with Cloudflare Access in front, for owners who do not use
Tailscale and to give a future iOS app a public associated domain.

- A `Listener` implementation `CFTunnel` alongside `TSNet` and `Local`. opgate
  serves on a Unix socket owned by `opgate`; `cloudflared`, running as
  `opgate` (or a dedicated user in the same group), points its ingress at
  `unix:/run/opgate/web.sock`. Never a loopback TCP port, which the owner's
  user could reach or squat.
- The tunnel token is sealed in opgate and only ever used by opgate's
  `cloudflared`. Anyone holding a tunnel token can run another connector for
  the same tunnel and receive part of its traffic, so an agent-readable
  token would let an agent serve the page.
- Origin and relying-party ID become the public hostname (for example
  `approve.example.com`); a passkey registered for the tailnet hostname does
  not work there, so each origin has its own registered passkeys. opgate
  must accept a configured list of origins, each with its own RP ID.
- Access adds an identity check in front (owner's IdP, device posture). The
  passkey is still the approval; Access is an outer gate.
- `/.well-known/apple-app-site-association` is served publicly (an Access
  bypass for that path only) so the phase-3 app can use the owner's passkey
  through associated domains.
- The sensitive-credentials rule extends to Cloudflare: any credential that
  can edit the zone, the tunnel or the Access application (including the
  owner's wrangler OAuth login) must be out of agents' reach before this
  listener is trusted, for the same reason as the Tailscale admin key.

## Phase 3 (only if the web flow proves annoying)

- **Native iOS app** (the owner will have a paid Apple developer account).
  Pushes straight from opgate through Apple's push service instead of
  Pushover, approve from the notification itself, and an app-specific
  signing key held in the Secure Enclave behind Face ID, registered with
  opgate like a passkey. Using the 1Password passkey inside an app needs an
  associated domain Apple can fetch from the public internet, which a
  `ts.net` name is not, so the app's own key is the simpler route.

## Left to the builder

- Package layout inside `broker/` in this repo, the JSON-lines protocol's
  exact shapes, and test structure.
- WebAuthn library vs hand-written verifier.
- Whether the client is a subcommand of the same binary.
- Page styling, as long as it works on a phone, in standalone mode, and in
  light and dark.
- Log rotation thresholds.

## Open items the build resolves

- PRF support of the owner's passkey provider (probe before building the
  sealing code; the design works either way).
- Whether `op` runs under `MemoryDenyWriteExecute` and the other sandbox
  options (drop the ones it doesn't tolerate, and note them).
- `tsnet` node authentication on first start: an auth key supplied by root at
  install, or the login URL printed to the journal for the owner to open.
