# opgate deployment

This directory installs opgate on a host. It is the only part of opgate that runs as root.

| File | Installed as | Purpose |
|---|---|---|
| `install.sh` | Run from the reviewed checkout | Sets up accounts, directories, units, sudoers and admin tools. |
| `opgate.service` | `/etc/systemd/system/opgate.service` (root 0644) | Runs the daemon as user `opgate` in a sandbox. |
| `opgate-admin.socket` | `/etc/systemd/system/opgate-admin.socket` (root 0644) | Creates the root-only admin listener and passes it to the daemon. |
| `opgate-deploy-common` | `/usr/local/libexec/opgate/opgate-deploy-common` (root 0644) | Shared shell functions that verify privileged paths. |
| `opgate-admin` | `/usr/local/sbin/opgate-admin` (root 0755) | The only root path into opgate: install, config, restart, reload, enrolment. |
| `sudoers.d-opgate` | `/etc/sudoers.d/opgate` (root 0440) | Lets `deploy` run `opgate-admin` as root, and nothing else. |
| `opgate-vault-pass` | `/usr/local/bin/opgate-vault-pass` (root 0755) | Ansible vault password client. |

`install.sh` also creates the symlink `/usr/local/bin/opgate` to `/usr/local/libexec/opgate/opgate`, and copies `../examples/opgate.toml` and `../examples/items.toml` to `/etc/opgate/` when those files are absent. Existing configs must be regular root-owned files with mode 0644.

## Before you start

Run every root command on this page from a root login that does not descend from the owner's account: the VM console, or SSH as root from another machine with a key that is not forwarded into the host. Don't use `sudo` from the owner's shell, and don't keep a root shell in the owner's tmux server or editor terminal: an agent running as the owner can record a typed password, type into a tmux pane, or inject terminal input, and so can type the `yes` these scripts ask for. Set `dev.tty.legacy_tiocsti = 0` in `/etc/sysctl.d/` before you start. [The root prerequisite](../../docs/security-model.md#the-root-prerequisite) explains each path.

The setup below runs in this order. Each step depends on the ones before it.

1. [Create the vaults and service accounts](#1-create-the-vaults-and-service-accounts)
2. [Install opgate](#2-install-opgate)
3. [Join the tailnet and register the first passkey](#3-join-the-tailnet-and-register-the-first-passkey)
4. [Enrol the service-account tokens](#4-enrol-the-service-account-tokens)
5. [Add sensitive items, SSH groups and presets](#5-add-sensitive-items-ssh-groups-and-presets)
6. [Enrol Pushover (optional)](#6-enrol-pushover-optional)
7. [Turn on require_prf](#7-turn-on-require_prf)
8. [Connect the owner's account](#8-connect-the-owners-account)
9. [Set up projects](#9-set-up-projects)
10. [Add a remote machine (optional)](#10-add-a-remote-machine-optional)
11. [Add Cloudflare minters (optional)](#11-add-cloudflare-minters-optional)
12. [Add GitHub minters (optional)](#12-add-github-minters-optional)

## 1. Create the vaults and service accounts

opgate reaches 1Password only through service accounts. For each 1Password account it serves, it uses up to three vault sets, each through its own service account: `shared` (the account's existing agent vaults), `project` (secrets for pre-approved projects) and `sensitive` (items only opgate itself serves). The [README](../../README.md#how-opgate-works) explains what each set is for.

In each 1Password account:

1. Create the vaults for the sets you will use, for example `Agents-Projects` and `Agents-Sensitive`. The `shared` set can use the vaults your agents already use, for example `Agents-Shared`.
2. Create one service account per set, with access only to that set's vaults. Give the `shared` and `project` service accounts write access if agents should create and edit items under open access. The `sensitive` service account needs read access only.
3. Keep the tokens out of the owner's Unix account. You enrol them in step 4.

opgate treats every vault that a `sensitive` token can list as sensitive, even if another set's token can also list it. Move anything that can administer the tailnet, its DNS or the 1Password accounts into a `sensitive` vault before opgate goes live: open access reads whole items in `shared` and `project` vaults.

Then describe the accounts in `/etc/opgate/opgate.toml` (installed in step 2). Each `[[account]]` names the account, and `[account.sets]` maps each set to a name for its sealed token. The token names are labels; pick any.

```toml
[[account]]
name = "example-account"
[account.sets]
shared = "example-account-shared"
project = "example-account-project"
sensitive = "example-account-sensitive"
```

Leave out a set you don't use yet. You can [add the shared set later](#add-the-shared-set-to-an-account). If you use `1p -p <profile>`, name each account after the matching `1p` profile. To enrol a token over deploy SSH (step 4), use an account name with only lowercase letters, digits and inner hyphens.

## 2. Install opgate

1. As root, clone the repository to a root-owned directory and check out the reviewed commit.

   ```bash
   git clone https://example.com/owner/agent-gate /root/agent-gate
   git -C /root/agent-gate checkout --detach <commit>
   ```

   Run the installer from this root-owned checkout because Bash reads the script as it executes. The installer checks the entire chain from `/` to its source files and privileged destinations for root ownership, symlinks and group or other write access.

   Root launchers must start with a clean environment. Invoke the privileged scripts directly so their `#!/bin/bash -p` shebang disables environment-driven Bash startup, including `BASH_ENV` and imported functions. Use a clean environment and `bash -p` if invoking Bash explicitly. Keep sudo's default environment filtering for `opgate-admin`.

   Install Bubblewrap and util-linux so `/usr/bin/bwrap`, `/usr/bin/setpriv`, `/usr/bin/unshare` and `/usr/bin/findmnt` are present. The installer checks the executables and their parent paths for root ownership and write permissions. The host must allow unprivileged user namespaces. The installer tests the private mount namespace and Bubblewrap's user namespace options as part of the `opgate-build` preflight, before applying the service setup. On a fresh host it creates the build account first.

2. Preview the changes, then apply them.

   ```bash
   /root/agent-gate/broker/deploy/install.sh --owner <owner> --dry-run
   /root/agent-gate/broker/deploy/install.sh --owner <owner>
   ```

   The script lists every change and asks once for `yes` on the terminal. Rerun it to update the admin tools, units or sudoers file. It enables both units for future starts. If unit changes affect an active service, the confirmed plan stops `opgate.service`, starts `opgate-admin.socket`, then starts `opgate.service` with the listener. Have a socket-capable binary in place before confirming that cutover. The installer waits up to 30 seconds for `opgate admin status` to succeed before clearing the cutover marker. If a cutover command or the readiness check fails, it exits nonzero and reports `opgate may be down; rerun install.sh to resume`. A rerun resumes the pending cutover even when the on-disk units already match. An inactive first install stays inactive. A rerun also retries a failed reload.

3. Install the pinned static Go toolchain at `/usr/local/go`. Seed the module cache as root, from a clean root login, in a reviewed checkout of the commit you plan to install. Don't seed it in an account that agents run as: any process of that account can edit the files before you copy them. Repeat the download when its dependencies change.

   ```bash
   cd <reviewed-checkout>/broker
   cache="$(mktemp -d)"
   GOWORK=off GOENV=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
     GOMODCACHE="$cache" /usr/local/go/bin/go mod download
   GOWORK=off GOENV=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=off \
     GOMODCACHE="$cache" /usr/local/go/bin/go mod verify
   ```

   `go mod verify` must print `all modules verified`. As root, create `/var/lib/opgate-build/modcache` and copy the cache contents into it as root-owned files and directories. Keep the toolchain and module cache free of symlinks and group or other write access. The toolchain must be readable and executable by the build user inside the sandbox. Every install runs `go mod verify` against this cache again and stops if any module was changed.

4. Set `build_source` in `/etc/opgate/opgate.toml` to the public HTTPS repository URL on a single line, for example `build_source = "https://example.com/owner/agent-gate"`. Use a hostname and repository path. Push the reviewed commit to that remote before running `opgate-admin install`.

5. Add the admin public key to `/var/lib/opgate-deploy/.ssh/authorized_keys` as root. Use one line per key with these exact options.

   ```text
   restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA… admin-key
   ```

   Configure the effective `sshd` policy for `deploy` with `AuthenticationMethods publickey` and only this root-controlled key file. Disable password and keyboard-interactive authentication, additional `AuthorizedKeysFile` paths, `AuthorizedKeysCommand`, and trusted user CAs for this account. Keep user-controlled login environments and SSH rc files disabled. If `sshd` uses `AllowUsers` or `AllowGroups`, include `deploy`.

6. Bootstrap from a root terminal with `opgate-admin install <commit>`. `deploy` cannot bootstrap: while opgate is not running, `opgate-admin` refuses requests that come through `deploy`. The script displays the commit, subject, diff stat and SHA-256 and asks you to confirm with `yes`. This step requires the owner because the agent controls the SSH client for `deploy`. The installed `items.toml` starts with a sealed SSH group and a `git-sign` item. Its vault references and their preset are commented out so the daemon can start with an empty vault inventory.

## 3. Join the tailnet and register the first passkey

The daemon joins the tailnet as its own node with the name in `ts_hostname`, and serves the approval page only there.

1. Before the first start, edit `/etc/opgate/opgate.toml` as root (keep it root-owned, mode 0644):
   - Put the stable node ID of each approval device in `allowed_nodes`. `tailscale status --json` on any node of the tailnet lists it as `ID`, under `Self` for that device and under `Peer` for the others. The page refuses every other node, even one the tailnet policy lets through.
   - Set the `[[origin]]` entry to the HTTPS name the node will get, `ts_hostname` plus the tailnet's DNS name, for example `origin = "https://opgate.example.ts.net"` and `rp_id = "opgate.example.ts.net"`. Passkeys are bound to `rp_id`, so changing it later means registering them again.
   - Add the `[[account]]` entries from step 1.

   The page needs `allowed_nodes` and the origin before a passkey exists. Later changes to the file need a passkey's approval (see [Change the configuration](#change-the-configuration)).
2. Start opgate (`systemctl start opgate`). On first start it prints a Tailscale login URL to its journal: `journalctl -u opgate`. Open the URL and authorize the node.
3. In the tailnet's admin console, tag the node `tag:opgate`. Change the tailnet policy so only the approval devices can reach `tag:opgate` on port 443. Agents on this host must not be able to reach it.
4. Run `opgate-admin enroll-code`. It prints a one-time code valid for 10 minutes. Open the page on the first approval device, enter the code and register a passkey. Add further devices from the page; an existing passkey approves each one.

## 4. Enrol the service-account tokens

Enrol one token for each set in each `[[account]]`, in any order. Each enrolment waits for an approval on the opgate page that names the account and set. The approval opens opgate's sealed store for that one enrolment, so you don't unlock anything first.

If the token is not already in an agent's reach, enrol it as root on a terminal. The command asks for the token without echoing it; you can also pipe it in on stdin.

```bash
opgate-admin enroll-token example-account shared
```

If an agent already holds the token, it can send the token over deploy SSH instead, with the token on stdin:

```bash
<command that prints the token> | ssh deploy@<host> enroll-token example-account project
```

The page labels such a request "via deploy SSH". Approve it only if you expected it. A request without that label was started as root on the host.

Each enrolment that prints `token saved` has stored its token, even if more lines follow. Enrolment also lists the vaults the new token can see. Until every configured token is enrolled, the output may include lines that start with `pending:`, such as `pending: token for set example-account/project not enrolled`. These lines are work still to do, not a failure: don't repeat an enrolment that printed `token saved`. When you have enrolled every token, run `opgate-admin status` and confirm that no `pending:` lines remain. A `pending: vault discovery ... failed` line also means the token was saved; discovery runs again at the next unlock.

In PRF-only mode (step 7), approve an enrolment with a passkey that has a PRF wrap. [Admin socket protocol](#admin-socket-protocol) describes how the seal opens for an enrolment.

## 5. Add sensitive items, SSH groups and presets

`/etc/opgate/items.toml` defines what can be unlocked one item at a time. Each item has a kind and a label. SSH groups and `op-ref` items also have a default and maximum duration, and `op-ref` items list the projects they serve; a `git-sign` item takes none of these. A preset unlocks several items with one tick. [`../examples/items.toml`](../examples/items.toml) has examples, with the `op-ref` items and the preset commented out.

- **`op-ref`:** one ref in a `sensitive` vault, such as a vault password or an API token. The vault, item and any section must be IDs; the field may be its ID or its name. Enrol the account's `sensitive` token first (step 4): the item's vault must be in the vault list that enrolment builds. List the projects that may read it in `projects`, or `["*"]` for any project on this host that has the ref in its manifest and approved. Optional `mode = "budget"` with `uses = N` locks the item after N reads; `mode = "per-use"` needs an approval for every read.
- **`ssh-group` with `storage = "sealed"`, and `git-sign` items:** opgate keeps the key in its sealed store. Add the group or item to `items.toml` first, then, as root on a terminal, either import an existing key with `opgate-admin ssh-import <SSH group or git-sign item>` (the private key on stdin, the passphrase from the terminal) or create one with `opgate-admin ssh-new <SSH group or git-sign item>`, which prints the public key. Each needs a page approval. For the rest of git signing setup, see [Git tag signing](../../README.md#git-tag-signing).
- **`ssh-group` with `storage = "vault"`:** the key stays in a `sensitive` vault item. For a vault-backed SSH group, configure `public_key` with the corresponding OpenSSH public key. The broker uses it to advertise the group and reads the private key only for an authorized signing request.

Item and group names can't be `arm`, `open`, `all` or `cf`.

To apply the file, edit a copy and install the complete file with a page approval:

```bash
cp /etc/opgate/items.toml /root/items.toml
# edit /root/items.toml
opgate-admin config items < /root/items.toml
```

## 6. Enrol Pushover (optional)

opgate sends push notifications through a Pushover application of its own. Don't reuse an application token that agents can read.

1. Create a Pushover application for opgate.
2. Set `pushover_user` in `opgate.toml` to your Pushover user key (see [Change the configuration](#change-the-configuration)).
3. As root on a terminal, run `opgate-admin enroll-pushover` and give it the application token. It needs a page approval.

The application token is sealed under a separate permanent key, so notifications work while opgate is locked.

## 7. Turn on require_prf

Until you turn it on, opgate's sealed store can be opened with a machine key in `/var/lib/opgate` as well as with each passkey's PRF output. `require_prf = true` removes the machine key, so the store opens only with a passkey. Read [require_prf does not rotate the data key](../../docs/security-model.md#require_prf-does-not-rotate-the-data-key) first.

`require_prf = true` is accepted only when every registered passkey has a PRF wrap that an unlock with that passkey has proven, and unlocks have succeeded on both iOS and macOS. The iOS and macOS results count only for the wrap file they were proven against; results recorded before this check, or for an earlier wrap, are discarded. The page shows `PRF wrap: proven`, `not yet` or `none` for each passkey. Unlock once with each passkey that shows `not yet` or `none`. If `require_prf = true` is already installed when a passkey is not ready, startup and unlocks continue with the machine wrap, the audit log records `require-prf` `deferred`, and the switch runs at the first PRF unlock after every passkey is proven. When the switch completes, the audit log records `require-prf` `ok`, whether an approval, a reload or startup (finishing a switch that was interrupted) completed it. Startup removes a revoked passkey's wrap only when the state is consistent: at least one passkey is registered, every registered wrap matches its recorded proof, no proven wrap is missing, and, once only PRF wraps can open the store, at least one registered wrap is proven. Otherwise it keeps the wraps and writes a `wrap-sweep-deferred` audit event.

To turn it on, set `require_prf = true` in a copy of `opgate.toml` and install it with `opgate-admin config opgate` while a PRF unlock is active.

## 8. Connect the owner's account

1. `install.sh` adds the owner to `opgate-clients`. Log out and back in so new sessions have the group.
2. To sign SSH logins through a group, point `ssh` at the group's socket for the hosts that use it:

   ```text
   Host <host-pattern>
       IdentityAgent /run/opgate/ssh-<group>.sock
   ```

   To route `gate-ssh` to a group, set `GATE_SSH_OPGATE_GROUP=<group>` in `~/.config/agent-gate/config`.
3. Give agents [`../skill/opgate.md`](../skill/opgate.md).

## 9. Set up projects

A project that should read secrets under the daily arm, without open access, needs a manifest, `.agents/vault.json`, listing ID-only refs. The agent writes it and runs the project once; each new ref queues on the page. Approve each (project, ref) pair once. After that, opgate serves the ref whenever the daily arm is on. Keep the project's secrets in the account's `project` vault. The [README](../../README.md#projects) and the agent skill describe the details.

## 10. Add a remote machine (optional)

A remote machine, such as a Mac you develop on, uses this opgate over SSH. Each remote machine gets its own system user and key on the opgate host. The key runs `opgate relay` and nothing else, so the machine can ask opgate for things but can't get a shell, a port forward or an agent forward. [Remote clients](../../docs/security-model.md#remote-clients) explains what this does and doesn't protect against.

The examples use the machine name `mac-dev`, the user `opgate-r-mac-dev` and UID 981. Pick your own name: up to 32 lowercase letters, digits and hyphens, starting with a letter or digit. `this-host` is reserved.

### On the opgate host

Run these as root, from the same kind of login as the rest of this page.

1. Create the user. Its name must be exactly `opgate-r-<name>`:

   ```bash
   useradd --system --user-group --home-dir /var/lib/opgate-r-mac-dev --no-create-home \
       --shell /bin/sh --password '*' --groups opgate-clients opgate-r-mac-dev
   id -u opgate-r-mac-dev      # the UID for opgate.toml, for example 981
   ```

   The shell is `/bin/sh` because sshd runs the forced command through it. Nothing else runs.
2. Create a root-owned key file the user can read but not write:

   ```bash
   install -d -m 0750 -o root -g opgate-r-mac-dev /var/lib/opgate-r-mac-dev
   install -m 0640 -o root -g opgate-r-mac-dev /dev/null /var/lib/opgate-r-mac-dev/authorized_keys
   ```

   Add one line, with the public key from [On the Mac](#on-the-mac):

   ```text
   restrict,command="/usr/local/libexec/opgate/opgate relay" ssh-ed25519 AAAA... mac-dev
   ```

   `restrict` turns off port, agent and X11 forwarding, the terminal and user rc files. `opgate relay` takes no arguments and ignores `SSH_ORIGINAL_COMMAND`.
3. Add an sshd block that mirrors the one for `deploy`, and reload sshd:

   ```text
   Match User opgate-r-mac-dev
       AuthenticationMethods publickey
       AuthorizedKeysFile /var/lib/opgate-r-mac-dev/authorized_keys
       AuthorizedKeysCommand none
       TrustedUserCAKeys none
       PasswordAuthentication no
       KbdInteractiveAuthentication no
       MaxSessions 10
   ```

   If sshd uses `AllowUsers` or `AllowGroups`, include the new user. `MaxSessions` caps how many requests share one SSH connection at once, and a held `opgate wait` counts as one. Raise it if the Mac runs many agents.
4. Add the machine to `opgate.toml` and install the complete file ([Change the configuration](#change-the-configuration)):

   ```toml
   [remote.mac-dev]
   uid = 981
   label = "Mac (Xcode)"
   ```

   `uid` is the user's UID. The label is what the page shows for this machine. It must be unique, at most 64 characters and not empty. opgate refuses the config if the UID is root, the daemon's own UID, or a user not named `opgate-r-<name>`, and it refuses two entries with the same UID, name or label. A caller from an `opgate-r-*` user with no entry gets "remote machine not configured", so removing the entry revokes the machine.
5. Add the machine's projects to the items that should serve it, in `items.toml`:

   ```toml
   projects = ["remote:mac-dev:*", "remote:mac-dev:/Users/<user>/<repo>"]
   ```

   `*` matches local projects only. `remote:<name>:*` matches every project on that machine, and `remote:<name>:/<path>` matches one. Every `projects` entry must be `*`, an absolute path or one of these forms. opgate does not load an `items.toml` with any other entry, so check yours before you upgrade to a build with remote support.

### On the Mac

1. Build the client on the opgate host or any machine with Go, and copy it to the Mac. `serve`, `admin` and `relay` run only on Linux; the Mac binary is the client.

   ```bash
   cd broker && GOOS=darwin GOARCH=arm64 go build ./cmd/opgate
   ```

   Use `GOARCH=amd64` for an Intel Mac.
2. Create a key used only for this. Don't use the 1Password SSH agent for it: a TouchID prompt on every request defeats the purpose.

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/opgate-host -C mac-dev
   ```

   Put the `.pub` line in the `authorized_keys` file from step 2.
3. Add a host entry to `~/.ssh/config`:

   ```text
   Host opgate-host
       HostName <opgate host address>
       User opgate-r-mac-dev
       IdentityFile ~/.ssh/opgate-host
       IdentitiesOnly yes
       HostKeyAlias opgate-host
       StrictHostKeyChecking yes
   ```

   Add the host key to `~/.ssh/known_hosts` under `opgate-host` first, from a source you trust, since `StrictHostKeyChecking yes` refuses an unknown key.
4. Set `OPGATE_REMOTE=opgate-host` in the shell profile of every account that runs agents. The commands and the skill are the same as on the host.
5. For git tag signing, link the client as `opgate-git-sign` and set `gpg.ssh.program` as in the [README](../../README.md#git-tag-signing). `OPGATE_REMOTE` must reach git.

These environment variables change the client's SSH use:

| Variable | Effect |
|---|---|
| `OPGATE_REMOTE=<ssh host alias>` | Sends each request to opgate over `ssh <alias>`. |
| `OPGATE_REMOTE_SHARE=0` | Turns off connection sharing. By default the client shares one SSH connection (`ControlMaster=auto`) for 10 minutes of idle time, with its control socket in `opgate/ssh/` under the user's cache directory (mode 0700, ownership checked). Without a cache directory, sharing is off. If the socket path is too long, the client stops with an error that tells you to set this. |
| `OPGATE_REMOTE_PERSIST=<duration>` | Changes the idle time, for example `30m`. It must not be zero. |
| `OPGATE_SSH=<path>` | Runs this binary instead of `ssh`. For tests. |

The first request from each Mac project queues its ref approvals on the page, marked with the machine's label.

### Open access for a remote machine

The page's Unlock section opens open access for this host and for each remote machine separately, each with its own sets and duration. A window for this host never serves a remote machine, and the reverse. `opgate status` on the Mac shows the Mac's own window, and the audit log records it as tier `open:<name>`. Editing the machine's `[remote.<name>]` entry in any way, including its label, ends its window.

### Revoke a remote machine

1. Remove the machine's line from its `authorized_keys` file. Optionally remove its `[remote.<name>]` entry too; with the entry gone, opgate refuses the user even if the key still works. When the reload removes or changes the entry, opgate withdraws that machine's pending requests and answers its waiting commands `not_approved`.
2. If the Mac shares its SSH connection, kill the sessions that are still open:

   ```bash
   pkill -u opgate-r-mac-dev
   ```

3. Revoke the machine's approved refs on the page, under Approved refs, where they are listed as "<label>: …". Approvals are keyed by `remote:<name>:<path>`, so they outlive the entry: a machine later added under the same name gets them. If you leave them, never reuse the name.

### Upgrading: callers with no passwd entry

opgate is built with CGO disabled, so it looks up a caller's UID in `/etc/passwd` only. A caller whose UID is not there is refused with `unsupported`, "caller account unknown", because opgate can't tell it is not an `opgate-r-*` relay user. This refuses callers in the `opgate-clients` group whose accounts come from LDAP, SSSD or systemd-homed, and containers running as a subordinate UID. Give such a caller a local `/etc/passwd` entry, or run it as a local user.

## 11. Add Cloudflare minters (optional)

A minter is a Cloudflare token that opgate uses only to create other tokens. Cloudflare support stays off until `items.toml` configures one. Each minter bounds what opgate can grant: Cloudflare refuses a token that has more permission than the token that creates it.

If you are upgrading from a version before 0.2.0, `opgate-admin install <commit>` replaces only the Go binary, and 0.2.0 added the admin verb `enroll-cf-minter`. After you install, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout. Until you do, the admin tool answers `unknown command: enroll-cf-minter`.

### Create the minter

Create one minter for each Cloudflare account, or one for your user.

- **`account` minter (the default).** In the Cloudflare dashboard, create an account-owned token. Give it Account API Tokens Write (shown as "Account API Tokens Edit"), Zone Read, and every permission group you will let opgate grant, such as Workers Scripts, Workers Routes or DNS. opgate mints account-owned tokens, which don't depend on any user staying a member. It allows one minter per account.
- **`user` minter.** Create a user token from the "Create additional tokens" template (API Tokens Write), and add Zone Read and the groups you will grant. It mints user tokens, which can span every account the user belongs to, and it can grant anything the user can do, so keep its permissions narrow. Use it only for APIs that accept only user tokens, such as the Workers Builds API.

Cloudflare refuses token-management permissions on a token that another API token created (error 1001, "sub-token is not allowed to have permissions to manage other tokens"). Create the minter in the dashboard, or through the API with the Global API Key.

Permission-group IDs are the same in every account. To make a minter for another account, reuse an existing minter's create body and change only the account ID in its resource keys.

Optionally, restrict the minter to this host's public IP in the dashboard. If that IP later changes, Cloudflare refuses the minter until you edit its IP filter there; the token itself doesn't change. The page and `mint_failed` then say `minter refused from <ip>; edit the minter's IP filter in the Cloudflare dashboard`.

### Configure and enrol

Add a `[cloudflare]` section and a minter to `items.toml`, as in [`../examples/items.toml`](../examples/items.toml), and install it as in step 5. `host_label` is required with a minter and appears in every token name. The minter's `label` and `kind` are required; `account_id` (32 lowercase hex characters) is required for `account` and refused for `user`. The item name `cf` is reserved.

```toml
[cloudflare]
host_label = "host-a"

[cloudflare.minter.main]
kind = "account"
label = "Cloudflare: main account"
account_id = "<account-id>"
minted_ip = "none"
```

`minted_ip` sets the client IP filter on the tokens the minter creates: `"none"` (the default), a list of CIDRs such as `["192.0.2.0/24", "2001:db8::/32"]`, or `"egress"`, which filters local callers' tokens to this host's public address. `"egress"` doesn't cover remote machines, and on a dual-stack host the probe's address family may differ from the one the client tool uses, so the `/32` or `/128` filter that `"egress"` sets refuses the token. Use CIDRs that cover both families. Reordering the CIDRs ends live per-change tokens (see the [changelog](../../CHANGELOG.md)).

The `[cloudflare]` section also takes `change_default` (2h) and `change_max` (12h) in whole hours, `stored_default` (90d) and `stored_max` (365d at most) in whole days, `stored_tags`, and `deny`, a list of extra permission-group names to refuse.

Enrol the minter's token the way you enrol a service-account token. It needs a page approval that names the minter, and in PRF-only mode a passkey with a PRF wrap.

As root on a terminal, run the command. It asks for the token without echoing it; you can also pipe it in on stdin:

```bash
opgate-admin enroll-cf-minter main
```

An agent that holds the token can enrol it over deploy SSH instead:

```bash
<command that prints the token> | ssh deploy@<host> enroll-cf-minter main
```

It prints `minter saved` and `status: <result>`. opgate verifies the minter at enrolment and at each daily arm, and the page shows its kind, status and expiry. The token is saved even when verification fails.

### Roll out

1. Enrol one `account` minter, approve one project's scope, and deploy with it in daily mode.
2. Move the remaining projects over.
3. On the host, run `wrangler logout` and `cf auth logout`, and delete any Cloudflare API token kept in a plain file. Both CLIs keep their own OAuth login, which bypasses opgate. Both read `CLOUDFLARE_API_TOKEN`, so `opgate cf run` works with either.

### Stored mode

Stored mode writes a longer-lived token to a project vault. The owner picks it, a project vault and a lifetime on the approval page. The vault must be one that a single account's `project` service-account token reaches and no `shared` or `sensitive` token does. Enrol that account's `project` token first (step 4).

- opgate writes an API Credential item with the token in `credential`, the project and minter in the notes and the `stored_tags` tags. The project lists the ref the page shows, `op://<vault>/<item>/credential`, in `secrets` and runs `opgate run`.
- opgate refreshes the token while the daily arm is on, when less than 20% of its lifetime is left. It writes the new token into the same item and then deletes the old one.
- Revoking the approval on the page deletes the token and then the item. If an item delete fails, the page lists the item under approved scopes, and opgate retries whenever the seal is open.
- Failed or unclear 1Password writes can leave extra live tokens, a duplicate item or a stored-named token at Cloudflare (listed as `opgate <host-label> <project> stored <date>`). [How opgate works](../../docs/how-it-works.md#stored-mode) has the details.

### Before first use, verify

Some Cloudflare and 1Password details were taken from documentation and could not be tested against a live account. Before you rely on a minter, run one project mint and one per-change mint against a real account, and check these:

- The Workers permission group names: opgate uses `Workers Scripts Write`, `Workers Routes Write`, `Workers Editor` and `Workers Admin`. Compare them with the groups the minter lists. If they differ, scopes naming them answer `scope_unsupported`.
- Per-Worker scopes. Cloudflare rejected the resource form opgate built for one Worker (400 "Token creation request was rejected"), so a scope with a `workers` key is refused and deploy tokens use `Workers Scripts Write` on the account. A token built in the dashboard names the Worker as `com.cloudflare.edge.worker.script.<script id>` under the account resource, using the Worker's 32-hex ID, and needs four permission groups that minters can't grant today.
- The deny-list groups in the minter's `permission_groups` listing. Confirmed on a live account: three account minters verified active. An account minter must list `Account API Tokens Write`, `Account API Tokens Read`, `Account Settings Write`, `Billing Write` and `Billing Read`; a user minter must also list `API Tokens Write`, `API Tokens Read`, `Memberships Write` and `User Details Write`. If one is missing or renamed, verification fails and the minter mints nothing. opgate treats the user-level groups as absent from an account minter's listing; if your account minter does list them, it still denies them.
- The IP-refusal error code, 9109. Confirmed on a live account. Cloudflare also returns 9109 with the message "Invalid access token" for a bad or revoked token, so opgate treats a 9109 as an IP refusal only when the message contains "Cannot use the access token from location". Any other 9109 is an invalid or revoked minter, and the page doesn't suggest editing the IP filter.
- The text of Cloudflare's refusal of a resource it can't scope. opgate answers `scope_unsupported` by recognising that message; if the wording differs, the refusal shows as `mint_failed`.
- The client IP condition. opgate sends `request.ip` and reads either that or `request_ip`. Extending a daily token sends the filter opgate recorded at mint, never the one read back, so a response read in part cannot drop it; if the read-back does not show the recorded filter, opgate replaces the token instead of extending it, and the minter's expiry update shows `replace`. With `minted_ip = "egress"`, it learns the host's address from the `ip=` line of `https://www.cloudflare.com/cdn-cgi/trace`; confirm the format.
- The 1Password API Credential template: category `API_CREDENTIAL`, with the field IDs `credential` and `notesPlain`. Run `op item create` with a piped template, then `op item edit` the same way, and check that the item holds the token.

## 12. Add GitHub minters (optional)

A minter is one installation of one GitHub App. opgate keeps the app's private key and uses it only to mint one-hour installation tokens. GitHub support stays off until `items.toml` configures a minter. The app's permissions and the installation's repository selection bound everything opgate can grant.

If you are upgrading from an earlier version, `opgate-admin install <commit>` replaces only the Go binary, and this feature adds the admin verb `enroll-gh-minter`. After you install, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout. Until you do, the admin tool answers `unknown command: enroll-gh-minter`.

### Create the app

Create one private app for each account you own, so that a leaked key reaches only that account. For an organization, create the app in the organization's settings.

1. In GitHub, open **Developer settings** > **GitHub Apps** > **New GitHub App**.
2. Enter a name and homepage URL, and turn off the webhook (**Active**).
3. Grant only what agents could ever need. A suggested set of repository permissions:

   | Permission | Access |
   |---|---|
   | Contents, Pull requests, Issues | Read and write |
   | Workflows | Read and write (its only level) |
   | Actions, Checks, Commit statuses | Read-only |
   | Metadata | Read-only (GitHub requires it) |

   Grant no **Administration** and no organization permissions. A request for a permission the app doesn't hold, such as `environments` or `actions` write with the set above, answers `scope_unsupported`.
4. Under **Where can this GitHub App be installed?**, choose **Only on this account**.
5. Create the app, note its **Client ID**, and generate a private key. GitHub downloads a `.pem` file.
6. Install the app on the account and choose its repositories. The installation ID is the number at the end of the installation's settings URL (`.../settings/installations/<id>`).

For a client organization, create one more app that can be installed on **Any account**, one per client, and have the client install it on the repositories they choose. To offboard the client, delete that app.

### Configure and enrol

Add a `[github]` section and a minter to `items.toml`, as in [`../examples/items.toml`](../examples/items.toml), and install it as in step 5.

```toml
[github.minter.personal]
label = "GitHub: personal account"
client_id = "Iv23liEXAMPLE"
installation_id = 12345678
account = "<account-login>"
account_type = "User"
```

All five keys are required. `account_type` is `"User"` or `"Organization"`. A minter name is 1 to 32 characters of `a-z`, `0-9` and `-`, and `gh` is reserved. The `[github]` section also takes `change_default` (2h) and `change_max` (12h, the most allowed) in whole hours, and `helper_fallback`:

- `"quit"` (the default): when opgate refuses, the git credential helper stops git.
- `"askpass"`: the helper returns nothing, so git goes on to `GIT_ASKPASS`. opgate can't narrow or revoke what askpass returns, so use it only with an askpass that asks you in person. The page shows a warning while it is set.

Enrol the private key. It needs a page approval that names the minter, and in PRF-only mode a passkey with a PRF wrap. The key is read from stdin; there is no path argument.

As root on a terminal:

```bash
opgate-admin enroll-gh-minter personal < <app>.private-key.pem
```

Or over deploy SSH:

```bash
ssh deploy@<host> enroll-gh-minter personal < <app>.private-key.pem
```

It prints `minter saved` and `status: <result>`. opgate verifies the minter at enrolment and at each daily arm: the installation must belong to the configured `account` and `account_type` and must not be suspended. The key is saved even when verification fails, but the minter mints nothing until a verification passes. After enrolment, delete the `.pem` file.

opgate refuses a configuration that removes a minter, or changes its client ID, installation or account, while one of its tokens is live. Run `opgate lock gh` first. A changed installation or account also needs each project scope approved again.

### Connect git

In the git config of each user who runs agents, on the host and on each remote machine, set the credential helper for GitHub:

```ini
[credential "https://github.com"]
    helper =
    helper = !opgate gh git-credential
    useHttpPath = true
```

### Protect branches on GitHub

A token with `contents: write` can push to, force-push or delete any branch. Only a GitHub ruleset limits that, and opgate doesn't create rulesets.

Where your plan allows rulesets, add one to each repository's default branch and release tags (`refs/tags/v*`) that blocks force pushes and deletion, with no bypass for the app. To require review, also require a pull request with one approval: the app's bot authors the pull request, so you can approve it. On a free-plan organization, private repositories can't have rulesets, and opgate's approval is the only control.

### Remove other GitHub credentials

Until you remove every other credential that agents can reach, opgate guards one way in while others stay open. On the host and each remote machine:

1. Run `gh auth logout`.
2. Remove the stored GitHub logins, and keep the logins for other hosts. For git's file store (`~/.git-credentials`), this command removes only the `github.com` entries:

   ```bash
   printf 'protocol=https\nhost=github.com\n\n' | git credential-store erase
   ```

   Also remove any GitHub token kept elsewhere, such as in the operating system's keychain.
3. Remove `GH_TOKEN` and `GITHUB_TOKEN` from shell profiles and env files.
4. In VS Code, turn off `git.terminalAuthentication` and `github.gitAuthentication`.
5. Switch remotes to HTTPS, and make sure no SSH key with GitHub access is reachable from agent sessions, including through a forwarded agent.

## Day-to-day changes

### Install a new build

1. Push the reviewed commit to the `build_source` remote. For a release, read its entry in [`CHANGELOG.md`](../../CHANGELOG.md) first, and install the commit its tag points to: `git rev-parse vX.Y.Z^{commit}`.
2. Run the install over deploy SSH, or as root:

   ```bash
   ssh deploy@<host> install <40-hex commit>
   ```

   `install` replaces only the Go binary. When the release adds an admin verb, such as `enroll-gh-minter`, run `broker/deploy/install.sh --owner <owner>` as root from the reviewed checkout afterwards. Until you do, the admin tool answers `unknown command: enroll-gh-minter`.

3. Approve the request on the page. It shows the commit, its subject, the diff stat against the installed commit and the SHA-256 of the binary root built.

opgate restarts after the install, which locks every unlock. [install](#install) describes each step.

### Change the configuration

Edit a copy of the file and install the complete file, not a fragment. The page shows the diff for approval, and opgate reloads after it is written.

```bash
ssh deploy@<host> config opgate < opgate.toml
ssh deploy@<host> config items < items.toml
```

As root, use `opgate-admin config opgate < /root/opgate.toml` instead. `ssh deploy@<host> status` prints what is unlocked and any pending setup.

### Add the shared set to an account

1. Create the `shared` service account for the account (step 1).
2. Add `shared = "<token name>"` to that account's `[account.sets]` in a copy of `opgate.toml`, and install it ([Change the configuration](#change-the-configuration)).
3. Enrol the token: `opgate-admin enroll-token <account> shared`, or over deploy SSH (step 4).

Until the token is enrolled, `opgate-admin status` shows a `pending:` line for it.

## What install.sh creates

- System user `opgate`: shell `/usr/sbin/nologin`, home `/var/lib/opgate`.
- System user `deploy`: shell `/bin/sh` (it only runs the forced command), home `/var/lib/opgate-deploy`, password field `*`.
- System user and private group `opgate-build`. The account has shell `/usr/sbin/nologin`, password field `*` and no home directory.
- Group `opgate-clients`, with the owner and `opgate` as members.

| Path | Mode | Owner |
|---|---|---|
| `/var/lib/opgate` | 0700 | opgate:opgate |
| `/var/log/opgate` | 2750 (setgid) | opgate:opgate-clients |
| `/etc/opgate` | 0755 | root:root |
| `/usr/local/libexec/opgate` | 0755 | root:root |
| `/var/lib/opgate-build` | 0710 | root:opgate-build |
| `/var/lib/opgate-deploy`, `/var/lib/opgate-deploy/.ssh` | 0750 | root:deploy |
| `/var/lib/opgate-deploy/.ssh/authorized_keys` | 0640 | root:deploy |

`deploy`'s home and keys belong to root, so `deploy` cannot change its own forced command. `sshd` accepts root-owned key files and reads them with the user's permissions, which the group bit allows.

The `*` shadow password field disables Unix password authentication and allows key login on hosts that reject locked accounts. The installer reuses `deploy` only if it has a unique system UID, the expected home and shell, the `deploy` primary group, no supplementary groups, and the `*` shadow field. It refuses an existing key file with incorrect ownership, mode or restrictions. Inspect and correct rejected legacy accounts and files as root before rerunning the installer.

`/run/opgate` comes from `RuntimeDirectory=` in the unit (0750, opgate:opgate-clients). The unit runs the daemon with `Group=opgate-clients` because systemd sets the runtime directory to `User:Group`, recursively, on every start and every `systemctl reload`. With any other group, a reload locks clients out of `/run/opgate` and its sockets. The daemon creates its state files with mode 0600 or 0700, so the group grants clients nothing else. It still sets the group of the client socket and the audit log to `opgate-clients` itself.

## Admin path

The owner runs `opgate-admin` as root, or an agent runs it through `ssh deploy@<host> <command>` (`deploy@localhost` on the same host). Only the unprivileged `deploy` account can use `opgate-admin --ssh`. The wrapper reads `$SSH_ORIGINAL_COMMAND`, accepts only lowercase letters, digits, hyphens inside a word and single spaces, and allows exactly these commands:

- `status`
- `install <40-hex commit>`
- `config opgate` or `config items`, with the new file on stdin
- `restart`
- `reload`
- `enroll-token <account> <set>`, with the token on stdin. `<set>` is `project`, `sensitive` or `shared`. The account name must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` and also pass the SSH character filter, so an account whose name has uppercase letters, dots or underscores, or starts with a hyphen, cannot be enrolled over SSH; enrol it as root on a terminal. `opgate-admin` reads the token before it queues the request, then waits for the page approval as for any other enrolment.
- `enroll-cf-minter <name>`, with a Cloudflare minting token on stdin. `<name>` is a minter configured under `[cloudflare.minter.<name>]` in `items.toml`; the daemon refuses any other name before it writes anything. The page approval names the minter, and the token is sealed like an account token and verified against Cloudflare. The command prints `minter saved` and the verification status.

Every approval request made through `deploy` is labelled on the page: its title ends in "· via deploy SSH" and its summary shows "Requested via deploy SSH" (the label is part of the signed payload). A request without the label was started as root on the host.

Anything else, including extra words, is refused with exit 2 before anything runs. An allowed command is re-run as `sudo -n /usr/local/sbin/opgate-admin <words…>`, with each word as a separate argument and no shell in between. When `SUDO_USER` is `deploy`, `opgate-admin` applies the same allowlist again.

The other enrolment commands (`enroll-code`, `enroll-pushover`, `ssh-new|ssh-import <SSH group or git-sign item>`) are not available through SSH. They run only as root on a terminal, as does `enroll-token` when run without SSH. `ssh-import` reads the private key from stdin and the passphrase from the terminal; it takes no path argument.

While opgate runs, commands that change state wait for a one-time approval on the opgate page, with the first passkey enrolment exception described below. `opgate-admin` prints the request ID and polls every 3 seconds within one 10-minute elapsed-time budget that includes the request and each poll. If the daemon is down, `deploy` cannot initiate changes. The owner can confirm `install`, `config` or `restart` with `yes` on a root terminal.

### install

`opgate-admin install <commit>`:

1. Fetches the commit by hash into root's clone `/var/lib/opgate-build/agent-gate` over HTTPS with hooks, submodule recursion, tags and redirects disabled.
2. Checks it out detached, removes untracked files, and verifies `HEAD`. The `broker` directory and relative symlink targets must resolve inside the checkout and outside Git metadata. Absolute symlinks and local Go module replacements are refused.
3. Reads the subject and `git diff --stat` against the installed commit (recorded in `/var/lib/opgate-build/installed-commit`) from root's clone, with terminal control characters removed.
4. Creates a private mount namespace so host mount changes cannot propagate into the builder. Inside it, `findmnt -rn -o TARGET` checks for mount points strictly below the toolchain, module cache, checkout or scratch directories and refuses to launch if any exist. `setpriv` then runs Bubblewrap as `opgate-build`, with no supplementary groups, no new privileges and an empty capability bounding set. Bubblewrap uses `--unshare-user --disable-userns` to prevent the workload from creating another user namespace. It isolates the network and starts with an empty filesystem root. It mounts the checkout, pinned static Go toolchain and module cache read-only, and mounts fresh builder-owned cache, temporary and output directories read/write. It also mounts `/dev/null` and a proc filesystem for its own PID namespace. An assembly `#include` cannot reach host files outside these mounts. Inside the sandbox it checks `go.mod` for local replacements, then runs `go mod verify`, which re-hashes every extracted module and zip in the cache against the cache's recorded hashes, and refuses the install if any differ. `go build` alone checks those recorded hashes against the commit's `go.sum` but not the files it compiles, so the two checks together tie the compiled source to `go.sum`. The module checks and the build run with a cleared environment, sandbox-local Go paths, and `GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOENV=off GOWORK=off`. Missing dependencies fail the offline build.
5. Revokes the builder's access to the output, copies the regular file into root's private staging area, hashes it, and asks for approval of the commit, subject, diff stat and SHA-256. The admin helper does not execute the build output.
6. Copies the binary to an exclusive temporary file in `/usr/local/libexec/opgate`, verifies the approved hash, and atomically installs it as root 0755. It records the commit and restarts opgate.

Installs and config updates share a lock. The install reads `build_source` after acquiring it. An install releases the lock while it waits for approval and takes it back before promotion. Every file `opgate-admin` replaces (an install, a config change or a rollback) increments `/var/lib/opgate-build/generation`. If another `opgate-admin` holds the lock by then, or the generation, the recorded installed commit or the installed binary changed during the wait, the install stops with `state changed while waiting for approval; nothing was installed`; the approval is used up, so request it again.

### config

`opgate-admin config opgate|items` reads at most 64 KiB from stdin into a private directory under `/var/lib/opgate-build/staged/`. The upload has 30 seconds to finish before the tool acquires the shared lock. With the lock held, the live daemon validates the staged file together with the other installed file and the broker's current state. The tool requests approval of the unified diff and SHA-256, validates the candidate again, and atomically replaces the target as root 0644. It reports success only after the daemon confirms the applied digest. If activation fails, it restores the previous file and exits nonzero. Offline bootstrap uses local validation and owner confirmation. A manual `SIGHUP` still reloads the installed files.

## Admin socket protocol

`opgate-admin.socket` binds `/run/opgate-admin/admin.sock` as root:root 0600 in a root:root 0700 directory. `opgate.service` names the socket in `Sockets=`. The daemon receives the listener through systemd's `LISTEN_FDS` and checks that the peer UID is 0 on every admin connection. The group-accessible client listener remains under `/run/opgate`. The service runs with empty capability sets.

`opgate-admin` invokes `/usr/local/libexec/opgate/opgate admin <op> [args]` as root after verifying the executable's full path. The CLI connects to the admin socket, except for local `validate-config`. It reads any `--*-file` arguments itself and sends the contents over the socket. The files are private to root under `/var/lib/opgate-build`.

| Op | Input | Result |
|---|---|---|
| `status [--json]` | | Daemon status on stdout, one line each: `Arm: until <local time>` or `Arm: off`, the same for `Open` with its sets, an `Open for <machine>:` line for each remote machine with open access, one `Item <name>: until <time>` line per active item (with uses left for budget items), then `pending:` lines naming setup that is still needed, such as any configured token that is not enrolled. `--json` prints the daemon's raw answer instead. `opgate-admin status` accepts the same flag. |
| `request install --commit <40hex> --subject-file <f> --diffstat-file <f> --sha256 <64hex>` | | `<id> <redeem-token>` on stdout. Binds the approval to the install payload, including the commit and binary SHA-256. |
| `request config --file opgate\|items --diff-file <f> --sha256 <64hex>` | | `<id> <redeem-token>` on stdout. Binds the approval to the config kind, diff and config SHA-256. |
| `request admin --op <name> [target args]` | | `<id> <redeem-token>` on stdout, or `not-required` for the first passkey enrolment. Binds the approval to the requested operation. |
| `consume <id> --token-file <f>` | Token file contains one redeem token followed by a newline. | Exit 0 durably redeems an approved install, config, restart or reload request once. Exit 77 indicates the request is still pending. Exit 78 indicates denial. Any other exit stops polling. |
| `approval-status <id> --token-file <f>` | | Reports approval status using codes 0, 77 and 78. Leaves the request available for the enrollment operation. |
| `cancel <id>` | | Cancels an unredeemed request, including an approved request. Already expired, redeemed or cancelled requests need no further action. |
| `validate-config --file <f> --kind opgate\|items [--live]` | | Validates the file locally or, with `--live`, against the other installed config and current daemon state. Live validation prints `require-prf-transition` when applying the candidate would disable the machine wrap. |
| `reload [--kind opgate\|items --sha256 <64hex>]` | | Applies the installed config and returns the result. When a digest is supplied, prints it only after applying those exact bytes. If the PRF-only marker exists, the reload first completes the transition and confirms that `machine.key` and `wraps/machine.bin` are gone. |
| `enroll-code [--request <id> --token-file <f>]` | | Prints a one-time passkey enrolment code. |
| `enroll-token <account> <set> --request <id> --token-file <f>` | token on stdin | Prints `token saved`, then any pending setup. Once the token is saved, the operation succeeds. If vault discovery fails or another sensitive token is missing, the operation reports it as pending and does not fail. Enrol the tokens in any order. |
| `enroll-cf-minter <name> --request <id> --token-file <f>` | token on stdin | Prints `minter saved` and `status: <result>`. The token is saved even when verification fails; the status then reads `failed: <reason>`. An unknown minter name is refused before anything is written. |
| `enroll-pushover --request <id> --token-file <f>` | token on stdin | |
| `ssh-import <SSH group or git-sign item> --request <id> --token-file <f>` | PEM key, a newline, then the passphrase, on stdin | |
| `ssh-new <SSH group or git-sign item> --request <id> --token-file <f>` | | |

The ID matches `[A-Za-z0-9_-]{1,64}`. The redeem token contains 32 random bytes encoded as unpadded base64url (43 characters). The admin tool displays only the ID and passes the credential to the CLI through a private mode-0600 file. The daemon matches the ID and token to the original approval payload and consumes the grant atomically. The client attempts `cancel <id>` on exit or a trapped signal if redemption has not succeeded. The daemon expires unredeemed requests 10 minutes after creation, including approved requests left behind by a disconnected client.

`<name>` is `restart`, `reload`, `enroll-code`, `enroll-token`, `enroll-cf-minter`, `enroll-pushover`, `ssh-import` or `ssh-new`. Supply the destination account and set for `enroll-token` and the SSH group or git-sign item for `ssh-import` and `ssh-new` as positional target arguments when requesting approval. The enrollment operation checks the destination, input, and key availability before redeeming the credential. It redeems the credential before changing sealed state. Only the first `enroll-code` can receive `not-required`, before any passkey is registered.

`enroll-token`, `enroll-cf-minter`, `ssh-import` and `ssh-new` write sealed data. When no unlock or grant holds the seal open, the operation opens it for itself and closes it afterwards; the audit log records `seal` `open-for <operation> <arguments>`. In PRF-only mode the page asks for PRF output when you approve one of these requests, and the broker opens the seal with that output. If the approval carries no PRF output, or the output does not open the approving passkey's wrap, the page refuses the approval with that cause and the request stays pending; approve it with a passkey that has a PRF wrap. If the seal was open when you approved and has closed since, the operation fails with the cause and writes nothing. When no registered passkey has a PRF wrap and the seal is closed, the request is refused before it is queued.

## Vault discovery and references

If one token's listing fails, the unlock still applies. That token keeps its earlier inventory, and `opgate-admin status` shows a `pending: vault discovery failed` entry until a later unlock lists it. A vault never stops counting as sensitive because a listing failed. If the sensitive token's listing fails and there is no earlier inventory for it, none of that account's vaults is served through the shared or project sets, and the daily arm and open access are refused until the listing succeeds. The refused unlock closes the seal again. To re-enrol the sensitive token, run `opgate-admin enroll-token`: its page approval opens the seal for that enrolment alone (in PRF-only mode, approve with a passkey that has a PRF wrap).

`require_id_refs` defaults to `true`. An ID reference eligible for approval can queue and trigger a notification while its token is sealed if its vault is in the persisted inventory. The pending list and the approval summary in the page's bottom bar mark it as “not yet verified.” Include the section ID for a field in a section that has a generated (26-character) ID, and leave the section out otherwise, so the broker can verify the exact reference shown in the summary. Approving such a request asks for PRF output and loads the key for the check, with or without an unlock in the same selection. The check uses the persisted vault routes; only a selected unlock refreshes the full inventory first. The broker looks up each item once, with a 10-second limit per item. The whole approval must finish within 35 seconds of the request arriving, or it is refused: nothing is approved, unlocked or switched to PRF-only, and the page names anything saved before the refusal, such as PRF results for the passkey or the refreshed vault inventory. A request that waits more than 40 seconds behind a reload or another approval is refused with nothing changed. Other clients, Lock, reload and enrolment wait while an approval runs. If any reference is not approved, the broker leaves all approvals in the batch pending and reports the request IDs in groups. "Not found" means 1Password answered that the item or field does not exist. "Not checked" means the broker could not reach 1Password or the token, and nothing was changed for that request. "Request again" means the item and field exist but the reference is not in canonical form, for example a field in a section with a generated ID, named without that ID; have the agent request the reference again. Requests that passed stay verified for the next attempt. Any unlock selected in that assertion still applies. The broker remembers a reference 1Password reported missing for 10 minutes and answers repeat requests for it without a lookup.

Named references return `locked` while the broker is sealed. With `require_id_refs = false`, the broker can resolve names while the daily arm is active for project requests or while the corresponding set is open for open-access requests. Requests can reveal through their status whether a name exists before it is approved. Resolution failures use the fixed detail `could not verify the 1Password reference`, except that a field whose ID 1Password returns in a form a reference can't hold (with a space, for example) answers `unsupported`.

Built-in fields are named by their field IDs: `password`, `username`, `credential`, `notesPlain`, `private_key` and `public_key`. The SSH Key labels `private key` and `public key` are names, not IDs. `opgate ref-id` prints the canonical ID reference, including the section ID for a field stored in a section with a generated (26-character) ID. A section with any other ID, such as the `add more` section the 1Password app puts custom fields in when they have no named section, never appears in a reference: the field is named by its ID alone, and a field ID that matches fields in more than one such place, or that is also used in a section with a generated ID, is refused as `ambiguous`. It returns IDs, never values, but a lookup confirms that a name exists, so it needs Daily Arm or the caller's open access, checked before any vault name is looked up. In a sensitive vault it resolves no vault or item name (`name_ref`); a field name in an ID ref resolves only under the rule that serving the item follows: a project the item lists, with the item unlocked unless it is per-use. Each caller may look up 256 refs a minute (`unavailable` past that). Each conversion is logged as a `ref-id` audit event. A field created from an item JSON template keeps the template's ID (for example `client-id`); the broker serves it by that ID and never matches it by label.

For open-access item and document commands, specify the target vault with `--vault` after the subcommand. Writes also take `--set shared` or `--set project`. Supply document contents over stdin using `-`. If an interrupted write reports an uncertain outcome, check the target before retrying. The Ansible helper uses the configured `ansible-vault` op-ref, which must be covered by the working project's manifest.

If a reload fails, `opgate-admin config` reports disk rollback and daemon reactivation separately. It retains the prior file in the private staging directory if rollback or reactivation cannot be confirmed. If a PRF-only transition may have committed, it keeps the approved config in place and retries confirmation because the machine key cannot be restored.

## Sandboxing

The `op` child inherits the execution descriptor, which refers to the verified binary and carries no secrets.

The unit applies the sandboxing in the design spec. If `op` fails under `MemoryDenyWriteExecute=yes`, remove that line from `/etc/systemd/system/opgate.service` and from `opgate.service` here, then run `systemctl daemon-reload` and `opgate-admin restart`.

## Tests

`tests/opgate_deploy_test.sh` runs both scripts unprivileged. `OPGATE_TEST=1` with `OPGATE_ROOT=<temp dir>` prefixes every path, prints user and group changes instead of making them, simulates root ownership checks with the fixture owner, and keeps the caller's `PATH` for test doubles. Test mode refuses to run as root. Production uses absolute helper paths and `PATH=/usr/sbin:/usr/bin:/sbin:/bin`.

### T18 live builder check

On the deployment host, run this as root after seeding the toolchain and module cache. The probe uses the installed builder launcher and checks that both readable host sentinels are absent inside Bubblewrap. It prints `/proc/self/mountinfo` from inside the builder. Confirm that the mount table shows the tmpfs root, `/go`, `/modcache`, `/src`, `/cache`, `/build-tmp`, `/out`, `/dev/null` and the sandbox's `/proc` filesystem. Bubblewrap may also report read-only self-binds of `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq` and `/proc/bus` on that same proc filesystem. Treat any other mounts as unexpected. Check that the mounts have no `shared:` or `master:` propagation tags.

```bash
(
    set -euo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    build=/var/lib/opgate-build
    work="$(mktemp -d "$build/t18.XXXXXXXX")"
    shm= runtime=
    trap 'rm -rf -- "$work"; rm -f -- "$shm" "$runtime"' EXIT
    shm="$(mktemp /dev/shm/opgate-t18.XXXXXXXX)"
    runtime="$(mktemp /run/opgate-t18.XXXXXXXX)"
    printf 'opgate T18 sentinel\n' >"$shm"
    printf 'opgate T18 sentinel\n' >"$runtime"
    chmod 0644 "$shm" "$runtime"
    mkdir -m 0755 -p "$work/src/broker"
    mkdir -m 0700 "$work/cache" "$work/tmp" "$work/output"
    install -d -m 0755 "$work/tmp/.config/go/telemetry"
    printf 'off\n' >"$work/tmp/.config/go/telemetry/mode"
    printf 'module example.com/opgate-t18\n\ngo 1.23.0\n' >"$work/src/broker/go.mod"
    cat >"$work/src/broker/main.go" <<'EOF'
package main

import (
    "fmt"
    "io"
    "os"
)

func main() {
    for _, path := range os.Args[1:] {
        if _, err := os.Lstat(path); !os.IsNotExist(err) {
            fmt.Fprintf(os.Stderr, "expected %s to be absent, got %v\n", path, err)
            os.Exit(1)
        }
        fmt.Printf("absent inside the builder: %s\n", path)
    }
    mounts, err := os.Open("/proc/self/mountinfo")
    if err == nil {
        defer mounts.Close()
        _, err = io.Copy(os.Stdout, mounts)
    }
    if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
}
EOF
    chmod -R a+rX "$work/src"
    chmod 0644 "$work/tmp/.config/go/telemetry/mode"
    chgrp opgate-build "$work"
    chmod 0710 "$work"
    chown opgate-build:opgate-build "$work/cache" "$work/tmp" "$work/output"
    TEST=0
    source /usr/local/libexec/opgate/opgate-deploy-common
    build_sandbox /usr/local/go "$build/modcache" "$work/src" \
        "$work/cache" "$work/tmp" "$work/output" \
        /go/bin/go run -trimpath -buildvcs=false . "$shm" "$runtime"
)
```
