# opgate deployment

This directory installs opgate on a host. It is the only part of opgate that runs as root.

| File | Installed as | Purpose |
|---|---|---|
| `install.sh` | not installed | One-time setup: users, groups, directories, unit, sudoers, admin script. |
| `opgate.service` | `/etc/systemd/system/opgate.service` (root 0644) | The daemon, as user `opgate`, sandboxed. |
| `opgate-admin` | `/usr/local/sbin/opgate-admin` (root 0755) | The only root path into opgate: install, config, restart, reload, enrolment. |
| `sudoers.d-opgate` | `/etc/sudoers.d/opgate` (root 0440) | Lets `deploy` run `opgate-admin` as root, and nothing else. |
| `opgate-vault-pass` | `/usr/local/bin/opgate-vault-pass` (root 0755) | Ansible vault password client. |

`install.sh` also creates the symlink `/usr/local/bin/opgate` to `/usr/local/libexec/opgate/opgate`, and copies `../examples/opgate.toml` and `../examples/items.toml` to `/etc/opgate/` only if those files do not exist.

## First install

1. As root, clone the repository to a root-owned directory and check out the commit you reviewed:

   ```bash
   git clone https://github.com/<owner>/agent-gate /root/agent-gate
   git -C /root/agent-gate checkout --detach <commit>
   ```

   `install.sh` refuses to run if any directory from `/` down to its own files is writable by anyone but root. It copies `opgate-admin` from that directory, and bash reads a script while it runs, so a copy in your home directory, which agents can write to, is not safe to run as root.

2. Preview the changes, then apply them:

   ```bash
   /root/agent-gate/broker/deploy/install.sh --owner <owner> --dry-run
   /root/agent-gate/broker/deploy/install.sh --owner <owner>
   ```

   The script lists every change and asks once for `yes` on the terminal. There is no `--yes` flag. Running it again changes only what is missing or different, and it never deletes anything. Run it again the same way to update `opgate-admin`, the unit or the sudoers file.

3. Install a pinned Go toolchain at `/usr/local/go`, owned by root.

4. Set `build_source` in `/etc/opgate/opgate.toml` to an `https` URL of the repository (recommended) or an absolute path to a working copy. Write it on one line as `build_source = "<value>"`. `opgate-admin` refuses values with quotes, backslashes or spaces, and anything other than an absolute path or an `https` URL. The commit hash decides what gets built, so the source does not need to be trusted. With an `https` source, no root process reads anything an agent can write. With a path, root runs `git upload-pack` in that working copy.

5. Add the admin public key to `/var/lib/opgate-deploy/.ssh/authorized_keys`, one line per key:

   ```text
   restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA… admin-key
   ```

   Do not add `pty` to the options. If `sshd` limits logins with `AllowUsers` or `AllowGroups`, add `deploy` to the list.

6. Bootstrap: as root on a terminal, run `opgate-admin install <commit>`. Because opgate is not running yet, the script prints the commit, subject, diff stat and SHA-256, and asks for `yes` on the terminal. The `deploy` login cannot do this step: a `deploy` session can never confirm on a terminal, because the agent controls that SSH client.

## What install.sh creates

- System user `opgate`: shell `/usr/sbin/nologin`, home `/var/lib/opgate`.
- System user `deploy`: shell `/bin/sh` (it only runs the forced command), home `/var/lib/opgate-deploy`, password field `*`.
- Group `opgate-clients`, with the owner and `opgate` as members.

| Path | Mode | Owner |
|---|---|---|
| `/var/lib/opgate` | 0700 | opgate:opgate |
| `/var/log/opgate` | 0750 | opgate:opgate-clients |
| `/etc/opgate` | 0755 | root:root |
| `/usr/local/libexec/opgate` | 0755 | root:root |
| `/var/lib/opgate-build` | 0700 | root:root |
| `/var/lib/opgate-deploy`, `/var/lib/opgate-deploy/.ssh` | 0750 | root:deploy |
| `/var/lib/opgate-deploy/.ssh/authorized_keys` | 0640 | root:deploy |

`deploy`'s home and keys belong to root, so `deploy` cannot change its own forced command. `sshd` accepts root-owned key files and reads them with the user's permissions, which the group bit allows.

The `*` password field means "no password" without the `!` lock. Some `sshd` builds refuse key logins for locked accounts.

`/run/opgate` comes from `RuntimeDirectory=` in the unit (0750, opgate:opgate). The daemon sets its group to `opgate-clients`, as it does for the client socket and the audit log. That works without `SupplementaryGroups=` because systemd gives the service the groups `opgate` has in `/etc/group`.

## Admin path

The owner runs `opgate-admin` as root, or an agent runs it through `ssh deploy@localhost <command>`. The SSH login runs `opgate-admin --ssh`, which reads `$SSH_ORIGINAL_COMMAND`, accepts only lowercase letters, digits and single spaces, and allows exactly these commands:

- `status`
- `install <40-hex commit>`
- `config opgate` or `config items`, with the new file on stdin
- `restart`
- `reload`

Anything else, including extra words, is refused with exit 2 before anything runs. An allowed command is re-run as `sudo -n /usr/local/sbin/opgate-admin <words…>`, with each word as a separate argument and no shell in between. When `SUDO_USER` is `deploy`, `opgate-admin` applies the same allowlist again.

The enrolment commands (`enroll-code`, `enroll-token <account> <set>`, `enroll-pushover`, `ssh-import <group>`, `ssh-new <group>`) are not available through SSH. They run only as root on a terminal. `ssh-import` reads the private key from stdin and the passphrase from the terminal; it takes no path argument.

While opgate runs, every command except `status` waits for a one-time approval on the opgate page. `opgate-admin` prints the request ID and checks every 3 seconds for up to 10 minutes. While opgate is not running, `install`, `config` and `restart` (which starts it) ask for `yes` on the terminal instead. `reload` is refused.

### install

`opgate-admin install <commit>`:

1. Fetches the commit by hash into root's clone `/var/lib/opgate-build/agent-gate` with hooks off (`core.hooksPath=/dev/null`), no submodules, no tags, and only the `file` and `https` transports.
2. Checks it out detached, removes untracked files, and checks that `HEAD` is the commit.
3. Reads the subject and `git diff --stat` against the installed commit (recorded in `/var/lib/opgate-build/installed-commit`) from root's clone, with terminal control characters removed.
4. Builds as root with `/usr/local/go/bin/go build -trimpath` in a clean environment: `GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org CGO_ENABLED=0 GOENV=off GOWORK=off`, with root-owned `GOCACHE` and `GOMODCACHE` under `/var/lib/opgate-build`.
5. Asks for approval of the commit, subject, diff stat and SHA-256.
6. Checks the hash again, copies the binary to `/usr/local/libexec/opgate/opgate.new` (root 0755), renames it over `opgate`, records the commit, and restarts opgate.

Nothing an agent builds or writes is copied into place. Only one `opgate-admin` builds or stages at a time.

### config

`opgate-admin config opgate|items` reads the new file from stdin (64 KiB at most), checks it with the installed binary (`opgate admin validate-config`), stages it in `/var/lib/opgate-build/staged/`, and asks for approval of the unified diff against `/etc/opgate/<file>.toml`. After approval it writes the file (root 0644, atomic rename) and reloads opgate. A `SIGHUP` alone reloads the file already in `/etc/opgate`.

## Admin socket protocol

`opgate-admin` reaches the daemon only by running `/usr/local/libexec/opgate/opgate admin <op> [args]` as root. That subcommand connects to `/run/opgate/admin.sock` (0600 root). Before running it, `opgate-admin` checks that the binary is a regular file owned by root and not writable by group or others. The `--*-file` arguments name root-only files in `/var/lib/opgate-build`; the `admin` subcommand, running as root, reads them and sends their contents over the socket, because the daemon (user `opgate`) cannot open them.

| Op | Input | Result |
|---|---|---|
| `status` | | Daemon status on stdout. |
| `request install --commit <40hex> --subject-file <f> --diffstat-file <f> --sha256 <64hex>` | | Request ID on stdout (`[A-Za-z0-9_-]{1,64}`). |
| `consume install:<commit>:<sha256>` | | Exit 0: the one-time grant existed and is now used. Exit 77: not approved yet. Any other exit: stop (78 for denied). |
| `request config --file opgate\|items --diff-file <f> --sha256 <64hex>` | | Request ID. |
| `consume config:<file>:<sha256>` | | As for `install`. |
| `request admin --op <name>` | | Request ID, or `not-required` (see below). |
| `consume admin:<name>` | | As for `install`. |
| `validate-config --file <f> --kind opgate\|items` | | Exit 0 if the file is valid. |
| `enroll-code` | | Prints a one-time passkey enrolment code. |
| `enroll-token <account> <set>` | token on stdin | |
| `enroll-pushover` | token on stdin | |
| `ssh-import <group>` | PEM key, a newline, then the passphrase, on stdin | |
| `ssh-new <group>` | | |

`<name>` for `request admin` is `restart`, `reload`, `enroll-code`, `enroll-token`, `enroll-pushover`, `ssh-import` or `ssh-new`. The daemon returns `not-required` only where no approver can exist yet: `enroll-code` before any passkey is registered. The daemon enforces approval for the enrolment ops itself; `opgate-admin` requesting a grant first is the client half of that check, not a replacement for it.

## Sandboxing

The unit applies the sandboxing in the design spec. If `op` fails under `MemoryDenyWriteExecute=yes`, remove that line from `/etc/systemd/system/opgate.service` and from `opgate.service` here, then run `systemctl daemon-reload` and `opgate-admin restart`.

## Tests

`tests/opgate_deploy_test.sh` runs both scripts unprivileged. `OPGATE_TEST=1` with `OPGATE_ROOT=<temp dir>` prefixes every path, prints user and group changes instead of making them, skips `chown` and the root checks, and keeps the caller's `PATH` so stubs answer for `git`, `go`, `systemctl`, `sudo` and `visudo`. Test mode refuses to run as root. Outside test mode `OPGATE_ROOT` is ignored and `PATH` is fixed, and `sudo`'s default `env_reset` keeps both variables away from a root process started by `deploy`.
