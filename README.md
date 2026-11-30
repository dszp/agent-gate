# agent-gate

## What it is

agent-gate is a set of shell commands that let an AI agent use SSH keys, 1Password, and other secrets without ever holding them itself. The owner unlocks a gate by typing a passphrase for a limited time; while it's unlocked, the agent can use the secret through a small set of wrapper commands, and once it expires (or the owner locks it early) the agent has nothing again. See [`docs/security-model.md`](docs/security-model.md) for what this does and doesn't protect against.

## Requirements

Bash ≥ 4.4, GNU coreutils (`readlink -f`, `stat`, `shred`, `timeout`), `openssl`, and `ssh`. A systemd user session is optional but recommended — without it, autolock timers can't be scheduled and you should run `lock` by hand (see [`docs/security-model.md`](docs/security-model.md)). Running the tests additionally needs `python3`.

## Install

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

The owner runs these. They all prompt for a passphrase except where noted.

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

If opgate runs on the host, `1p` passes these verbs to it instead (see [opgate](#opgate)).

If a gate isn't unlocked, the wrapper refuses and names who to ask:

```
LOCKED — no key loaded. Ask the owner to run: unlock ssh [timeout]
```

## opgate

opgate, in [`broker/`](broker/), is a secrets broker that runs as its own Unix user. It holds the 1Password service-account tokens and SSH keys, so no file the agent's user can read contains the ones it manages. The old gates' files stay in your account until you remove them. The owner approves requests with a passkey on a web page. Root installs it; see [`broker/deploy/README.md`](broker/deploy/README.md).

When opgate is usable, `1p read`, `inject`, `whoami`, `item`, `document` and `environment` run the installed client, `/usr/local/bin/opgate`, with the same arguments. Usable means `/run/opgate/opgate.sock` is a socket that the `opgate` user owns and you can write. `1p -p <profile>` becomes `--account <profile>`; don't combine `-p` with `--account`. Name your opgate accounts after your `1p` profiles if you use `-p`. opgate supports fewer item and document commands than the old gate; [`broker/skill/opgate.md`](broker/skill/opgate.md) lists them. `1p unlock` and `1p enroll` point to the opgate page and `opgate-admin`. `1p internal-token` exits 2: read secrets with `opgate read` instead. `1p status` and `1p lock` still act on the old `1p` profiles. When opgate stops, its socket goes away and `1p` uses the old gate again.

Your user must be in the `opgate-clients` group to reach the socket. If `/run/opgate` exists but `1p` finds no usable socket, it warns once and uses the old gate. If you were just added to the group, log out and back in. An error from opgate itself, such as `unavailable`, does not fall back.

`gate-ssh` can use an opgate SSH group instead of the old `ssh` gate. Set `GATE_SSH_OPGATE_GROUP=<group>` in `~/.config/agent-gate/config`. While opgate is usable and `/run/opgate/ssh-<group>.sock` is a socket that the `opgate` user owns, `gate-ssh` uses that socket as its agent and runs `ssh` with the same options. It selects the key with `-i <GATE_SSH_KEY>.pub`, or `-i <GATE_SSH_KEY>` if no readable `.pub` file exists, so the group must hold the same key. If neither file is readable, `gate-ssh` exits 2 without running `ssh`. The group route needs the fixed `/run/opgate/opgate.sock`; an `OPGATE_SOCKET` override does not count. There is no `LOCKED` check: when the group is locked, opgate refuses to sign, `ssh` exits 255, and `gate-ssh` adds a line telling you to unlock the group on the opgate page. If the group's socket is not usable, `gate-ssh` says so in one line and uses the old gate. A group name that is not 1 to 64 letters, digits, `_`, `.` or `-`, starting with a letter or digit, is ignored with a warning.

Messages that send you to the opgate page end with ` Page: <url>` when `/etc/opgate/opgate.toml` has an `origin = "https://..."` line. The first such line whose value is `https://` with a host and an optional port is used; other values are skipped. A config file that contains a NUL byte gives no URL.

Give agents [`broker/skill/opgate.md`](broker/skill/opgate.md). It tells them when to give a reason, how to write ID-only refs, when to wait for approval, and what each failure word means.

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

Dependency-free: every external binary the gates touch (`ssh-agent`, `ssh-add`, `op`, `systemctl`, `systemd-run`) is stubbed on a temporary `PATH`.

## License

MIT. See [`LICENSE`](LICENSE).
