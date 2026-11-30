# Security model

This describes what agent-gate actually protects, and what it does not. Read it before you wire an agent to a gate, and before you add a new one.

## What a gate is

A gate is a time-boxed grant. The owner creates it by typing a passphrase; after that, the agent can use whatever the gate protects until the grant expires or the owner locks it early.

The passphrase step is the point. An agent's calls run non-interactively: nothing is reading a terminal and waiting for input, so it cannot type the passphrase itself and cannot create the grant on its own. It can only use a grant the owner already made.

## Three kinds, and why they are not equivalent

agent-gate has three gate kinds, and they differ in how hard the boundary is once a grant is active.

**`agent`** loads a passphrase-protected SSH key into a dedicated `ssh-agent`. The agent process signs on request but never exposes the key material: there is no call that returns the private key. The gate protects a capability (sign with this key), not a readable secret.

**`sa`** decrypts a 1Password service-account token into a file the agent's user account can read for the life of the grant, so the agent (via `1p`) can call the real `op` CLI with it.

**`secret`** decrypts an arbitrary token (an API key, for example) into a file the agent's user account can read, the same way.

`sa` and `secret` both put plaintext into a file that the agent's uid can open directly. `agent` never does: the key's bytes stay inside `ssh-agent`, reachable only through its signing protocol.

That difference is the rule for anyone adding a new gate kind: **a gate whose secret is a file the agent can read is a soft boundary; only an agent that refuses to export is hard.**

## Why the SSH passphrase must never live in 1Password

The `agent` gate keeps its hard-boundary property only because the passphrase that unlocks it exists nowhere the agent's uid can read. The moment that passphrase is stored anywhere readable while the gate is active, including inside a 1Password item fetched through `1p`, the property is gone: any process running as that uid could read the passphrase, unlock the key itself, and hold a standing credential with no expiry the owner controls.

`sa` and `secret` don't have this exposure to protect, because their plaintext already lands in a uid-readable file the moment they're unlocked. Storing their source secret in 1Password adds no new hole. That is the entire reason those two gate kinds may be 1Password-backed and `agent` may not: it's not a stylistic choice, it's what keeps one gate hard and the other two soft.

## What the allowlists are, and are not

`bin/1p` and the gate scripts allowlist specific `op` verbs and specific commands. This is policy, not sandboxing. It shapes what a well-behaved agent does through these tools; it does not stop a differently-behaved one.

An agent with ordinary shell access can call `op` or `ssh` directly, with any key or token its uid can already read, bypassing the allowlist entirely. The allowlist only constrains callers that go through it; it grants nothing and revokes nothing at the OS level.

Two consequences follow. First, the gates limit what an *unlocked state* grants and put a clock on it; they don't add a permission an agent didn't already have from its uid. Second, if you're deploying this for an agent you don't fully trust, treat agent-gate as one layer, not the whole answer, and pair it with OS-level isolation: a restricted user account, a container, or an interactive-only sudo path.

## What lands in tmpfs, and when it's scrubbed

`sa` and `secret` write their decrypted plaintext under `$GATE_RT_BASE` (memory-backed storage, by default the user's `XDG_RUNTIME_DIR`), alongside an expiry timestamp. Nothing is written to disk — **but the no-disk / no-reboot-survival claim holds only when `GATE_RT_BASE` actually points at memory-backed storage.** Both writers check this after every write (`stat -f -c %T`) and warns to stderr when the mountpoint is neither `tmpfs` nor `ramfs`; if you've pointed `GATE_RT_BASE` at a real disk path, the token is plaintext on that disk until locked, reboot or not.

Each unlock schedules a timer (`systemd-run --user`) that runs `lock` for that gate when the grant expires, and every read of a `secret` gate's remaining time re-checks the expiry itself, so an unenforced timer isn't the only thing standing between an agent and a stale credential. Locking early, or letting the timer fire, deletes the token file with `shred -u` (falling back to a plain `rm` if `shred` isn't available) and removes the expiry file.

**When `systemd-run` is unavailable** (no systemd user session — some containers, some minimal servers), the autolock timer can't be scheduled (the unlock prints a note saying so) and nothing scrubs the plaintext when the grant's `expiry` timestamp passes. The only enforcement left is that every consumer must re-check `expiry` itself before trusting the token — which `1p`, `unlock status`, and `secret_remaining` all do — so a stale-but-unexpired-by-clock token is never *served*, but it also isn't *deleted*. On a non-systemd host, run `lock` (or `lock <gate>`) by hand when you're done; don't rely on the timer.

## The automation passphrase hook: `GATE_PASSPHRASE`

Every passphrase prompt in agent-gate (the `secret` blob passphrase, the `1p` gate passphrase) first checks the environment variable `GATE_PASSPHRASE` (alias `GATE_1P_PASSPHRASE`, kept for compatibility — set either and both are honored) before falling back to an interactive `read`. This exists so tests and scripts can drive an unlock non-interactively.

**Never set `GATE_PASSPHRASE` in the config file, or in any shell environment a long-lived or automated process inherits, on a real machine.** Doing so defeats the entire point of the passphrase step described above: it turns the gate back into a standing credential with no owner-controlled expiry, available to anything running as your uid. It belongs in a test harness's process environment and nowhere else.

## opgate: a hard boundary for 1Password and SSH

opgate (in [`broker/`](../broker/)) moves the 1Password service-account tokens and the SSH private keys out of the owner's Unix account. A daemon running as its own user, `opgate`, holds them. Agents ask it over a Unix socket for one secret value, one SSH signature, or one allowed 1Password operation. The owner approves with a passkey on a web page that opgate serves from its own tailnet address. opgate writes every decision to an audit log the owner's user can read but not change.

### What it protects against

The threat is an agent running as the owner's user. Every gate above leaves its secret, or the file and prompt that unlock it, inside that account. opgate does not: no file the owner's user can read holds a token or a key, and nothing that user can modify sits between the owner's passkey and the decision. An agent can use only what the owner approved, for as long as the owner chose, and only through opgate's verbs.

### The sudo prerequisite

opgate is a hard boundary only if the owner's account has no passwordless sudo. With passwordless sudo, any agent can become root, read opgate's memory and state, and replace its binary. Until the owner removes passwordless sudo, opgate has the right structure but stops only agents that won't use sudo.

### Known exceptions: the owner's forwarded agents

opgate does not mediate credentials the owner forwards into the host from another machine. Examples are a proxy to the 1Password app on the owner's Mac, and a forwarded SSH agent such as the 1Password SSH agent. While the forwarded connection is open, any process running as the owner can use them. Set each forwarded key to ask for approval on every use. Make sure the approval passkey can't be read through such a proxy: keep it in a store the proxy can't reach.

### The project gate trusts the caller's claim

A project is identified by the root path the client sends. That path is a label, not an identity. Every agent runs as the same user, so any agent can open any project's manifest and claim to be that project. Per-project approvals and an item's `projects` list prevent mistakes. They don't stop an agent that lies about its project.

The same holds for unlocks. While open access, the daily arm, or a sensitive item is unlocked, any agent on the host can use it until it expires or the owner locks it. Approve and unlock only what you would let every agent on the host use for that time.

### require_prf does not rotate the data key

Turning on `require_prf` removes `machine.key`, so from then on only a passkey's PRF output can unwrap the data key that encrypts the sealed secrets. It does not replace that data key. A backup of `/var/lib/opgate/sealed/` taken before the change still holds `machine.key` and `wraps/machine.bin`, and those still unwrap the data key and every sealed value.

When you turn on `require_prf`, destroy every backup of `/var/lib/opgate` taken before the change. If you can't account for every copy, treat the sealed secrets as exposed: revoke and reissue the service-account tokens in 1Password and enrol the new ones with `opgate-admin enroll-token`, and replace the SSH keys with `opgate-admin ssh-new`.

### How `1p` changes when opgate runs

When `/run/opgate/opgate.sock` exists, `1p read`, `inject`, `whoami`, `item`, `document` and `environment` run the `opgate` client with the same arguments. `1p unlock`, `1p enroll` and `1p internal-token` refuse and say where to go instead, and `unlock 1p` and `lock 1p` print where to unlock and lock. When opgate stops, systemd removes `/run/opgate`, and `1p` uses the old gate again. That fallback still has the soft boundary described above: an unlocked `1p` profile puts its token where agents can read it. After opgate has proven itself, delete the old `1p` profiles and rotate the tokens they held.
