---
name: opgate
description: Get 1Password secrets and SSH signatures through the opgate broker. Use when a task needs an op:// secret, runs `1p` or `opgate`, or an opgate command exits with a failure word such as not_approved, locked or no_reason.
---

# Using opgate

opgate holds the 1Password service-account tokens and SSH keys for this host. You never get a token or a key. You ask opgate for one secret value, one SSH signature, or one allowed 1Password operation, and it answers only within what the owner approved on the opgate page.

`1p read|inject|whoami|item|document` still works: when opgate runs, `1p` passes the command to `opgate` unchanged. `1p -p <profile>` becomes `--account <profile>`.

## Commands

| Command | Does |
|---|---|
| `opgate read <ref>` | Prints one secret value on stdout. |
| `opgate inject [-i template] [-o file]` | Replaces each `{{ op://... }}` in the template. `-o` writes a new mode-0600 file. |
| `opgate run [--env-file f]... -- <cmd> [args]` | Runs the command with each `NAME=op://...` line from the env files set to its value. Other lines pass through as written. |
| `opgate check` | Prints `available` if every ref in this project's manifest can be served now. |
| `opgate ref-id <ref>` | Prints the ID-only form of a ref. Needs open access. |
| `opgate item get\|list\|create\|edit\|delete ...`, `opgate document get\|create\|edit\|delete ...` | 1Password item and document commands. Open access only. Put `--vault <vault>` after the subcommand. Writes also take `--set shared` or `--set project`. |
| `opgate whoami`, `opgate status` | Shows the service account, or what is unlocked and for how long. |
| `opgate lock [what]` | Locks now. Locking never needs approval. |

Flags go right after the verb, before any positional argument: `opgate read --wait 3m <ref>`, `opgate item --account <name> get ...`.

- `--wait <duration>` holds the request open until the owner approves or denies it, up to the server's cap (default 10m).
- `--once` asks for a one-time approval of this single request. It always waits; you don't need `--wait` with it.
- `--account <name>` picks the 1Password account when a vault name exists in more than one.

SSH: when the owner has unlocked an SSH key group, connect with `ssh -o IdentityAgent=/run/opgate/ssh-<group>.sock user@host`. The key stays in opgate; it signs each login.

## Give a reason

Set `OPGATE_REASON` on every request that reads a secret in a project or reads a sensitive item. Without it, opgate refuses with `no_reason`. The owner reads the reason before approving, so say what the secret is for in one line, at most 300 characters:

```bash
OPGATE_REASON="deploy staging API: needs the database password" opgate read op://<vaultid>/<itemid>/password
```

## Use ID-only refs

Write refs as `op://<vaultid>/<itemid>/<fieldid>`, with 1Password IDs (26 lowercase letters and digits). The field can also be a built-in name: `password`, `credential`, `username`, `notesPlain`, `private key` or `public key`. An approval binds to the resolved account, vault, item and field, and an ID cannot be redirected by renaming an item. Projects and sensitive items refuse names with `name_ref`.

To turn a name ref into an ID ref while open access is on, run `opgate ref-id 'op://Vault Name/Item Name/field'`. Refs are at most 256 bytes.

## Projects

A project lists the refs it needs in `.agents/vault.json` at its root:

```json
{ "secrets": ["op://<vaultid>/<itemid>/password"] }
```

opgate finds the nearest manifest above the working directory. The file must be a regular file you own, not a symlink, and not writable by group or others. Run project commands from inside the project. A project may only `read`, `inject`, `run` and `check`, and only refs in its manifest. The project label (the root path) is at most 64 characters.

Each ref is approved once per project, then served while the owner's daily arm is on. A new ref queues for approval the first time you ask for it.

## When to wait

Use `--wait` only when the owner is in this session with you and has said they will approve. In an unattended run, take the refusal, tell the owner what is pending, and carry on with other work. Waiting sends the owner a high-priority notification, and only 3 clients can wait at once.

Use `--once` for a single read of a sensitive secret that the owner has agreed to approve now.

## Failure words

opgate prints one line on stderr, `opgate: <word>: <detail>`, and exits with the word's code. Never retry in a loop: the answer will not change until the owner acts, and repeated requests notify the owner again.

| Word | Exit | Meaning | What you do |
|---|---|---|---|
| `not_approved` | 77 | The request is queued for approval, or a wait ended without one. | Tell the owner a request is pending on the opgate page, and what it is for. Ask again after they say they approved it. |
| `locked` | 69 | What you asked for is not unlocked: no daily arm, no open access, or the item is locked. | Tell the owner what to unlock on the opgate page. |
| `expired` | 75 | The unlock or one-time approval ended while you were using it. | Tell the owner. Ask again only after they renew it. |
| `denied` | 78 | The owner denied the request. | Stop. Ask the owner in chat before you request it again. |
| `no_reason` | 65 | No reason, or one longer than the limit. | Set `OPGATE_REASON` to one short line and run the command once more. |
| `name_ref` | 68 | A project or sensitive ref used a name. | Rewrite the ref with IDs, then run the command once more. |
| `no_manifest` | 66 | The command needs a project and none was found above the working directory. | Run it from inside the project, or ask the owner to add `.agents/vault.json`. |
| `not_found` | 67 | The vault, item or command does not exist, or is outside what you can reach. Also used for `bad_request`: a ref over 256 bytes or a project label over 64 characters. | Check the ref. Don't guess other refs. |
| `ambiguous` | 72 | A vault name exists in more than one account. | Use the vault ID, or pass `--account <name>`. |
| `unsupported` | 64 | Bad arguments, an unknown verb, or something opgate does not allow, such as a write from a project. | Fix the command. Don't work around the refusal with another tool. |
| `unavailable` | 71 | opgate is not running, 1Password could not be reached, or the approval queue is full. | Tell the owner. Don't loop. |
| `internal` | 70 | An opgate bug. | Tell the owner, with the full error line. |

Secret values appear only on stdout, in an `-o` file, or in a `run` child's environment. Keep them out of chat, logs and commits.
