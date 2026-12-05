# Changelog

This file records notable changes to agent-gate and opgate. Versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version can change configuration or behaviour, and its entry says what to check before upgrading.

Each release is a signed annotated tag, `vX.Y.Z`, made with opgate's own git tag signing. To check a tag, run `git tag -v vX.Y.Z`. To install a release, pass the commit the tag points to: `git rev-parse vX.Y.Z^{commit}`.

## Unreleased

## 0.1.0 — 2026-12-05

This is the first tagged release. It covers everything built up to this date.

### Remote machines (new)

- A Mac or another machine uses this host's opgate over OpenSSH. Each machine has a system user `opgate-r-<name>` whose only key runs `opgate relay`, and a `[remote.<name>]` entry (`uid`, `label`) in `opgate.toml`. The client sends requests over SSH when `OPGATE_REMOTE=<ssh host alias>` is set. It shares one connection by default (`OPGATE_REMOTE_SHARE`, `OPGATE_REMOTE_PERSIST`).
- Each machine's projects are named `remote:<name>:<path>`. In an item's `projects`, `*` matches local projects only. Open access, pending rows, deny cooldowns and approval-wait slots are kept separate per machine.
- The page has a tab for each machine. The approve and deny bar acts only on the active tab.
- The client builds for macOS (`GOOS=darwin`). There, `serve`, `admin` and `relay` say that they run only on Linux.
- Removing or changing a machine's entry ends its open-access window and withdraws its pending requests.

**Before upgrading:**
- Every `projects` entry in `items.toml` must be `*`, an absolute path or a `remote:` form. Otherwise opgate does not load the items.
- A caller whose UID has no `/etc/passwd` entry is now refused with `caller account unknown`.
- `max_waiters` now applies to each machine separately.

### Git tag signing

- A `git-sign` item signs annotated git tags in the `git` namespace. Each tag needs its own approval on the page, which shows the tag name, the object, the tagger and the first line of the message. Commits and any other data are refused.
- The client acts as `opgate git-sign` when it is called as `opgate-git-sign`, for git's `gpg.ssh.program`.

### Waiting for a decision

- `opgate wait <request-id>...` exits when the owner decides on queued requests, so agents don't need to poll.

### Requests and refs

- Agents ask for an unlock with `opgate request-unlock <name>`, and every queued request prints its own link to the page.
- `item create` and `item edit` take a JSON template on stdin.
- Refs in project manifests and in `items.toml` may name the field. `ref-id` converts name refs to ID refs, and `--keep-field` keeps field names.
- Refs that a project's manifest doesn't list are served under open access.

### The opgate broker

- opgate runs as its own user. It holds the 1Password service-account tokens and SSH keys, sealed with machine and passkey PRF wraps.
- Agents ask over a Unix socket for one secret, one SSH signature or one allowed 1Password operation.
- The owner approves with a passkey on a page served from opgate's tailnet name. The page has a one-step approve bar, a settle wait for requests that arrive late, a deny cooldown, live updates, and optional browser and Pushover notifications.
- The unlocks are the daily arm, open access, sensitive items, budget and per-use items, presets and SSH groups.
- opgate keeps an audit log and a decisions log.
- Root runs `opgate-admin` for installs (built from source in a bubblewrap sandbox), config changes and token enrolment. Each needs a passkey approval. A `deploy` SSH account offers the same operations through a forced command.
- `1p` and `gate-ssh` use opgate whenever it can be reached.

### Passphrase gates

- `unlock` and `lock` work over a gate registry. The gates are `ssh` (a dedicated ssh-agent, used by `gate-ssh`), `1p` (1Password service accounts, with an allowlist of verbs) and `secret` gates (a 1Password ref with an encrypted fallback copy).
- `unlock all` asks for each passphrase one after another.
