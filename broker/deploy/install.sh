#!/usr/bin/env bash
# install.sh: one-time, root-only setup for opgate. Read it before running it.
#
#   install.sh --owner <user> [--dry-run]
#
# Prints every change it would make, then asks once for "yes" on the terminal.
# Idempotent: what already exists is checked, not recreated, and nothing is
# ever deleted. It does not install Go or the opgate binary; the last lines it
# prints say how to do that with opgate-admin.
#
# Run it from a root-owned copy of the reviewed commit (see README.md): it
# refuses to run from a directory that anyone but root can write to, because
# that is where it copies opgate-admin from.
set -euo pipefail
IFS=$' \t\n'
export LC_ALL=C
umask 022

die()  { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
deny() { printf 'install.sh: refused: %s\n' "$*" >&2; exit 2; }
usage() { deny "usage: install.sh --owner <user> [--dry-run]"; }

OWNER="" DRY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --owner)   [[ $# -ge 2 ]] || usage; OWNER="$2"; shift 2;;
        --dry-run) DRY=1; shift;;
        --yes)     deny "--yes is not supported; confirm on the terminal";;
        *)         usage;;
    esac
done
[[ -n "$OWNER" ]] || usage
[[ "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || deny "owner must be a plain user name"
case "$OWNER" in root|opgate|deploy) deny "owner cannot be $OWNER";; esac

# Test mode (OPGATE_TEST=1): every path is prefixed with OPGATE_ROOT, user and
# group changes and chown are printed instead of run, and the caller's PATH
# supplies stubs for systemctl and visudo. It never runs as root.
R="" TEST=0
if [[ "${OPGATE_TEST:-}" == 1 ]]; then
    TEST=1
    [[ $EUID -ne 0 ]] || deny "test mode never runs as root"
    R="${OPGATE_ROOT:-}"
    [[ "$R" == /* ]] || deny "test mode needs an absolute OPGATE_ROOT"
else
    [[ $EUID -eq 0 ]] || deny "must run as root"
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    getent passwd "$OWNER" >/dev/null || deny "no such user: $OWNER"
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
EXAMPLES="$(cd "$SRC/../examples" 2>/dev/null && pwd -P)" || die "missing $SRC/../examples"
for f in "$SRC/opgate.service" "$SRC/opgate-admin" "$SRC/sudoers.d-opgate" "$SRC/opgate-vault-pass" \
         "$EXAMPLES/opgate.toml" "$EXAMPLES/items.toml"; do
    [[ -f "$f" && ! -L "$f" ]] || die "missing source file $f"
done

# Every directory from / down to the sources, and the sources themselves, must
# be root-owned and writable by root alone.
trusted_path() { # path
    local p="$1" st
    while :; do
        st="$(stat -c '%u %a' -- "$p")"
        [[ "${st%% *}" == 0 ]] || deny "$p is not owned by root; run from a root-owned copy"
        (( (8#${st##* } & 8#022) == 0 )) || deny "$p is writable by non-root; run from a root-owned copy"
        [[ "$p" == / ]] && break
        p="$(dirname -- "$p")"
    done
}
if [[ $TEST -eq 0 ]]; then
    for f in "$SRC/install.sh" "$SRC/opgate.service" "$SRC/opgate-admin" "$SRC/sudoers.d-opgate" \
             "$SRC/opgate-vault-pass" "$EXAMPLES/opgate.toml" "$EXAMPLES/items.toml"; do
        trusted_path "$f"
    done
fi

# ---- primitives -------------------------------------------------------------
MODE=plan
CHANGES=()
ACTED=0

# act <description> <function> [args...]: record in plan mode, run in apply mode.
act() {
    local desc="$1"; shift
    ACTED=1
    if [[ $MODE == plan ]]; then
        CHANGES+=("$desc")
    else
        printf '  %s\n' "$desc"
        "$@"
    fi
}

# User and group changes run only for real; test mode prints them.
sys() {
    if [[ $TEST -eq 1 ]]; then printf '    test mode, not run: %s\n' "$*"; else "$@"; fi
}
own() { # user:group path
    [[ $TEST -eq 1 ]] || chown -h -- "$1" "$2"
}

sha() { local s; s="$(sha256sum <"$1")"; printf '%.16s' "$s"; }

user_field() { # user field-number
    local line; line="$(getent passwd "$1" || true)"
    [[ -n "$line" ]] || return 1
    printf '%s' "$(cut -d: -f"$2" <<<"$line")"
}

# Current "mode user group" of a path, or "mode" alone in test mode.
attrs() {
    if [[ $TEST -eq 1 ]]; then stat -c '%a' -- "$1"; else stat -c '%a %U %G' -- "$1"; fi
}
want() { # mode user group
    if [[ $TEST -eq 1 ]]; then printf '%s' "${1#0}"; else printf '%s %s %s' "${1#0}" "$2" "$3"; fi
}

# ---- steps ------------------------------------------------------------------
ensure_group() { # group
    getent group "$1" >/dev/null && return 0
    act "create group $1: groupadd --system $1" sys groupadd --system "$1"
}

ensure_user() { # user home shell [password-field]
    local u="$1" home="$2" shell="$3"; shift 3
    if getent passwd "$u" >/dev/null; then
        [[ "$(user_field "$u" 6)" == "$home" ]] || die "existing user $u has home $(user_field "$u" 6), expected $home"
        local cur; cur="$(user_field "$u" 7)"
        if [[ "$shell" == nologin ]]; then
            case "$cur" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
                *) die "existing user $u has login shell $cur";; esac
        else
            [[ "$cur" == "$shell" ]] || die "existing user $u has shell $cur, expected $shell"
        fi
        return 0
    fi
    [[ "$shell" == nologin ]] && shell=/usr/sbin/nologin
    local args=(--system --user-group --home-dir "$home" --no-create-home --shell "$shell")
    # "*" is "no password" without the "!" lock some sshd builds refuse key logins for.
    [[ $# -eq 0 ]] || args+=(--password "$1")
    act "create system user $u: useradd ${args[*]} $u" sys useradd "${args[@]}" "$u"
}

ensure_member() { # user group
    if getent passwd "$1" >/dev/null && id -nG "$1" | tr ' ' '\n' | grep -qxF "$2"; then return 0; fi
    act "add $1 to $2: usermod -aG $2 $1" sys usermod -aG "$2" "$1"
}

do_dir() { # path mode user group
    mkdir -p -- "$1"
    chmod "$2" "$1"
    own "$3:$4" "$1"
}
ensure_dir() { # path mode user group
    local p="$R$1"
    if [[ -L "$p" || ( -e "$p" && ! -d "$p" ) ]]; then die "$p exists and is not a directory"; fi
    if [[ -d "$p" ]]; then
        [[ "$(attrs "$p")" == "$(want "$2" "$3" "$4")" ]] && return 0
        act "fix $1: mode $2, owner $3:$4 (now $(attrs "$p"))" do_dir "$p" "$2" "$3" "$4"
        return 0
    fi
    act "create directory $1 ($2 $3:$4)" do_dir "$p" "$2" "$3" "$4"
}

# Shared system directories: created if missing, otherwise left as the distro set them.
ensure_parent() { # path
    [[ -d "$R$1" && ! -L "$R$1" ]] && return 0
    [[ ! -e "$R$1" && ! -L "$R$1" ]] || die "$R$1 exists and is not a directory"
    act "create directory $1 (0755 root:root)" do_dir "$R$1" 0755 root root
}

# Copy next to the target, set mode and owner, then rename over it.
do_file() { # src dst mode user group
    local tmp; tmp="$(dirname -- "$2")/.$(basename -- "$2").install-tmp"
    cp -- "$1" "$tmp"
    chmod "$3" "$tmp"
    own "$4:$5" "$tmp"
    mv -f -- "$tmp" "$2"
}
ensure_file() { # src dst mode user group
    local p="$R$2"
    [[ ! -L "$p" ]] || die "$p is a symlink"
    if [[ -f "$p" ]]; then
        cmp -s -- "$1" "$p" && [[ "$(attrs "$p")" == "$(want "$3" "$4" "$5")" ]] && return 0
        act "replace $2 from $1 (differs; sha256 $(sha "$1")…, $3 $4:$5)" do_file "$1" "$p" "$3" "$4" "$5"
        return 0
    fi
    act "install $2 from $1 (sha256 $(sha "$1")…, $3 $4:$5)" do_file "$1" "$p" "$3" "$4" "$5"
}
ensure_file_if_absent() { # src dst mode user group
    [[ -e "$R$2" || -L "$R$2" ]] && return 0
    act "install example $2 from $1 ($3 $4:$5; not replaced on later runs)" do_file "$1" "$R$2" "$3" "$4" "$5"
}

do_sudoers() { # src dst
    local tmp; tmp="$(dirname -- "$2")/.opgate.install-tmp"   # sudo ignores names with a dot
    cp -- "$1" "$tmp"
    chmod 0440 "$tmp"
    own root:root "$tmp"
    visudo -cf "$tmp" >/dev/null || { rm -f -- "$tmp"; die "visudo rejected $1"; }
    mv -f -- "$tmp" "$2"
}
ensure_sudoers() {
    local p="$R/etc/sudoers.d/opgate"
    [[ ! -L "$p" ]] || die "$p is a symlink"
    if [[ -f "$p" ]] && cmp -s -- "$SRC/sudoers.d-opgate" "$p" \
       && [[ "$(attrs "$p")" == "$(want 0440 root root)" ]]; then
        return 0
    fi
    act "install /etc/sudoers.d/opgate from $SRC/sudoers.d-opgate (0440 root:root, checked with visudo -cf first)" \
        do_sudoers "$SRC/sudoers.d-opgate" "$p"
}

ensure_symlink() { # link target
    local p="$R$1"
    if [[ -L "$p" ]]; then
        [[ "$(readlink -- "$p")" == "$2" ]] || die "$p points to $(readlink -- "$p"), expected $2"
        return 0
    fi
    [[ ! -e "$p" ]] || die "$p exists and is not a symlink"
    act "create symlink $1 -> $2" ln -s -- "$2" "$p"
}

AUTH_KEYS_EXAMPLE='# One admin key per line. The forced command is the only thing deploy can run:
# restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA… admin-key'
do_auth_keys() { # path
    printf '%s\n' "$AUTH_KEYS_EXAMPLE" >"$1.install-tmp"
    chmod 0640 "$1.install-tmp"
    own root:deploy "$1.install-tmp"
    mv -f -- "$1.install-tmp" "$1"
}
ensure_auth_keys() {
    local p="$R/var/lib/opgate-deploy/.ssh/authorized_keys"
    [[ -e "$p" || -L "$p" ]] && return 0
    act "create /var/lib/opgate-deploy/.ssh/authorized_keys (0640 root:deploy, example line commented out)" do_auth_keys "$p"
}

do_systemd() { systemctl daemon-reload; systemctl enable opgate.service; }

steps() {
    UNIT_CHANGED=0
    ensure_group opgate-clients
    ensure_user opgate /var/lib/opgate nologin
    ensure_user deploy /var/lib/opgate-deploy /bin/sh '*'
    ensure_member opgate opgate-clients
    ensure_member "$OWNER" opgate-clients

    ensure_dir /var/lib/opgate            0700 opgate opgate
    ensure_dir /var/log/opgate            0750 opgate opgate-clients
    ensure_dir /etc/opgate                0755 root root
    ensure_dir /usr/local/libexec/opgate  0755 root root
    ensure_parent /usr/local/sbin
    ensure_parent /usr/local/bin
    ensure_parent /etc/systemd/system
    ensure_parent /etc/sudoers.d
    ensure_dir /var/lib/opgate-build      0700 root root
    # deploy's home and keys belong to root, so deploy cannot change its own forced command.
    ensure_dir /var/lib/opgate-deploy      0750 root deploy
    ensure_dir /var/lib/opgate-deploy/.ssh 0750 root deploy
    ensure_auth_keys

    ACTED=0
    ensure_file "$SRC/opgate.service" /etc/systemd/system/opgate.service 0644 root root
    UNIT_CHANGED=$ACTED
    ensure_file "$SRC/opgate-admin"      /usr/local/sbin/opgate-admin     0755 root root
    ensure_file "$SRC/opgate-vault-pass" /usr/local/bin/opgate-vault-pass 0755 root root
    ensure_sudoers
    ensure_symlink /usr/local/bin/opgate /usr/local/libexec/opgate/opgate
    ensure_file_if_absent "$EXAMPLES/opgate.toml" /etc/opgate/opgate.toml 0644 root root
    ensure_file_if_absent "$EXAMPLES/items.toml"  /etc/opgate/items.toml  0644 root root

    if [[ $UNIT_CHANGED -eq 1 ]] || ! systemctl is-enabled --quiet opgate.service; then
        act "systemctl daemon-reload; systemctl enable opgate.service (not started: no binary yet)" do_systemd
    fi
}

# In apply mode, act() runs instead of recording, and every check is made again.
steps

next_steps() {
    cat <<'EOF'

Next steps:
  1. Install a pinned Go toolchain at /usr/local/go (root-owned).
  2. Set build_source in /etc/opgate/opgate.toml (an absolute path or an https URL).
  3. Add the admin public key to /var/lib/opgate-deploy/.ssh/authorized_keys as
     restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA… admin-key
  4. As root on a terminal: opgate-admin install <commit>
EOF
}

if [[ ${#CHANGES[@]} -eq 0 ]]; then
    echo "Nothing to change: opgate's users, directories and files are already in place."
    next_steps
    exit 0
fi

echo "install.sh will make these changes (sources from $SRC):"
printf '  %s\n' "${CHANGES[@]}"
if [[ $DRY -eq 1 ]]; then
    echo "Dry run: nothing changed."
    exit 0
fi

( : </dev/tty ) 2>/dev/null || deny "no terminal to confirm on; run install.sh as root on a terminal"
printf 'Type yes to make these changes: ' >/dev/tty
answer=""
IFS= read -r answer </dev/tty || true
[[ "$answer" == yes ]] || deny "not confirmed; nothing changed"

echo "Applying:"
MODE=apply
CHANGES=()
steps
echo "Done."
next_steps
