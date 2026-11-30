#!/bin/bash -p
# install.sh: one-time, root-only setup for opgate. Read it before running it.
#
#   install.sh --owner <user> [--dry-run]
#
# Prints every change it would make, then asks once for "yes" on the terminal.
# Checks existing setup before applying changes. Prints bootstrap instructions
# for the Go toolchain and opgate-admin at the end.
#
# Run it from a root-owned copy of the reviewed commit (see README.md): it
# refuses to run from a directory that anyone but root can write to, because
# that is where it copies opgate-admin from.
set -euo pipefail
TEST_PATH="$PATH"
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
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
case "$OWNER" in root|opgate|opgate-build|deploy) deny "owner cannot be $OWNER";; esac

# Test mode (OPGATE_TEST=1): every path is prefixed with OPGATE_ROOT, user and
# group changes and chown are printed instead of run, and the caller's PATH
# supplies stubs for builder tools, systemctl and visudo. It never runs as root.
R="" TEST=0
if [[ "${OPGATE_TEST:-}" == 1 ]]; then
    TEST=1
    [[ $EUID -ne 0 ]] || deny "test mode never runs as root"
    export PATH="$TEST_PATH"
    R="${OPGATE_ROOT:-}"
    [[ "$R" == /* ]] || deny "test mode needs an absolute OPGATE_ROOT"
else
    [[ $EUID -eq 0 ]] || deny "must run as root"
    /usr/bin/getent passwd "$OWNER" >/dev/null || deny "no such user: $OWNER"
fi

entry="${BASH_SOURCE[0]}"
[[ "$entry" == /* ]] || entry="$(pwd -P)/$entry"
[[ "$entry" != */../* && "$entry" != *$'\n'* ]] || deny "run from a trusted path without '..' or newlines"
entry="$(/usr/bin/realpath -ms -- "$entry")"
SRC="${entry%/*}"
EXAMPLES="${SRC%/*}/examples"
common="$SRC/opgate-deploy-common"
# Check the loader before sourcing it. namei exposes every component, including
# any symlinks, without following them.
if [[ $TEST -eq 0 ]]; then
    [[ "$common" != *$'\n'* ]] || deny "invalid deployment helper path"
    /usr/bin/namei -ln -- "$common" | /usr/bin/awk '
        NR == 1 { next }
        $2 != "root" || substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w" { exit 1 }
        NR > 2 && previous != "d" { exit 1 }
        { previous = substr($1, 1, 1) }
        END { if (previous != "-") exit 1 }
    ' || deny "unsafe deployment helper path: $common"
fi
# shellcheck source=broker/deploy/opgate-deploy-common
source "$common"
for f in "$entry" "$common" "$SRC/opgate.service" "$SRC/opgate-admin.socket" "$SRC/opgate-admin" \
         "$SRC/sudoers.d-opgate" "$SRC/opgate-vault-pass" "$EXAMPLES/opgate.toml" "$EXAMPLES/items.toml"; do
    trusted_path "$f" file
done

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
    if [[ $TEST -eq 1 ]]; then printf '    test mode, not run: %s\n' "$*"; else helper "$@"; fi
}
own() { # user:group path
    [[ $TEST -eq 1 ]] || /usr/bin/chown -h -- "$1" "$2"
}

sha() { local s; s="$(/usr/bin/sha256sum <"$1")"; printf '%.16s' "$s"; }

verify_restricted_account() { # name uid gid
    local name="$1" uid="$2" gid="$3" limits min max group shadow password
    local account
    trusted_path "$R/etc/login.defs" file optional
    limits="$(/usr/bin/awk '
        BEGIN { uid_min = 1000; sys_min = 101 }
        $1 == "UID_MIN" { uid_min = $2 }
        $1 == "SYS_UID_MIN" { sys_min = $2 }
        $1 == "SYS_UID_MAX" { sys_max = $2 }
        END { print sys_min, (sys_max == "" ? uid_min - 1 : sys_max) }
    ' "$R/etc/login.defs" 2>/dev/null)" || {
        [[ ! -e "$R/etc/login.defs" ]] || deny "cannot read login.defs"
        limits="101 999"
    }
    read -r min max <<<"$limits"
    [[ "$uid" =~ ^[1-9][0-9]*$ && "$gid" =~ ^[1-9][0-9]*$ &&
       "$min" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ ]] || deny "invalid $name UID/GID or system UID range"
    (( uid >= 10#$min && uid <= 10#$max )) || deny "$name must have a system UID"
    account="$(helper /usr/bin/getent passwd "$uid")" || deny "cannot resolve $name UID"
    [[ "${account%%:*}" == "$name" ]] || deny "$name UID belongs to another account"
    helper /usr/bin/getent passwd | /usr/bin/awk -F: -v uid="$uid" -v name="$name" '
        $3 == uid { found++; if ($1 != name) exit 1 }
        END { if (found != 1) exit 1 }
    ' || deny "$name must have a unique UID"
    group="$(helper /usr/bin/getent group "$gid")" || deny "cannot resolve $name primary group"
    [[ "${group%%:*}" == "$name" && "$(helper /usr/bin/id -G "$name")" == "$gid" ]] \
        || deny "$name must belong only to its own primary group"
    shadow="$(helper /usr/bin/getent shadow "$name")" || deny "cannot verify $name password state"
    IFS=: read -r account password _ <<<"$shadow"
    [[ "$account" == "$name" && "$password" == '*' ]] || deny "$name password field must be '*'"
    if [[ "$name" == opgate-build ]]; then
        [[ -z "${group##*:}" ]] || deny "opgate-build group must have no supplementary members"
        helper /usr/bin/getent passwd | /usr/bin/awk -F: -v gid="$gid" '
            $4 == gid && $1 != "opgate-build" { exit 1 }
        ' || deny "opgate-build group must be dedicated to the builder"
    fi
}

# Current "mode user group" of a path, or "mode" alone in test mode.
attrs() {
    if [[ $TEST -eq 1 ]]; then /usr/bin/stat -c '%a' -- "$1"; else /usr/bin/stat -c '%a %U %G' -- "$1"; fi
}
want() { # mode user group
    if [[ $TEST -eq 1 ]]; then printf '%s' "${1#0}"; else printf '%s %s %s' "${1#0}" "$2" "$3"; fi
}

# ---- steps ------------------------------------------------------------------
ensure_group() { # group
    helper /usr/bin/getent group "$1" >/dev/null && return 0
    act "create group $1: groupadd --system $1" sys /usr/sbin/groupadd --system "$1"
}

ensure_user() { # user home shell [password-field]
    local u="$1" home="$2" shell="$3"; shift 3
    local entry passwd uid gid cur cur_home
    if entry="$(helper /usr/bin/getent passwd "$u")"; then
        IFS=: read -r _ passwd uid gid _ cur_home cur <<<"$entry"
        [[ "$cur_home" == "$home" ]] || deny "existing user $u has home $cur_home, expected $home"
        if [[ "$shell" == nologin ]]; then
            case "$cur" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
                *) deny "existing user $u has login shell $cur";; esac
            else
                [[ "$cur" == "$shell" ]] || deny "existing user $u has shell $cur, expected $shell"
        fi
        if [[ "$u" == deploy || "$u" == opgate-build ]]; then
            [[ "$passwd" == x ]] || deny "$u must use a shadow password field"
            verify_restricted_account "$u" "$uid" "$gid"
        fi
        return 0
    fi
    [[ "$shell" == nologin ]] && shell=/usr/sbin/nologin
    local args=(--system --user-group --home-dir "$home" --no-create-home --shell "$shell")
    # "*" is "no password" without the "!" lock some sshd builds refuse key logins for.
    [[ $# -eq 0 ]] || args+=(--password "$1")
    act "create system user $u: useradd ${args[*]} $u" sys /usr/sbin/useradd "${args[@]}" "$u"
}

ensure_member() { # user group
    if helper /usr/bin/getent passwd "$1" >/dev/null && helper /usr/bin/id -nG "$1" | /usr/bin/tr ' ' '\n' | /usr/bin/grep -qxF "$2"; then return 0; fi
    act "add $1 to $2: usermod -aG $2 $1" sys /usr/sbin/usermod -aG "$2" "$1"
}

do_dir() { # path mode user group
    /usr/bin/mkdir -p -- "$1"
    /usr/bin/chmod "$2" "$1"
    own "$3:$4" "$1"
}
ensure_dir() { # path mode user group
    local p="$R$1" uid=0
    if [[ "$3" == opgate && $TEST -eq 0 ]] && helper /usr/bin/getent passwd opgate >/dev/null; then
        uid="$(helper /usr/bin/id -u opgate)" || deny "cannot resolve opgate UID"
    fi
    trusted_path "$p" dir optional "$uid"
    if [[ -d "$p" ]]; then
        [[ "$(attrs "$p")" == "$(want "$2" "$3" "$4")" ]] && return 0
        act "fix $1: mode $2, owner $3:$4 (now $(attrs "$p"))" do_dir "$p" "$2" "$3" "$4"
        return 0
    fi
    act "create directory $1 ($2 $3:$4)" do_dir "$p" "$2" "$3" "$4"
}

# Shared system directories: created if missing, otherwise left as the distro set them.
ensure_parent() { # path
    trusted_path "$R$1" dir optional
    [[ -d "$R$1" ]] && return 0
    act "create directory $1 (0755 root:root)" do_dir "$R$1" 0755 root root
}

# Use an exclusive temp file beside the destination, and rename exactly over it.
# The dot prefix keeps the temporary sudoers file outside sudo's include set.
do_file() ( # src dst mode user group [sudoers|unit]
    local tmp
    trusted_path "${2%/*}" dir
    trusted_path "$2" file optional
    tmp="$(/usr/bin/mktemp -- "${2%/*}/.opgate-install.XXXXXXXX")"
    trap '/usr/bin/rm -f -- "$tmp"' EXIT
    /usr/bin/cp -- "$1" "$tmp"
    /usr/bin/chmod "$3" "$tmp"
    own "$4:$5" "$tmp"
    case "${6:-}" in
        sudoers) helper /usr/sbin/visudo -cf "$tmp" >/dev/null || die "visudo rejected $1";;
        unit)
            # Persist before replacing either unit. A failed reload leaves the
            # marker for the next run, even if the on-disk units now match.
            mark_systemd_reload
            ;;
    esac
    /usr/bin/mv -T -- "$tmp" "$2"
)
ensure_file() { # src dst mode user group [sudoers|unit]
    local p="$R$2"
    trusted_path "$p" file optional
    if [[ -f "$p" ]] && /usr/bin/cmp -s -- "$1" "$p" && [[ "$(attrs "$p")" == "$(want "$3" "$4" "$5")" ]]; then
        return 0
    fi
    local suffix=""
    if [[ "${6:-}" == sudoers ]]; then suffix="; checked with visudo -cf first"; fi
    act "install or update $2 from $1 (sha256 $(sha "$1")…, $3 $4:$5$suffix)" do_file "$1" "$p" "$3" "$4" "$5" "${6:-}"
}
ensure_config_file() { # src dst
    local p="$R$2"
    check_config_file "$p" optional
    [[ -e "$p" ]] && return 0
    act "install example $2 from $1 (0644 root:root)" do_file "$1" "$p" 0644 root root
}

ensure_symlink() { # link target
    local p="$R$1"
    trusted_path "$p" link optional
    if [[ -L "$p" ]]; then
        [[ "$(/usr/bin/readlink -- "$p")" == "$2" ]] || deny "$p must point to $2"
        return 0
    fi
    act "create symlink $1 -> $2" /usr/bin/ln -sT -- "$2" "$p"
}

AUTH_OPTIONS='restrict,command="/usr/local/sbin/opgate-admin --ssh"'
AUTH_KEYS_EXAMPLE="# One admin key per line. Each key must use these exact restrictions:
# $AUTH_OPTIONS ssh-ed25519 AAAA… admin-key"
do_auth_keys() ( # path
    local tmp
    trusted_path "${1%/*}" dir
    tmp="$(/usr/bin/mktemp -- "${1%/*}/.opgate-keys.XXXXXXXX")"
    trap '/usr/bin/rm -f -- "$tmp"' EXIT
    printf '%s\n' "$AUTH_KEYS_EXAMPLE" >"$tmp"
    /usr/bin/chmod 0640 "$tmp"
    own root:deploy "$tmp"
    /usr/bin/mv -T -- "$tmp" "$1"
)
ensure_auth_keys() {
    local p="$R/var/lib/opgate-deploy/.ssh/authorized_keys" line
    local key='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)[[:blank:]]+[A-Za-z0-9+/]+={0,2}([[:blank:]].*)?$'
    trusted_path "$p" file optional
    if [[ -f "$p" ]]; then
        [[ "$(attrs "$p")" == "$(want 0640 root deploy)" ]] || deny "$p must be root:deploy 0640"
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^[[:blank:]]*(#|$) ]] && continue
            [[ "$line" == "$AUTH_OPTIONS "* && "${line#"$AUTH_OPTIONS "}" =~ $key ]] \
                || deny "$p contains a key without the exact deploy restrictions"
        done <"$p"
        return 0
    fi
    act "create /var/lib/opgate-deploy/.ssh/authorized_keys (0640 root:deploy, example line commented out)" do_auth_keys "$p"
}

RELOAD_MARKER="$R/var/lib/opgate-build/.systemd-reload"
CUTOVER_MARKER="$RELOAD_MARKER/cutover"
CUTOVER=0
service_active() { helper /usr/bin/systemctl is-active --quiet opgate.service; }
mark_systemd_reload() {
    trusted_path "$CUTOVER_MARKER" dir optional
    if [[ "$CUTOVER" == 1 ]]; then
        /usr/bin/mkdir -p -- "$CUTOVER_MARKER"
    else
        if service_active; then deny "opgate.service became active; rerun to confirm the cutover"; fi
        /usr/bin/mkdir -p -- "$RELOAD_MARKER"
    fi
}

wait_for_cutover() (
    local opgate="$R/usr/local/libexec/opgate/opgate"
    trusted_path "$opgate" file
    if [[ $TEST -eq 0 ]]; then
        trusted_path /run/opgate-admin/admin.sock socket
        check_mode /run/opgate-admin 700
        check_mode /run/opgate-admin/admin.sock 600
    fi
    # One timeout covers retries and a status call that hangs.
    # The child Bash expands its own positional argument.
    # shellcheck disable=SC2016
    helper /usr/bin/timeout --signal=KILL 30s /bin/bash -p -c '
        until "$1" admin status; do /usr/bin/sleep 1; done
    ' bash "$opgate" </dev/null >/dev/null 2>&1
)

do_systemd() {
    if [[ "$CUTOVER" == 1 || -d "$RELOAD_MARKER" ]]; then mark_systemd_reload; fi
    helper /usr/bin/systemctl daemon-reload
    helper /usr/bin/systemctl enable opgate.service opgate-admin.socket
    if [[ "$CUTOVER" == 1 ]]; then
        if ! helper /usr/bin/systemctl stop opgate.service ||
           ! helper /usr/bin/systemctl start opgate-admin.socket ||
           ! helper /usr/bin/systemctl start opgate.service ||
           ! wait_for_cutover; then
            die "opgate may be down; rerun install.sh to resume"
        fi
        /usr/bin/rmdir -- "$CUTOVER_MARKER"
    fi
    if [[ -d "$RELOAD_MARKER" ]]; then /usr/bin/rmdir -- "$RELOAD_MARKER"; fi
}

preflight_builder() {
    # Only this trusted no-op needs the host's dynamic loader and libraries.
    build_as_user -- --unshare-all --clearenv --tmpfs / --ro-bind /usr/bin/true /usr/bin/true \
        --ro-bind /usr/lib /lib --ro-bind-try /usr/lib64 /lib64 -- /usr/bin/true </dev/null \
        || die "bubblewrap preflight failed as opgate-build; unprivileged user namespaces must be enabled"
}

steps() {
    check_builder_tools
    ensure_user opgate-build /nonexistent nologin '*'
    if [[ "$MODE" == apply ]] || helper /usr/bin/getent passwd opgate-build >/dev/null; then
        preflight_builder
    fi

    ensure_group opgate-clients
    ensure_user opgate /var/lib/opgate nologin
    ensure_user deploy /var/lib/opgate-deploy /bin/sh '*'
    ensure_member opgate opgate-clients
    ensure_member "$OWNER" opgate-clients

    ensure_dir /var/lib/opgate            0700 opgate opgate
    # 2750: the daemon sets the setgid bit so new log files get the group.
    ensure_dir /var/log/opgate            2750 opgate opgate-clients
    ensure_dir /etc/opgate                0755 root root
    ensure_dir /usr/local/libexec/opgate  0755 root root
    ensure_parent /usr/local/sbin
    ensure_parent /usr/local/bin
    ensure_parent /etc/systemd/system
    ensure_parent /etc/sudoers.d
    ensure_dir /var/lib/opgate-build      0710 root opgate-build
    ensure_dir /var/lib/opgate-deploy      0750 root deploy
    ensure_dir /var/lib/opgate-deploy/.ssh 0750 root deploy
    ensure_auth_keys

    ACTED=0
    ensure_file "$SRC/opgate.service" /etc/systemd/system/opgate.service 0644 root root unit
    ensure_file "$SRC/opgate-admin.socket" /etc/systemd/system/opgate-admin.socket 0644 root root unit
    local units_changed="$ACTED"
    ensure_file "$common"               /usr/local/libexec/opgate/opgate-deploy-common 0644 root root
    ensure_file "$SRC/opgate-admin"      /usr/local/sbin/opgate-admin     0755 root root
    ensure_file "$SRC/opgate-vault-pass" /usr/local/bin/opgate-vault-pass 0755 root root
    ensure_file "$SRC/sudoers.d-opgate"  /etc/sudoers.d/opgate           0440 root root sudoers
    trusted_path "$R/usr/local/libexec/opgate/opgate" file optional
    ensure_symlink /usr/local/bin/opgate /usr/local/libexec/opgate/opgate
    ensure_config_file "$EXAMPLES/opgate.toml" /etc/opgate/opgate.toml
    # The seed enables only items that can start with an empty vault inventory.
    ensure_config_file "$EXAMPLES/items.toml"  /etc/opgate/items.toml

    trusted_path "$R/etc/systemd/system/multi-user.target.wants/opgate.service" link optional
    trusted_path "$R/etc/systemd/system/sockets.target.wants/opgate-admin.socket" link optional
    trusted_path "$CUTOVER_MARKER" dir optional
    if [[ "$MODE" == plan && -d "$CUTOVER_MARKER" ]]; then
        CUTOVER=1
    elif [[ "$MODE" == plan ]] && [[ "$units_changed" == 1 || -d "$RELOAD_MARKER" ]] && service_active; then
        CUTOVER=1
    fi
    if [[ "$CUTOVER" == 1 || "$units_changed" == 1 || -d "$RELOAD_MARKER" ]] ||
       ! helper /usr/bin/systemctl is-enabled --quiet opgate.service ||
       ! helper /usr/bin/systemctl is-enabled --quiet opgate-admin.socket; then
        local systemd_plan="reload systemd and enable opgate.service and opgate-admin.socket"
        if [[ "$CUTOVER" == 1 ]]; then
            systemd_plan+="; stop opgate.service, start opgate-admin.socket, then start opgate.service and wait up to 30 s for admin status"
        fi
        act "$systemd_plan" do_systemd
    fi
}

# In apply mode, act() runs instead of recording, and every check is made again.
steps

next_steps() {
    /usr/bin/cat <<'EOF'

Next steps:
  1. Install the pinned Go toolchain and populate its module cache as described in README.md.
  2. Set build_source in /etc/opgate/opgate.toml to the public HTTPS repository URL.
     Push the commit to that repository before installing it.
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
