#!/usr/bin/env bash
# Tests for broker/deploy: install.sh, opgate-admin, the unit and sudoers files.
# Runs unprivileged: OPGATE_TEST=1 + OPGATE_ROOT=<temp root> make both scripts
# prefix every path and use the builder, Git, systemctl, sudo and visudo stubs on PATH.
# Run: bash tests/opgate_deploy_test.sh
set -euo pipefail
# shellcheck source=tests/harness.sh
. "$(dirname "$0")/harness.sh"
DEPLOY_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY="$DEPLOY_REPO/broker/deploy"
ADMIN="$DEPLOY/opgate-admin"
INSTALL="$DEPLOY/install.sh"
C1="0123456789abcdef0123456789abcdef01234567"
C0="fedcba9876543210fedcba9876543210fedcba98"
TOKEN="0123456789abcdefghijklmnopqrstuvwxyzABCDEFg"

dsetup() {
    setup
    unset SSH_ORIGINAL_COMMAND SUDO_USER OPGATE_ROOT OPGATE_TEST 2>/dev/null
    export OPGATE_TEST=1 OPGATE_ROOT="$TMP/root"
    R="$OPGATE_ROOT"
    mkdir -p "$R"
    L="$XDG_RUNTIME_DIR/stub.log"
    stub sleep 'exit 0'
    stub sudo 'exit 0'
    stub visudo 'exit 0'
    # systemctl: is-active answers from $TMP/active (present = running).
    stub systemctl "case \$1 in
        is-active) [[ -e '$TMP/active' ]];;
        daemon-reload) [[ ! -e '$TMP/reload_fails' ]];;
        stop) rm -f '$TMP/active';;
        start) case \$2 in
            opgate-admin.socket) [[ ! -e '$TMP/socket_fails' ]] && touch '$TMP/listening';;
            opgate.service) [[ -e '$TMP/listening' ]] && touch '$TMP/active';;
        esac;;
        *) exit 0;;
    esac"
    stub timeout "if [[ \${*: -5:2} == 'admin consume' && -e '$TMP/consume_timeout' ]]; then
        if [[ -e '$TMP/polled' ]]; then exit 124; fi
        touch '$TMP/polled'
    fi
    if [[ \$1 == --foreground && -e '$TMP/upload_fast_timeout' ]]; then
        touch '$TMP/upload_reading'
        shift 3
        exec /usr/bin/timeout --foreground 1 \"\$@\"
    fi
    if [[ \$1 == --signal=KILL && \$2 == 30s && -e '$TMP/status_hangs' ]]; then
        shift 2
        exec /usr/bin/timeout --signal=KILL 2s \"\$@\"
    fi
    exec /usr/bin/timeout \"\$@\""
    stub getent 'exit 2'
    stub unshare "[[ \${*:1:4} == '--mount --propagation private --' ]] || exit 91
printf '%s\0' \"\${@:1:4}\" >>'$TMP/argv.unshare'
shift 4
touch '$TMP/private_mount_ns'
exec \"\$@\""
    stub findmnt "[[ \$# == 3 && \$1 == -rn && \$2 == -o && \$3 == TARGET ]] || exit 91
if [[ -e '$TMP/findmnt_fails' ]]; then exit 1; fi
printf '/\n'
if [[ -e '$TMP/mount_targets' ]]; then cat '$TMP/mount_targets'; fi
if [[ -e '$TMP/private_mount_ns' && -e '$TMP/private_mount_targets' ]]; then
    cat '$TMP/private_mount_targets'
fi"
    stub setpriv "printf '%s\0' \"\$@\" >>'$TMP/argv.setpriv'
while [[ \$# -gt 0 && \$1 != -- ]]; do shift; done
[[ \${2:-} == /usr/bin/bwrap ]] || exit 91
shift 2
exec bwrap \"\$@\""
    stub bwrap "[[ ! -e '$TMP/userns_disabled' ]]"
    mkdir -p "$R/usr/bin"
    cp "$TMP/bin/"{unshare,findmnt,setpriv,bwrap} "$R/usr/bin/"
}

# A built tree for opgate-admin: config, build dir, installed binary stub, go stub.
admin_tree() { # [build_source line]
    local bs="${1:-build_source = \"https://example.com/owner/agent-gate\"}"
    mkdir -p "$R/etc/opgate" "$R/var/lib/opgate-build/agent-gate/broker" "$R/usr/local/libexec/opgate" "$R/usr/local/go/bin"
    mkdir -p "$R/etc/systemd/system" "$R/var/lib/opgate-build/modcache"
    cp "$DEPLOY"/opgate{.service,-admin.socket} "$R/etc/systemd/system/"
    chmod 0710 "$R/var/lib/opgate-build"
    chmod 0700 "$R/var/lib/opgate-build/agent-gate"
    printf 'module example.com/owner/agent-gate\n' > "$R/var/lib/opgate-build/agent-gate/broker/go.mod"
    printf 'op_bin = "/usr/bin/op"\n%s\nwait_max = "10m"\n' "$bs" > "$R/etc/opgate/opgate.toml"
    printf 'old = true\n' > "$R/etc/opgate/items.toml"
    # Installed binary stub: answers the admin protocol from files in $TMP.
    cat > "$R/usr/local/libexec/opgate/opgate" <<EOF
#!/usr/bin/env bash
echo "opgate \$*" >> "$L"
[[ \$1 == admin ]] || exit 64
case "\$2" in
  status) if [[ -e "$TMP/status_hangs" ]]; then exec /usr/bin/sleep 30; fi
          if [[ -e "$TMP/status_retry" ]]; then rm "$TMP/status_retry"; exit 1; fi
          echo "daemon ok";;
  request) [[ "\$*" == *--subject-file* ]] && cp "\${@: -5:1}" "$TMP/subject.seen" 2>/dev/null
           if [[ -e "$TMP/hold_request" ]]; then
               stat -Lc '%a' /proc/self/fd/1 >"$TMP/reply_mode"
               if [[ -e "$TMP/early_reply" ]]; then printf '%s %s\n' req-42 "$TOKEN"; fi
               printf '%s\n' "\$\$" >"$TMP/request_pid"
               exec /usr/bin/sleep 30
           fi
           if [[ -e "$TMP/reply" ]]; then cat "$TMP/reply"; else
               printf '%s %s\\n' req-42 "$TOKEN"
           fi;;
  consume|approval-status) [[ \$3 == req-42 && \$4 == --token-file && \$(stat -c '%a' "\$5") == 600 &&
                \$(cat "\$5") == "$TOKEN" ]] || exit 79
           if [[ -e "$TMP/noop_run" ]]; then
               # Another opgate-admin takes and releases the lock, changing nothing.
               cat "$R/var/lib/opgate-build/generation" >"$TMP/noop_generation_before" 2>/dev/null || echo none >"$TMP/noop_generation_before"
               echo 1 >"$TMP/validate_rc"
               printf 'x = 1\n' | bash "$ADMIN" config items >"$TMP/noop_out" 2>&1 || true
               rm -f "$TMP/validate_rc"
               cat "$R/var/lib/opgate-build/generation" >"$TMP/noop_generation" 2>/dev/null || echo none >"$TMP/noop_generation"
           fi
           if [[ -e "$TMP/race_install" ]]; then
               # Another install completes while this one waits for approval.
               printf '99\n' >"$R/var/lib/opgate-build/generation"
               printf 'OTHER-BINARY\n' >"$R/usr/local/libexec/opgate/opgate"
           fi
           if [[ -e "$TMP/probe_lock" ]]; then
               if /usr/bin/flock -n "$R/var/lib/opgate-build" true; then echo free; else echo held; fi >"$TMP/lock_state"
           fi
           if [[ -e "$TMP/hold_consume" ]]; then
               touch "$TMP/consuming"
               exec /usr/bin/sleep 30
           fi
           if [[ -e "$TMP/tamper_snapshot" ]]; then
               printf 'changed after the request\n' >"\${5%/*}/opgate"
           fi
           exit "\$(cat "$TMP/consume_rc" 2>/dev/null || echo 77)";;
  cancel) exit 0;;
  reload) if [[ \$3 == --kind ]]; then
              [[ ! -e "$TMP/reload_refused" ]] || exit 78
              [[ "\$6" != "\$(cat "$TMP/reload_refuse_digest" 2>/dev/null)" ]] || exit 78
              if [[ -e "$TMP/commit_prf_lost_reply" ]]; then
                  if [[ -e "$TMP/confirm_prf_retry" && -e "$R/var/lib/opgate/sealed/require-prf" ]]; then
                      [[ -e "$TMP/leave_machine_wrap" ]] || rm -f "$R/var/lib/opgate/sealed/wraps/machine.bin"
                      printf '%s\n' "\$6"
                      exit 0
                  fi
                  mkdir -p "$R/var/lib/opgate/sealed"
                  touch "$R/var/lib/opgate/sealed/require-prf"
                  rm -f "$R/var/lib/opgate/sealed/machine.key"
                  exit 71
              fi
              printf '%s\n' "\$6"
          fi;;
  validate-config) if [[ -e "$TMP/prf_transition" && "\$*" == *--live ]]; then
                       echo require-prf-transition
                   fi
                   exit "\$(cat "$TMP/validate_rc" 2>/dev/null || echo 0)";;
  *) cat > "$TMP/admin_stdin.\$2"; echo "ran \$2";;
esac
EOF
    echo "# OLD-BINARY" >> "$R/usr/local/libexec/opgate/opgate"
    chmod 0755 "$R/usr/local/libexec/opgate/opgate"
    # Only the sandbox stub invokes Go. The host scripts read its output.
    cat > "$R/usr/local/go/bin/go" <<EOF
#!/usr/bin/env bash
if [[ "\${FIXTURE_BUILDER:-}" != 1 ]]; then
    echo 'host invoked the toolchain' >> "$L"
    exit 90
fi
echo "go \$*" >> "$L"
if [[ "\$*" == 'mod edit -json' ]]; then
    if [[ -e "$TMP/mod.json" ]]; then cat "$TMP/mod.json"; else echo '{}'; fi
    exit 0
fi
if [[ "\$*" == 'mod verify' ]]; then
    if [[ -e "$TMP/modcache_tampered" ]]; then
        echo 'example.com/dep v1.0.0: dir has been modified (/modcache/example.com/dep@v1.0.0)'
        exit 1
    fi
    echo 'all modules verified'
    exit 0
fi
if [[ -e "$TMP/symlink_output" ]]; then
    ln -s "$TMP/symlink_output" "\$FIXTURE_OUTPUT/opgate"
else
    printf 'NEW-BINARY\n' > "\$FIXTURE_OUTPUT/opgate"
fi
EOF
    chmod 0755 "$R/usr/local/go/bin/go"
    stub bwrap "args=(\"\$@\")
if [[ \${args[-1]} == /usr/bin/true ]]; then exit 0; fi
while [[ \$# -gt 0 && \$1 != -- ]]; do
    if [[ \$1 == --bind && \$3 == /out ]]; then output=\$2; fi
    shift
done
shift 2
[[ -n \${output:-} && -d \$output ]] || exit 91
work=\${output%/*}
for dir in cache tmp output; do
    [[ \$(stat -c '%a' \"\$work/\$dir\") == 700 ]] || exit 92
done
[[ \$(stat -c '%a' \"\$work\") == 710 && ! -e /proc/self/fd/9 ]] || exit 93
printf '%s\0' \"\${args[@]}\" >'$TMP/argv.'\"\$1\"
export FIXTURE_BUILDER=1 FIXTURE_OUTPUT=\"\$output\"
exec '$R/usr/local/go/bin/go' \"\$@\""
    # git stub: HEAD is $TMP/head (default C1); log/diff print fixed text.
    stub git "head=\$(cat '$TMP/head' 2>/dev/null || echo '$C1')
args=\" \$* \"
case \"\$args\" in
  *' rev-parse HEAD '*) echo \"\$head\";;
  *' log -1 '*) printf 'Add feature \\033[31mred\\n';;
  *' diff --stat'*) echo ' broker/x.go | 2 +-';;
  *' init '*) mkdir -p \"\${@: -1}/.git\";;
esac
exit 0"
}

ssh_run() { SSH_ORIGINAL_COMMAND="$1" bash "$ADMIN" --ssh </dev/null 2>&1; }

test_ssh_refuses() {
    dsetup
    local c out rc
    for c in 'install; rm -rf /' 'install abc' "install $C1 extra" 'enroll-code' \
             'ssh-import example /etc/shadow' 'config ../../etc/passwd' '' 'status extra' \
             'config opgate items' $'status\nreboot' "install \$(id)" 'enroll-token a b' \
             'ssh-new example' 'enroll-pushover' "install ${C1^^}" 'Status' '--ssh' 'restart now' \
             'enroll-token acct' 'enroll-token acct project extra' 'enroll-token acct other' \
             'enroll-token -acct project' 'enroll-token Acct project' 'enroll-token acct.x project' \
             'enroll-cf-minter -x' 'enroll-cf-minter' 'enroll-cf-minter main extra' 'enroll-cf-minter Main' 'enroll-cf-minter ma.in' \
             'enroll-gh-minter -x' 'enroll-gh-minter' 'enroll-gh-minter main extra' 'enroll-gh-minter Main'; do
        rc=0; out="$(ssh_run "$c")" || rc=$?
        assert_exit "ssh refuses [$c]" "$rc" "2"
        assert_contains "ssh refuses msg [$c]" "$out" "refused"
    done
    assert_not_contains "ssh refusals never reach sudo" "$(stub_log)" "sudo"
    # No SSH_ORIGINAL_COMMAND at all (an interactive login attempt).
    rc=0; out="$(bash "$ADMIN" --ssh </dev/null 2>&1)" || rc=$?
    assert_exit "ssh refuses unset command" "$rc" "2"
    rc=0; out="$(SSH_ORIGINAL_COMMAND=status bash "$ADMIN" --ssh extra </dev/null 2>&1)" || rc=$?
    assert_exit "ssh refuses extra argv" "$rc" "2"
    teardown
}

# fake_pem prints a PEM-shaped stand-in for a GitHub App key, several
# lines long. It holds no key; the header is assembled so the repository's
# secret scanner does not take the fixture for one.
fake_pem() { # "RSA " or ""
    local k='PRIVATE KEY'
    printf -- '-----BEGIN %s%s-----\nAAAA\nBBBB\n-----END %s%s-----\n' "$1" "$k" "$1" "$k"
}

test_ssh_allows() {
    dsetup
    local out rc
    rc=0; out="$(ssh_run 'status')" || rc=$?
    assert_exit "ssh status allowed" "$rc" "0"
    assert_contains "ssh status re-execs sudo" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin status"
    ssh_run "install $C1" >/dev/null
    assert_contains "ssh install passes commit only" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin install $C1"
    ssh_run "config items" >/dev/null
    assert_contains "ssh config" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin config items"
    ssh_run "restart" >/dev/null; ssh_run "reload" >/dev/null
    assert_contains "ssh restart" "$(stub_log)" "opgate-admin restart"
    assert_contains "ssh reload" "$(stub_log)" "opgate-admin reload"
    # enroll-token passes stdin through to sudo (the token), like config.
    stub sudo "cat > '$TMP/sudo_stdin'"
    rc=0; out="$(printf 'tok-ssh\n' | SSH_ORIGINAL_COMMAND='enroll-token acct project' bash "$ADMIN" --ssh 2>&1)" || rc=$?
    assert_exit "ssh enroll-token allowed" "$rc" "0"
    assert_contains "ssh enroll-token re-execs sudo" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin enroll-token acct project"
    assert_eq "ssh enroll-token stdin reaches sudo" "$(cat "$TMP/sudo_stdin")" "tok-ssh"
    rc=0; out="$(printf 'tok-cf\n' | SSH_ORIGINAL_COMMAND='enroll-cf-minter main' bash "$ADMIN" --ssh 2>&1)" || rc=$?
    assert_exit "ssh enroll-cf-minter allowed" "$rc" "0"
    assert_contains "ssh enroll-cf-minter re-execs sudo" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin enroll-cf-minter main"
    assert_eq "ssh enroll-cf-minter stdin reaches sudo" "$(cat "$TMP/sudo_stdin")" "tok-cf"
    # A GitHub App key is several lines: every one reaches sudo.
    fake_pem 'RSA ' > "$TMP/gh.pem"
    rc=0; out="$(SSH_ORIGINAL_COMMAND='enroll-gh-minter main' bash "$ADMIN" --ssh < "$TMP/gh.pem" 2>&1)" || rc=$?
    assert_exit "ssh enroll-gh-minter allowed" "$rc" "0"
    assert_contains "ssh enroll-gh-minter re-execs sudo" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin enroll-gh-minter main"
    assert_eq "ssh enroll-gh-minter PEM reaches sudo intact" "$(cat "$TMP/sudo_stdin")" "$(cat "$TMP/gh.pem")"
    teardown
}

test_test_mode_guards() {
    dsetup
    local out rc
    rc=0; out="$(OPGATE_ROOT='' bash "$ADMIN" status 2>&1)" || rc=$?
    assert_exit "test mode needs OPGATE_ROOT" "$rc" "2"
    rc=0; out="$(env -u OPGATE_TEST bash "$ADMIN" status 2>&1)" || rc=$?
    assert_exit "non-root without test mode refused" "$rc" "2"
    assert_contains "non-root msg" "$out" "root"
    teardown
}

test_deploy_sudo_allowlist() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-code </dev/null 2>&1)" || rc=$?
    assert_exit "deploy via sudo cannot enroll" "$rc" "2"
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" ssh-import example </dev/null 2>&1)" || rc=$?
    assert_exit "deploy via sudo cannot ssh-import" "$rc" "2"
    assert_not_contains "no admin op ran" "$(stub_log)" "opgate admin ssh-import"
    rc=0; out="$(SSH_ORIGINAL_COMMAND=status SUDO_USER=deploy bash "$ADMIN" --ssh </dev/null 2>&1)" || rc=$?
    assert_exit "sudo mode cannot invoke SSH wrapper" "$rc" "2"
    assert_not_contains "sudo mode does not nest sudo" "$(stub_log)" "sudo -n"
    rc=0; out="$(printf 'tok\n' | SUDO_USER=deploy bash "$ADMIN" enroll-token acct other 2>&1)" || rc=$?
    assert_exit "deploy enroll-token needs a known set" "$rc" "2"
    assert_not_contains "no enrolment for an unknown set" "$(stub_log)" "admin request"
    teardown
}

# enroll-token through deploy: no terminal, token read from stdin before the
# page approval, still approved on the page, never on argv.
test_deploy_enroll_token() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-token acct project </dev/null 2>&1)" || rc=$?
    assert_exit "deploy enroll-token needs a token" "$rc" "2"
    assert_not_contains "no request without a token" "$(stub_log)" "admin request"
    rc=0; out="$(printf 'tok-deploy\n' | SUDO_USER=deploy bash "$ADMIN" enroll-token acct project 2>&1)" || rc=$?
    assert_exit "deploy enroll-token ok" "$rc" "0"
    assert_contains "deploy enrol requests approval, labelled" "$(stub_log)" "admin request admin --via deploy-ssh --op enroll-token acct project"
    assert_contains "deploy enrol polls" "$(stub_log)" "admin approval-status req-42"
    assert_contains "deploy enrol ran" "$(stub_log)" "opgate admin enroll-token acct project --request req-42 --token-file"
    assert_not_contains "deploy token never in argv" "$(stub_log)" "tok-deploy"
    assert_eq "deploy token on stdin" "$(cat "$TMP/admin_stdin.enroll-token" 2>/dev/null)" "tok-deploy"
    teardown
}

# enroll-cf-minter through deploy: same shape as enroll-token. The token is
# read from stdin before the approval wait and never reaches argv.
test_deploy_enroll_cf_minter() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-cf-minter main </dev/null 2>&1)" || rc=$?
    assert_exit "deploy enroll-cf-minter needs a token" "$rc" "2"
    assert_not_contains "no request without a token" "$(stub_log)" "admin request"
    rc=0; out="$(printf 'tok-cf\n' | SUDO_USER=deploy bash "$ADMIN" enroll-cf-minter -x 2>&1)" || rc=$?
    assert_exit "deploy enroll-cf-minter refuses a bad name" "$rc" "2"
    assert_not_contains "no request for a bad name" "$(stub_log)" "admin request"
    rc=0; out="$(printf 'tok-cf\n' | SUDO_USER=deploy bash "$ADMIN" enroll-cf-minter main 2>&1)" || rc=$?
    assert_exit "deploy enroll-cf-minter ok" "$rc" "0"
    assert_contains "deploy minter enrol requests approval, labelled" "$(stub_log)" "admin request admin --via deploy-ssh --op enroll-cf-minter main"
    assert_contains "deploy minter enrol ran" "$(stub_log)" "opgate admin enroll-cf-minter main --request req-42 --token-file"
    assert_not_contains "deploy minter token never in argv" "$(stub_log)" "tok-cf"
    assert_eq "deploy minter token on stdin" "$(cat "$TMP/admin_stdin.enroll-cf-minter" 2>/dev/null)" "tok-cf"
    teardown
}

# enroll-gh-minter through deploy: the PEM key, several lines, is read from
# stdin before the approval wait and reaches the daemon intact, never argv.
test_deploy_enroll_gh_minter() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    fake_pem 'RSA ' > "$TMP/gh.pem"
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-gh-minter main </dev/null 2>&1)" || rc=$?
    assert_exit "deploy enroll-gh-minter needs a key" "$rc" "2"
    rc=0; out="$(printf 'tok-not-a-pem\n' | SUDO_USER=deploy bash "$ADMIN" enroll-gh-minter main 2>&1)" || rc=$?
    assert_exit "deploy enroll-gh-minter refuses a non-PEM" "$rc" "2"
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-gh-minter -x < "$TMP/gh.pem" 2>&1)" || rc=$?
    assert_exit "deploy enroll-gh-minter refuses a bad name" "$rc" "2"
    assert_not_contains "no request without a valid key and name" "$(stub_log)" "admin request"
    rc=0; out="$(SUDO_USER=deploy bash "$ADMIN" enroll-gh-minter main < "$TMP/gh.pem" 2>&1)" || rc=$?
    assert_exit "deploy enroll-gh-minter ok" "$rc" "0"
    assert_contains "deploy gh enrol requests approval, labelled" "$(stub_log)" "admin request admin --via deploy-ssh --op enroll-gh-minter main"
    assert_contains "deploy gh enrol ran" "$(stub_log)" "opgate admin enroll-gh-minter main --request req-42 --token-file"
    assert_not_contains "deploy gh key never in argv" "$(stub_log)" "AAAA"
    assert_eq "deploy gh key on stdin, every line" "$(cat "$TMP/admin_stdin.enroll-gh-minter" 2>/dev/null)" "$(cat "$TMP/gh.pem")"
    teardown
}

# enroll-gh-minter as root on a terminal: the key is piped, never typed.
test_enroll_gh_minter_local() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    fake_pem '' > "$TMP/gh.pem"
    rc=0; out="$(setsid -w bash "$ADMIN" enroll-gh-minter main < "$TMP/gh.pem" 2>&1)" || rc=$?
    assert_exit "enroll-gh-minter without terminal refused" "$rc" "2"
    rc=0; out="$(script -qec "bash '$ADMIN' enroll-gh-minter main < '$TMP/gh.pem'" /dev/null </dev/null 2>&1)" || rc=$?
    assert_exit "enroll-gh-minter ok" "$rc" "0"
    assert_contains "gh enrol grant requested" "$(stub_log)" "admin request admin --op enroll-gh-minter main"
    assert_contains "gh enrol ran" "$(stub_log)" "opgate admin enroll-gh-minter main --request req-42 --token-file"
    assert_not_contains "gh key never in argv" "$(stub_log)" "AAAA"
    assert_eq "gh key on stdin, every line" "$(cat "$TMP/admin_stdin.enroll-gh-minter" 2>/dev/null)" "$(cat "$TMP/gh.pem")"
    teardown
}

test_install_bad_commit() {
    dsetup; admin_tree
    local out rc
    rc=0; out="$(bash "$ADMIN" install abc </dev/null 2>&1)" || rc=$?
    assert_exit "install abc refused" "$rc" "2"
    rc=0; out="$(bash "$ADMIN" install "$C1" extra </dev/null 2>&1)" || rc=$?
    assert_exit "install extra arg refused" "$rc" "2"
    assert_not_contains "no git for bad commit" "$(stub_log)" "git"
    teardown
}

test_build_source_rejected() {
    local bs out rc
    for bs in 'build_source = "/srv/a\"b"' 'build_source = "/srv/a\\b"' 'build_source = "srv/rel"' \
              'build_source = "http://example.com/r.git"' 'build_source = "ext::sh -c id"' \
              'build_source = "/srv/agent-gate"' 'build_source = "https://example.com"' \
              'build_source = "https:///owner/agent-gate"' 'build_source = "https://user@example.com/agent-gate"' \
              'build_source = "https://example.com:65536/agent-gate"' 'build_source = "/srv/a b"'  $'build_source = "/a"\nbuild_source = "/b"' '# no build_source'; do
        dsetup; admin_tree "$bs"; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
        rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
        assert_exit "build_source refused [$bs]" "$rc" "2"
        assert_contains "build_source msg [$bs]" "$out" "build_source"
        assert_not_contains "no git [$bs]" "$(stub_log)" "git "
        teardown
    done
}

# Security review of m20: a run that completes while an install waits for
# approval makes the first refuse to promote.
test_install_refuses_after_concurrent_change() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/race_install"; echo 0 > "$TMP/consume_rc"
    echo "$C0" > "$R/var/lib/opgate-build/installed-commit"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install after a concurrent change refused" "$rc" "1"
    assert_contains "says why" "$out" "state changed while waiting for approval; nothing was installed"
    assert_eq "other run's binary kept" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OTHER-BINARY"
    assert_eq "commit not recorded" "$(cat "$R/var/lib/opgate-build/installed-commit")" "$C0"
    assert_not_contains "no restart" "$(stub_log)" "systemctl restart opgate"
    teardown
}

# Re-review Minor 2: a run that takes the lock but changes nothing does not
# void an install that waits for approval.
test_install_survives_noop_run_during_wait() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/noop_run"; echo 0 > "$TMP/consume_rc"
    echo "$C0" > "$R/var/lib/opgate-build/installed-commit"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install after a no-op run" "$rc" "0"
    assert_eq "no-op run left the generation" "$(cat "$TMP/noop_generation")" "$(cat "$TMP/noop_generation_before")"
    assert_eq "approved binary installed" "$(cat "$R/usr/local/libexec/opgate/opgate")" "NEW-BINARY"
    assert_contains "the no-op run took the lock and was refused" "$(cat "$TMP/noop_out")" "does not validate"
    teardown
}

test_request_prints_page_link() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/consume_timeout"; echo 77 > "$TMP/consume_rc"
    printf 'origin = "https://opgate.example.ts.net"\n' >> "$R/etc/opgate/opgate.toml"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install not approved" "$rc" "77"
    assert_contains "says how to approve" "$out" "Request req-42. Approve the request at:"
    assert_contains "prints the request link on its own line" "$out" $'\nhttps://opgate.example.ts.net/r/req-42\n'
}

test_install_consume_refuses() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/consume_timeout"; echo 77 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install not approved" "$rc" "77"
    assert_contains "prints request id" "$out" "req-42"
    assert_contains "points at the page" "$out" "approve on the opgate page"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    assert_file_absent "no installed-commit" "$R/var/lib/opgate-build/installed-commit"
    assert_file_absent "no .new left in libexec" "$R/usr/local/libexec/opgate/opgate.new"
    assert_not_contains "no restart" "$(stub_log)" "systemctl restart"
    assert_contains "polled the request ID with a token file" "$(stub_log)" "opgate admin consume req-42 --token-file"
    assert_contains "cancels expired requests" "$(stub_log)" "opgate admin cancel req-42"
    assert_not_contains "token stays out of output" "$out" "$TOKEN"
    assert_not_contains "token stays out of argv" "$(stub_log)" "$TOKEN"
    assert_eq "private build files cleaned" "$(find "$R/var/lib/opgate-build" -name 'install.*' -print)" ""
    # Denied (78) stops at once.
    echo 78 > "$TMP/consume_rc"; rm "$TMP/consume_timeout"; : > "$L"
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install denied" "$rc" "78"
    assert_eq "denied polls once" "$(grep -c '^opgate admin consume' "$L")" "1"
    assert_contains "binary still unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    teardown
}

test_install_approved() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/probe_lock"; echo 0 > "$TMP/consume_rc"
    echo "$C0" > "$R/var/lib/opgate-build/installed-commit"
    local out rc sha
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "install approved" "$rc" "0"
    assert_eq "root's build installed" "$(cat "$R/usr/local/libexec/opgate/opgate")" "NEW-BINARY"
    assert_eq "binary mode" "$(stat -c '%a' "$R/usr/local/libexec/opgate/opgate")" "755"
    assert_eq "commit recorded" "$(cat "$R/var/lib/opgate-build/installed-commit")" "$C1"
    assert_contains "restarted" "$(stub_log)" "systemctl restart opgate"
    sha="$(printf 'NEW-BINARY\n' | sha256sum)"; sha="${sha%% *}"
    assert_contains "request carries commit+sha" "$(stub_log)" "admin request install --commit $C1"
    assert_contains "request sha" "$(stub_log)" "--sha256 $sha"
    assert_contains "consume request" "$(stub_log)" "admin consume req-42 --token-file"
    assert_not_contains "consumed requests need no cancel" "$(stub_log)" "admin cancel"
    # Final review m20: the build lock is free while the approval waits.
    assert_eq "build lock released during approval" "$(cat "$TMP/lock_state" 2>/dev/null)" "free"
    local log; log="$(stub_log)"
    assert_contains "fetch by hash" "$log" "fetch --no-tags --quiet https://example.com/owner/agent-gate $C1"
    assert_contains "hooks off" "$log" "core.hooksPath=/dev/null"
    assert_contains "detached checkout" "$log" "checkout --quiet --force --detach $C1"
    assert_contains "diff vs installed" "$log" "diff --no-ext-diff --no-textconv --stat $C0..$C1"
    assert_build_argv
    assert_not_contains "host never invokes the toolchain" "$log" "host invoked the toolchain"
    assert_not_contains "no file transport" "$log" "protocol.file.allow"
    assert_contains "https transport enabled" "$log" "protocol.https.allow=always"
    assert_not_contains "subject escape stripped" "$(cat "$TMP/subject.seen" 2>/dev/null)" $'\033'
    assert_contains "subject sent" "$(cat "$TMP/subject.seen" 2>/dev/null)" "Add feature"
    assert_eq "checkout readable in sandbox" "$(stat -c '%a' "$R/var/lib/opgate-build/agent-gate")" "755"
    assert_eq "only build group can traverse on host" "$(stat -c '%a' "$R/var/lib/opgate-build")" "710"
    teardown
}

assert_build_argv() {
    local b="$R/var/lib/opgate-build" work="" i
    local -a actual common launcher
    mapfile -d '' -t actual <"$TMP/argv.build"
    for ((i = 0; i < ${#actual[@]} - 2; i++)); do
        if [[ "${actual[i]}" == --bind && "${actual[i+2]}" == /out ]]; then
            work="${actual[i+1]%/*}"
            break
        fi
    done
    assert_eq "sandbox gets fresh private build paths" "${work%/*}" "$b"
    assert_eq "fresh build directory naming" "${work##*/install.????????}" ""
    common=(--unshare-user --disable-userns --unshare-all --die-with-parent --new-session --clearenv --tmpfs /
        --ro-bind "$R/usr/local/go" /go --ro-bind "$b/modcache" /modcache --ro-bind "$b/agent-gate" /src
        --bind "$work/cache" /cache --bind "$work/tmp" /build-tmp --bind "$work/output" /out
        --dev-bind /dev/null /dev/null --proc /proc --chdir /src/broker
        --setenv HOME /build-tmp --setenv TMPDIR /build-tmp --setenv GOCACHE /cache
        --setenv GOTMPDIR /build-tmp --setenv GOPATH /build-tmp --setenv GOMODCACHE /modcache
        --setenv GOFLAGS -mod=readonly --setenv GOPROXY off --setenv GOSUMDB off
        --setenv GOTOOLCHAIN local --setenv CGO_ENABLED 0 --setenv GOENV off --setenv GOWORK off
        --setenv PATH /go/bin -- /go/bin/go)
    assert_eq "exact bubblewrap build argv" "$(tr '\0' '\n' <"$TMP/argv.build")" \
        "$(printf '%s\n' "${common[@]}" build -trimpath -buildvcs=false -o /out/opgate ./cmd/opgate)"
    assert_eq "exact bubblewrap module verify argv" "$(tr '\0' '\n' <"$TMP/argv.mod")" \
        "$(printf '%s\n' "${common[@]}" mod verify)"
    launcher=(--reuid=opgate-build --regid=opgate-build --clear-groups --no-new-privs
        --inh-caps=-all --bounding-set=-all -- /usr/bin/bwrap)
    assert_eq "exact setpriv argv for every invocation" "$(tr '\0' '\n' <"$TMP/argv.setpriv")" \
        "$(printf '%s\n' "${launcher[@]}" "${common[@]}" mod edit -json \
            "${launcher[@]}" "${common[@]}" mod verify \
            "${launcher[@]}" "${common[@]}" build -trimpath -buildvcs=false -o /out/opgate ./cmd/opgate)"
    assert_eq "private mount namespace for every invocation" "$(tr '\0' '\n' <"$TMP/argv.unshare")" \
        "$(printf '%s\n' --mount --propagation private -- --mount --propagation private -- \
            --mount --propagation private --)"
}

test_builder_mounts() {
    dsetup; admin_tree; touch "$TMP/active"
    local toolchain="$R/usr/local/go" out rc=0
    printf '%s\n' "$toolchain" "$toolchain-other/submount" "$toolchain/bin/nested\x20mount" >"$TMP/mount_targets"
    out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "refuses nested mount under toolchain" "$rc" "2"
    assert_contains "reports nested mount under toolchain" "$out" "nested mount under $toolchain: '$toolchain/bin/nested mount'"
    assert_not_contains "nested mount refused before checkout" "$(stub_log)" "git "
    assert_file_absent "no builder launch with a nested mount" "$TMP/argv.unshare"

    printf '%s\n' "$toolchain" "$toolchain-other/submount" >"$TMP/mount_targets"
    printf '%s\n' "$toolchain/bin/private" >"$TMP/private_mount_targets"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "refuses nested mount in the private namespace" "$rc" "2"
    assert_contains "reports private namespace's nested mount" "$out" "nested mount under $toolchain: '$toolchain/bin/private'"
    assert_file_absent "no credential drop or build with a private nested mount" "$TMP/argv.setpriv"

    touch "$TMP/findmnt_fails"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "refuses unreadable mount table" "$rc" "2"
    assert_contains "reports unreadable mount table" "$out" "cannot read the builder mount table"
    assert_file_absent "no module check on mount refusal" "$TMP/argv.mod"
    assert_file_absent "no build on mount refusal" "$TMP/argv.build"
    teardown
}

test_build_artifact_checks() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/symlink_output"; echo 0 >"$TMP/consume_rc"
    local out rc=0
    out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "rejects symlink artifact" "$rc" "1"
    assert_contains "reports unsafe artifact" "$out" "missing regular build artifact"
    assert_not_contains "unsafe artifact never requested" "$(stub_log)" "admin request"

    rm "$TMP/symlink_output"; touch "$TMP/tamper_snapshot"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "root rehash rejects changed snapshot" "$rc" "1"
    assert_contains "reports hash mismatch" "$out" "copy does not match approval"
    assert_contains "old binary kept after mismatch" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    assert_not_contains "no restart after mismatch" "$(stub_log)" "systemctl restart"
    teardown
}

smoke_build() (
    # shellcheck source=broker/deploy/opgate-deploy-common
    source "$DEPLOY/opgate-deploy-common"
    # The fixture already runs unprivileged. Root's credential drop is checked by argv.
    build_as_user() {
        while [[ "$1" != -- ]]; do shift; done
        shift
        /usr/bin/setpriv --no-new-privs -- /usr/bin/bwrap --unshare-user --disable-userns "$@"
    }
    build_sandbox "$1" "$TMP/modcache" "$TMP/checkout" "$TMP/cache" "$TMP/tmp" "$TMP/out" \
        /go/bin/go build -trimpath -buildvcs=false -o /out/probe .
)

test_external_assembly_include() {
    local go goroot out rc=0
    if ! go="$(command -v go)" || [[ ! -x /usr/bin/bwrap || ! -x /usr/bin/setpriv ]]; then
        echo "note: Go or bubblewrap unavailable, skipped assembly namespace smoke test"
        return
    fi
    goroot="$("$go" env GOROOT)"
    if ! /usr/bin/bwrap --unshare-user --disable-userns --unshare-all --tmpfs / --proc /proc \
        --ro-bind "$goroot" /go -- /go/bin/go version >/dev/null 2>&1; then
        echo "note: unprivileged bubblewrap unavailable, skipped assembly namespace smoke test"
        return
    fi
    dsetup
    mkdir -p "$TMP/checkout/broker" "$TMP/out" "$TMP/modcache" "$TMP/cache" "$TMP/tmp/.config/go/telemetry"
    printf 'off\n' >"$TMP/tmp/.config/go/telemetry/mode"
    printf 'module example.com/opgate-smoke\n\ngo 1.23.0\n' >"$TMP/checkout/broker/go.mod"
    printf 'package main\nfunc main() {}\n' >"$TMP/checkout/broker/main.go"
    printf '#define FIXTURE_VALUE 42\n' >"$TMP/host.inc"
    printf '#include "%s"\n' "$TMP/host.inc" >"$TMP/checkout/broker/probe.s"
    "$go" tool asm -o "$TMP/out/host.o" "$TMP/checkout/broker/probe.s" || rc=$?
    assert_exit "assembler can read synthetic include on host" "$rc" "0"
    rc=0; out="$(smoke_build "$goroot" 2>&1)" || rc=$?
    assert_exit "isolated Go build rejects external assembly include" "$rc" "1"
    assert_contains "missing include is the synthetic host file" "$out" "${TMP#/}/host.inc"
    cp "$TMP/host.inc" "$TMP/checkout/broker/local.inc"
    printf '#include "local.inc"\n' >"$TMP/checkout/broker/probe.s"
    rc=0; out="$(smoke_build "$goroot" 2>&1)" || rc=$?
    assert_exit "isolated Go build accepts an include in the mounted checkout" "$rc" "0"
    if [[ $rc -ne 0 ]]; then printf '%s\n' "$out"; fi
    assert_eq "isolated Go build produced a regular executable" "$(test -f "$TMP/out/probe" && test -x "$TMP/out/probe" && printf built)" "built"
    teardown
}

test_install_refuses_modified_modcache() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/modcache_tampered"; echo 0 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "modified module cache refused" "$rc" "2"
    assert_contains "names the failed check" "$out" "module cache does not match its recorded hashes"
    assert_contains "verify ran in the sandbox" "$(stub_log)" "go mod verify"
    assert_not_contains "no build after failed verify" "$(stub_log)" "go build"
    assert_not_contains "no approval requested" "$(stub_log)" "admin request install"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    teardown
}

test_install_head_mismatch() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"; echo "$C0" > "$TMP/head"
    local out rc
    rc=0; out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "HEAD mismatch refused" "$rc" "1"
    assert_not_contains "no build on mismatch" "$(stub_log)" "go build"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    teardown
}

test_bootstrap_needs_tty() {
    dsetup; admin_tree   # daemon not active
    local out rc
    rc=0; out="$(setsid -w bash "$ADMIN" install "$C1" </dev/null 2>&1)" || rc=$?
    assert_exit "bootstrap without tty refused" "$rc" "2"
    assert_contains "bootstrap msg" "$out" "terminal"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    assert_not_contains "no request without daemon" "$(stub_log)" "admin request"
    # With a terminal: anything but "yes" refuses; "yes" installs.
    printf 'y\n' | script -qec "bash '$ADMIN' install $C1" /dev/null >/dev/null 2>&1 || true
    assert_contains "y is not yes" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    rc=0; out="$(printf 'yes\n' | script -qec "bash '$ADMIN' install $C1" /dev/null 2>&1)" || rc=$?
    assert_exit "bootstrap yes" "$rc" "0"
    assert_contains "bootstrap shows sha" "$out" "SHA-256"
    assert_contains "bootstrap shows subject" "$out" "Add feature"
    assert_not_contains "bootstrap strips escapes" "$out" $'\033[31m'
    assert_eq "bootstrap installed" "$(cat "$R/usr/local/libexec/opgate/opgate")" "NEW-BINARY"
    teardown
}

test_bootstrap_never_from_deploy() {
    dsetup; admin_tree   # daemon not active
    local out rc
    # Even with a terminal (a key given a pty), a deploy session cannot type the yes.
    rc=0; out="$(printf 'yes\n' | SUDO_USER=deploy script -qec "bash '$ADMIN' install $C1" /dev/null 2>&1)" || rc=$?
    assert_exit "deploy bootstrap refused" "$rc" "2"
    assert_contains "deploy bootstrap binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    rc=0; out="$(printf 'yes\n' | SUDO_USER=deploy script -qec "bash '$ADMIN' restart" /dev/null 2>&1)" || rc=$?
    assert_exit "deploy start-while-down refused" "$rc" "2"
    assert_not_contains "no restart from deploy" "$(stub_log)" "systemctl restart"
    rc=0; out="$(printf 'new = 1\n' | SUDO_USER=deploy bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "inactive deploy config refused" "$rc" "2"
    assert_not_contains "inactive deploy cannot fetch" "$(stub_log)" "git "
    assert_not_contains "inactive deploy cannot start upload" "$(stub_log)" "/usr/bin/head"
    teardown
}

test_config() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    rc=0; out="$(printf 'new = 1\n' | bash "$ADMIN" config passwd 2>&1)" || rc=$?
    assert_exit "config bad kind" "$rc" "2"
    rc=0; out="$(head -c 70000 /dev/zero | tr '\0' a | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "config too large" "$rc" "2"
    echo 1 > "$TMP/validate_rc"
    rc=0; out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "config invalid" "$rc" "1"
    rm "$TMP/validate_rc"; touch "$TMP/consume_timeout"; echo 77 > "$TMP/consume_rc"
    rc=0; out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "config not approved" "$rc" "77"
    assert_eq "config unchanged" "$(cat "$R/etc/opgate/items.toml")" "old = true"
    echo 0 > "$TMP/consume_rc"; rm "$TMP/consume_timeout"; : > "$L"
    rc=0; out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "config approved" "$rc" "0"
    assert_eq "config written" "$(cat "$R/etc/opgate/items.toml")" "new = 1"
    assert_eq "config mode" "$(stat -c '%a' "$R/etc/opgate/items.toml")" "644"
    assert_contains "config request" "$(stub_log)" "admin request config --file items --diff-file"
    assert_contains "config validated by installed binary" "$(stub_log)" "admin validate-config --file"
    assert_contains "config reload" "$(stub_log)" "opgate admin reload --kind items --sha256"
    assert_contains "config validation checks live state" "$(stub_log)" "--kind items --live"
    touch "$TMP/reload_refused"
    rc=0; out="$(printf 'next = 2\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "reload refusal fails config command" "$rc" "1"
    assert_eq "reload refusal restores original config" "$(cat "$R/etc/opgate/items.toml")" "new = 1"
    assert_contains "reload refusal reports rollback" "$out" "restored previous file"
    assert_contains "failed reactivation reported separately" "$out" "daemon reactivation"
    assert_not_contains "failed reactivation never reports success" "$out" "confirmed daemon reactivation"
    assert_eq "failed reactivation retains backup" "$(cat "$R/var/lib/opgate-build/staged/"config.*/prior.toml)" "new = 1"
    teardown
}

test_config_rollback_checks_copy_rename_and_reactivation() {
    local failure out rc
    for failure in copy rename none; do
        dsetup; admin_tree; touch "$TMP/active"
        echo 0 >"$TMP/consume_rc"
        printf 'candidate = 1\n' | sha256sum | cut -d ' ' -f 1 >"$TMP/reload_refuse_digest"
        if [[ "$failure" == copy ]]; then
            stub cp "if [[ \"\$2\" == */prior.toml ]]; then
                printf partial >\"\$3\"
                exit 1
            fi
            exec /usr/bin/cp \"\$@\""
        elif [[ "$failure" == rename ]]; then
            stub mv "if [[ \$(cat -- \$3) == 'old = true' ]]; then
                exit 1
            fi
            exec /usr/bin/mv \"\$@\""
        fi
        rc=0; out="$(printf 'candidate = 1\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
        assert_exit "candidate activation fails ($failure)" "$rc" "1"
        if [[ "$failure" == none ]]; then
            assert_eq "confirmed rollback restores prior data" "$(cat "$R/etc/opgate/items.toml")" "old = true"
            assert_contains "successful reactivation confirmed" "$out" "confirmed daemon reactivation"
            assert_eq "confirmed rollback removes staged files" "$(find "$R/var/lib/opgate-build/staged" -mindepth 1)" ""
        else
            assert_eq "failed $failure avoids publishing partial data" "$(cat "$R/etc/opgate/items.toml")" "candidate = 1"
            assert_eq "failed $failure retains backup" "$(cat "$R/var/lib/opgate-build/staged/"config.*/prior.toml)" "old = true"
            assert_contains "failed $failure is reported" "$out" "could not restore previous file"
            assert_not_contains "failed $failure never claims disk restoration" "$out" "restored previous file"
            assert_not_contains "failed $failure never claims reactivation" "$out" "confirmed daemon reactivation"
        fi
        teardown
    done
}

test_config_prf_transition_survives_lost_activation_reply() {
    local out rc original confirm
    for confirm in unavailable retry leftover; do
        dsetup; admin_tree; touch "$TMP/active" "$TMP/prf_transition" "$TMP/commit_prf_lost_reply"
        mkdir -p "$R/var/lib/opgate/sealed/wraps"
        touch "$R/var/lib/opgate/sealed/machine.key" "$R/var/lib/opgate/sealed/wraps/machine.bin"
        echo 0 >"$TMP/consume_rc"
        if [[ "$confirm" != unavailable ]]; then touch "$TMP/confirm_prf_retry"; fi
        if [[ "$confirm" == leftover ]]; then touch "$TMP/leave_machine_wrap"; fi
        original="$(cat "$R/etc/opgate/opgate.toml")"
        rc=0; out="$(printf 'require_prf = true\n' | bash "$ADMIN" config opgate 2>&1)" || rc=$?
        assert_eq "irreversible transition keeps approved config" "$(cat "$R/etc/opgate/opgate.toml")" "require_prf = true"
        assert_eq "PRF-only marker survives" "$(test -f "$R/var/lib/opgate/sealed/require-prf" && printf present)" "present"
        assert_eq "machine key stays removed" "$(test ! -e "$R/var/lib/opgate/sealed/machine.key" && printf absent)" "absent"
        assert_not_contains "irreversible transition never reports rollback" "$out" "restored previous file"
        case "$confirm" in
        retry)
            assert_exit "retry confirms activation" "$rc" "0"
            assert_contains "confirmed transition is reported" "$out" "Installed opgate.toml and reloaded opgate."
            assert_eq "confirmed transition removes staged files" "$(find "$R/var/lib/opgate-build/staged" -mindepth 1)" "";;
        leftover)
            assert_exit "surviving machine wrap leaves activation unconfirmed" "$rc" "1"
            assert_not_contains "surviving machine wrap is never reported installed" "$out" "Installed opgate.toml"
            assert_eq "surviving machine wrap retains prior file" "$(cat "$R/var/lib/opgate-build/staged/"config.*/prior.toml)" "$original"
            assert_contains "surviving machine wrap is reported" "$out" "left machine recovery files on disk";;
        *)
            assert_exit "activation remains unconfirmed" "$rc" "1"
            assert_eq "unconfirmed transition retains prior file" "$(cat "$R/var/lib/opgate-build/staged/"config.*/prior.toml)" "$original"
            assert_contains "unconfirmed transition is reported" "$out" "PRF-only activation unconfirmed";;
        esac
        teardown
    done
}

test_restart_reload_need_grant() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/consume_timeout"; echo 77 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(bash "$ADMIN" restart </dev/null 2>&1)" || rc=$?
    assert_exit "restart not approved" "$rc" "77"
    assert_not_contains "no restart" "$(stub_log)" "systemctl restart"
    echo 0 > "$TMP/consume_rc"; rm "$TMP/consume_timeout"
    rc=0; out="$(bash "$ADMIN" reload </dev/null 2>&1)" || rc=$?
    assert_exit "reload approved" "$rc" "0"
    assert_contains "reload request" "$(stub_log)" "admin request admin --op reload"
    assert_contains "reload consume" "$(stub_log)" "admin consume req-42 --token-file"
    assert_contains "reloaded" "$(stub_log)" "opgate admin reload"
    teardown
}

test_enrolment_local_only() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    rc=0; out="$(setsid -w bash "$ADMIN" ssh-import example /etc/shadow </dev/null 2>&1)" || rc=$?
    assert_exit "ssh-import path arg refused" "$rc" "2"
    rc=0; out="$(printf 'tok\n' | setsid -w bash "$ADMIN" enroll-token acct set1 2>&1)" || rc=$?
    assert_exit "enroll without terminal refused" "$rc" "2"
    assert_not_contains "no enroll ran" "$(stub_log)" "admin enroll-token"
    rc=0; out="$(script -qec "bash '$ADMIN' enroll-token 'a b' set1" /dev/null </dev/null 2>&1)" || rc=$?
    assert_exit "enroll bad account name" "$rc" "2"
    # On a terminal, approved: token goes on stdin, never argv.
    printf 'tok-secret\n' > "$TMP/tok"
    rc=0; out="$(script -qec "bash '$ADMIN' enroll-token acct set1 < '$TMP/tok'" /dev/null </dev/null 2>&1)" || rc=$?
    assert_exit "enroll-token ok" "$rc" "0"
    assert_contains "enroll grant requested" "$(stub_log)" "admin request admin --op enroll-token acct set1"
    assert_not_contains "root request carries no deploy label" "$(stub_log)" "--via"
    assert_contains "enroll ran" "$(stub_log)" "opgate admin enroll-token acct set1 --request req-42 --token-file"
    assert_contains "enrollment polls without consuming" "$(stub_log)" "admin approval-status req-42"
    assert_not_contains "enrollment has no standalone consume" "$(stub_log)" "admin consume req-42"
    assert_not_contains "token never in argv" "$(stub_log)" "tok-secret"
    assert_eq "token on stdin" "$(cat "$TMP/admin_stdin.enroll-token" 2>/dev/null)" "tok-secret"
    teardown
}

test_status() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    rc=0; out="$(bash "$ADMIN" status </dev/null 2>&1)" || rc=$?
    assert_exit "status" "$rc" "0"
    assert_contains "status asks daemon" "$out" "daemon ok"
    assert_not_contains "status needs no grant" "$(stub_log)" "admin request"
    rc=0; out="$(bash "$ADMIN" status --json </dev/null 2>&1)" || rc=$?
    assert_exit "status --json" "$rc" "0"
    assert_contains "status --json reaches the CLI" "$(stub_log)" "opgate admin status --json"
    rc=0; out="$(bash "$ADMIN" status --bogus </dev/null 2>&1)" || rc=$?
    assert_exit "status refuses other options" "$rc" "2"
    teardown
}

install_paths=(/var/lib/opgate /var/log/opgate /var/lib/opgate-build /etc/opgate /usr/local/libexec/opgate
               /var/lib/opgate-deploy /var/lib/opgate-deploy/.ssh/authorized_keys
               /etc/systemd/system/opgate.service /etc/systemd/system/opgate-admin.socket
               /usr/local/libexec/opgate/opgate-deploy-common /usr/local/sbin/opgate-admin /etc/sudoers.d/opgate
               /usr/local/bin/opgate-vault-pass /usr/local/bin/opgate /etc/opgate/opgate.toml /etc/opgate/items.toml)

test_install_sh_guards() {
    dsetup
    local out rc
    rc=0; out="$(bash "$INSTALL" --dry-run 2>&1)" || rc=$?
    assert_exit "owner required" "$rc" "2"
    rc=0; out="$(bash "$INSTALL" --owner someone --yes 2>&1)" || rc=$?
    assert_exit "--yes refused" "$rc" "2"
    rc=0; out="$(bash "$INSTALL" --owner 'bad;name' --dry-run 2>&1)" || rc=$?
    assert_exit "bad owner refused" "$rc" "2"
    rc=0; out="$(env -u OPGATE_TEST bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "install.sh needs root" "$rc" "2"
    teardown
}

test_install_sh_dry_run() {
    dsetup
    local out rc p
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "dry-run exit" "$rc" "0"
    for p in "${install_paths[@]}"; do assert_contains "dry-run lists $p" "$out" "$p"; done
    assert_contains "dry-run user opgate" "$out" "create system user opgate"
    assert_contains "dry-run builder system user and group" "$out" "useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --password * opgate-build"
    assert_contains "dry-run user deploy" "$out" "create system user deploy"
    assert_contains "dry-run group" "$out" "create group opgate-clients"
    assert_contains "dry-run owner join" "$out" "add someone to opgate-clients"
    assert_contains "dry-run visudo" "$out" "visudo -cf"
    assert_file_absent "dry-run created no state" "$R/var"
    assert_not_contains "dry-run ran no mutations" "$(stub_log)" "systemctl daemon-reload"
    teardown
}

test_builder_preflight() {
    dsetup
    local out tool rc=0
    for tool in bwrap setpriv unshare findmnt; do
        mv "$R/usr/bin/$tool" "$TMP/$tool"
        out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
        assert_exit "installer requires $tool" "$rc" "2"
        assert_contains "installer identifies missing tool" "$out" "/usr/bin/$tool is required"
        mv "$TMP/$tool" "$R/usr/bin/$tool"
        chmod 0775 "$R/usr/bin/$tool"
        rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
        assert_exit "installer refuses writable $tool" "$rc" "2"
        assert_contains "installer reports untrusted tool" "$out" "group- or world-writable path: $R/usr/bin/$tool"
        chmod 0755 "$R/usr/bin/$tool"
        rc=0
    done
    touch "$TMP/userns_disabled"
    out="$(printf 'yes\n' | script -qec "'$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "installer fails closed without the builder namespace" "$rc" "1"
    assert_contains "preflight identifies the namespace requirement" "$out" "unprivileged user namespaces must be enabled"
    assert_eq "exact builder preflight argv" "$(tr '\0' '\n' <"$TMP/argv.setpriv")" \
        "$(printf '%s\n' --reuid=opgate-build --regid=opgate-build --clear-groups --no-new-privs \
            --inh-caps=-all --bounding-set=-all -- /usr/bin/bwrap \
            --unshare-user --disable-userns --unshare-all --clearenv --tmpfs / \
            --ro-bind /usr/bin/true /usr/bin/true --ro-bind /usr/lib /lib \
            --ro-bind-try /usr/lib64 /lib64 -- /usr/bin/true)"
    assert_eq "private mount namespace for builder preflight" "$(tr '\0' '\n' <"$TMP/argv.unshare")" \
        "$(printf '%s\n' --mount --propagation private --)"
    assert_file_absent "failed preflight creates no service state" "$R/var"
    assert_not_contains "failed preflight prevents completion" "$out" "Done."
    teardown
}

test_install_sh_apply() {
    dsetup
    local out rc p
    rc=0; out="$(setsid -w bash "$INSTALL" --owner someone </dev/null 2>&1)" || rc=$?
    assert_exit "install without tty refused" "$rc" "2"
    assert_file_absent "no-tty created no state" "$R/var"
    rc=0; out="$(printf 'yes\n' | script -qec "bash '$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "install apply" "$rc" "0"
    for p in "${install_paths[@]}"; do
        if [[ -e "$R$p" || -L "$R$p" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL install created $p"; fi
    done
    assert_eq "state 0700"   "$(stat -c '%a' "$R/var/lib/opgate")" "700"
    assert_eq "log 2750"     "$(stat -c '%a' "$R/var/log/opgate")" "2750"
    # Final review m6: a rerun after the daemon's own chmod plans no fix.
    chmod 2750 "$R/var/log/opgate"
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || true
    assert_not_contains "rerun leaves the setgid log dir alone" "$out" "fix /var/log/opgate"
    assert_eq "build 0710"   "$(stat -c '%a' "$R/var/lib/opgate-build")" "710"
    assert_contains "fresh install has the sealed SSH example" "$(cat "$R/etc/opgate/items.toml")" "[item.ssh-example]"
    assert_not_contains "fresh install leaves vault refs and preset disabled" "$(grep -E '^\[(item\.(ansible-vault|example-api-token)|preset\.deploy)\]' "$R/etc/opgate/items.toml" || true)" "["
    assert_eq "etc 0755"     "$(stat -c '%a' "$R/etc/opgate")" "755"
    assert_eq "admin 0755"   "$(stat -c '%a' "$R/usr/local/sbin/opgate-admin")" "755"
    assert_eq "sudoers 0440" "$(stat -c '%a' "$R/etc/sudoers.d/opgate")" "440"
    assert_eq "deploy home 0750" "$(stat -c '%a' "$R/var/lib/opgate-deploy")" "750"
    assert_eq "unit copied" "$(cat "$R/etc/systemd/system/opgate.service")" "$(cat "$DEPLOY/opgate.service")"
    assert_eq "admin copied" "$(cat "$R/usr/local/sbin/opgate-admin")" "$(cat "$ADMIN")"
    assert_eq "client symlink" "$(readlink "$R/usr/local/bin/opgate")" "/usr/local/libexec/opgate/opgate"
    assert_contains "authorized_keys example" "$(cat "$R/var/lib/opgate-deploy/.ssh/authorized_keys")" \
        '# restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA'
    assert_contains "sudoers validated" "$(stub_log)" "visudo -cf"
    assert_contains "users logged not run" "$out" "useradd"
    assert_contains "unit enabled" "$(stub_log)" "systemctl enable opgate.service"
    # Existing config is never overwritten; a second run has nothing to do.
    echo "mine = 1" > "$R/etc/opgate/opgate.toml"
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)"
    assert_not_contains "rerun keeps config" "$out" "/etc/opgate/opgate.toml"
    assert_not_contains "rerun keeps unit" "$out" "opgate.service"
    assert_not_contains "rerun keeps sudoers" "$out" "sudoers.d/opgate"
    assert_eq "config untouched" "$(cat "$R/etc/opgate/opgate.toml")" "mine = 1"
    teardown
}

test_unit_file() {
    local u d
    u="$(cat "$DEPLOY/opgate.service")"
    for d in Type=simple Sockets=opgate-admin.socket User=opgate Group=opgate-clients RuntimeDirectory=opgate RuntimeDirectoryMode=0750 \
             'ExecStart=/usr/local/libexec/opgate/opgate serve' "ExecReload=/bin/kill -HUP \$MAINPID" \
             Restart=on-failure NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
             PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectControlGroups=yes \
             RestrictSUIDSGID=yes RestrictNamespaces=yes LockPersonality=yes MemoryDenyWriteExecute=yes \
             'ReadWritePaths=/var/lib/opgate /var/log/opgate' \
             'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK' SystemCallArchitectures=native UMask=0077; do
        assert_contains "unit $d" "$u" $'\n'"$d"$'\n'
    done
    local socket
    socket="$(cat "$DEPLOY/opgate-admin.socket")"
    for d in ListenStream=/run/opgate-admin/admin.sock Service=opgate.service SocketUser=root SocketGroup=root SocketMode=0600 DirectoryMode=0700; do
        assert_contains "socket $d" "$socket" $'\n'"$d"$'\n'
    done
    assert_contains "unit empty bounding set" "$u" $'\nCapabilityBoundingSet=\n'
    assert_contains "unit no ambient caps" "$u" $'\nAmbientCapabilities=\n'
    assert_not_contains "unit no SupplementaryGroups" "$u" "SupplementaryGroups=opgate"
    assert_contains "sudoers line" "$(cat "$DEPLOY/sudoers.d-opgate")" "deploy ALL=(root) NOPASSWD: /usr/local/sbin/opgate-admin"
    assert_contains "vault-pass reason" "$(cat "$DEPLOY/opgate-vault-pass")" 'OPGATE_REASON="ansible vault password"'
    assert_contains "vault-pass exec" "$(cat "$DEPLOY/opgate-vault-pass")" "exec /usr/local/bin/opgate vault-pass"
}

test_unsafe_paths() {
    dsetup
    local out rc=0
    mkdir -p "$R/usr/local/sbin"
    chmod 0775 "$R/usr/local/sbin"
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses writable parent" "$rc" "2"
    assert_contains "installer reports writable parent" "$out" "/usr/local/sbin"
    assert_file_absent "no installer writes after unsafe parent" "$R/usr/local/sbin/opgate-admin"
    chmod 0755 "$R/usr/local/sbin"

    admin_tree; touch "$TMP/active"
    chmod 0775 "$R/usr/local/libexec"
    rc=0; out="$(bash "$ADMIN" status 2>&1)" || rc=$?
    assert_exit "admin refuses writable binary ancestor" "$rc" "2"
    assert_contains "admin reports writable ancestor" "$out" "/usr/local/libexec"
    assert_not_contains "unsafe binary never executed" "$(stub_log)" "opgate admin"
    chmod 0755 "$R/usr/local/libexec"

    chmod 0775 "$R/usr/local/go"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "admin refuses writable toolchain ancestor" "$rc" "2"
    assert_contains "admin reports writable toolchain ancestor" "$out" "/usr/local/go"
    chmod 0755 "$R/usr/local/go"

    mkdir -p "$TMP/alternate"
    mv "$R/etc/opgate" "$TMP/alternate/opgate"
    ln -s "$TMP/alternate/opgate" "$R/etc/opgate"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "admin refuses symlink ancestor" "$rc" "2"
    assert_contains "admin reports symlink ancestor" "$out" "unexpected symlink"
    assert_not_contains "unsafe path never reaches Git" "$(stub_log)" "git "
    teardown
}

test_existing_files_refused() {
    dsetup; admin_tree; touch "$TMP/active"
    local keys="$R/var/lib/opgate-deploy/.ssh/authorized_keys" out rc=0
    mkdir -p "${keys%/*}"
    printf '%s\n' 'ssh-ed25519 AAAA unrestricted' >"$keys"
    chmod 0640 "$keys"
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses unrestricted keys" "$rc" "2"
    assert_contains "installer reports key restrictions" "$out" "exact deploy restrictions"

    printf '%s\n' 'restrict,command="/usr/local/sbin/opgate-admin --ssh" ssh-ed25519 AAAA admin' >"$keys"
    chmod 0660 "$keys"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses group-writable keys" "$rc" "2"
    assert_contains "installer reports unsafe keys" "$out" "authorized_keys"
    chmod 0640 "$keys"

    chmod 0600 "$R/etc/opgate/opgate.toml"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses incorrect config mode" "$rc" "2"
    assert_contains "installer reports config mode" "$out" "opgate.toml must have mode 644"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "build source requires config mode 0644" "$rc" "2"
    assert_contains "admin reports config mode" "$out" "opgate.toml must have mode 644"
    assert_not_contains "unsafe build config never reaches Git" "$(stub_log)" "git "
    chmod 0644 "$R/etc/opgate/opgate.toml"

    mv "$R/etc/opgate/items.toml" "$TMP/items.toml"
    ln -s "$TMP/items.toml" "$R/etc/opgate/items.toml"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses symlinked config" "$rc" "2"
    assert_contains "installer reports symlinked config" "$out" "unexpected symlink"
    rc=0; out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)" || rc=$?
    assert_exit "admin refuses symlinked config target" "$rc" "2"
    assert_contains "admin reports symlinked config" "$out" "unexpected symlink"
    assert_eq "external config untouched" "$(cat "$TMP/items.toml")" "old = true"
    teardown
}

test_reused_deploy_account() {
    dsetup
    local out rc=0
    stub getent "case \"\$*\" in
        'passwd deploy'|'passwd 250'|'passwd') cat '$TMP/passwd';;
        'shadow deploy') cat '$TMP/shadow';;
        'group 250') cat '$TMP/group';;
        *) exit 2;;
    esac"
    stub id "if [[ \"\$*\" == '-G deploy' ]]; then echo 250; else exit 1; fi"
    printf '%s\n' 'deploy:x:250:250::/var/lib/opgate-deploy:/bin/sh' >"$TMP/passwd"
    printf '%s\n' 'deploy:x:250:' >"$TMP/group"
    printf '%s\n' 'deploy:hash:::::::' >"$TMP/shadow"
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses deploy with a password hash" "$rc" "2"
    assert_contains "installer reports deploy password state" "$out" "deploy password field"
    printf '%s\n' 'deploy:*:::::::' >"$TMP/shadow"
    printf '%s\n' 'other:x:250:' >"$TMP/group"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses deploy with wrong group" "$rc" "2"
    assert_contains "installer reports deploy group" "$out" "own primary group"
    printf '%s\n' 'deploy:x:250:' >"$TMP/group"
    printf '%s\n' 'deploy:x:1000:250::/var/lib/opgate-deploy:/bin/sh' >"$TMP/passwd"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer refuses deploy with regular UID" "$rc" "2"
    assert_contains "installer reports deploy UID" "$out" "system UID"
    printf '%s\n' 'deploy:x:250:250::/var/lib/opgate-deploy:/bin/sh' >"$TMP/passwd"
    rc=0; out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)" || rc=$?
    assert_exit "installer accepts restricted system account" "$rc" "0"
    assert_not_contains "existing deploy is reused" "$out" "create system user deploy"
    teardown
}

test_checkout_confinement() {
    dsetup; admin_tree; touch "$TMP/active"
    local clone="$R/var/lib/opgate-build/agent-gate" out rc=0
    mv "$clone/broker" "$TMP/outside"
    ln -s "$TMP/outside" "$clone/broker"
    out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "installer refuses broker path outside checkout" "$rc" "2"
    assert_contains "reports broker path escape" "$out" "must resolve inside"
    rm -- "$clone/broker"
    mv "$TMP/outside" "$clone/broker"
    touch "$TMP/outside"
    ln -s "$(realpath --relative-to="$clone/broker" "$TMP/outside")" "$clone/broker/escape"
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "installer refuses nested checkout escape" "$rc" "2"
    assert_contains "reports checkout symlink escape" "$out" "symlink escapes"
    rm -- "$clone/broker/escape"
    cat >"$TMP/mod.json" <<'EOF'
{
  "Replace": [
    {
      "New": {
        "Path": "../local",
        "Version": ""
      }
    }
  ]
}
EOF
    rc=0; out="$(bash "$ADMIN" install "$C1" 2>&1)" || rc=$?
    assert_exit "installer refuses local module replacement" "$rc" "2"
    assert_contains "reports local replacement" "$out" "local module replacement"
    assert_not_contains "rejected inputs never reach build" "$(stub_log)" "go build"
    teardown
}

test_stalled_upload() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/upload_fast_timeout"
    local pid writer rc=0
    mkfifo "$TMP/upload"
    bash "$ADMIN" config items <"$TMP/upload" >"$TMP/upload.out" 2>&1 &
    pid=$!
    exec {writer}>"$TMP/upload"
    printf 'partial' >&"$writer"
    await_file "$TMP/upload_reading"
    flock -n "$R/var/lib/opgate-build" /usr/bin/true || rc=$?
    assert_exit "unfinished upload leaves shared lock free" "$rc" "0"
    rc=0; wait "$pid" || rc=$?
    exec {writer}>&-
    assert_exit "unfinished upload times out" "$rc" "2"
    assert_contains "reports upload timeout" "$(cat "$TMP/upload.out")" "config input timed out"
    assert_eq "staging cleaned after timeout" "$(find "$R/var/lib/opgate-build/staged" -mindepth 1 -print)" ""
    assert_not_contains "timed out upload never validates" "$(stub_log)" "validate-config"
    teardown
}

await_file() {
    local i
    for ((i = 0; i < 100; i++)); do
        if [[ -e "$1" ]]; then return; fi
        /usr/bin/sleep 0.01
    done
    assert_contains "background test reached expected step" "" "$1"
}

test_request_cleanup() {
    dsetup; admin_tree; touch "$TMP/active" "$TMP/hold_consume"
    local out rc=0 pid
    bash "$ADMIN" reload >"$TMP/reload.out" 2>&1 &
    pid=$!
    await_file "$TMP/consuming"
    kill -TERM "$pid"
    wait "$pid" || rc=$?
    assert_exit "interrupted admin exits on TERM" "$rc" "143"
    assert_contains "interrupted admin cancels request" "$(stub_log)" "opgate admin cancel req-42"
    assert_not_contains "interrupted admin does not reload" "$(stub_log)" "systemctl reload"
    assert_eq "interrupted admin removes credential file" "$(find "$R/var/lib/opgate-build" -name 'redeem.*' -print)" ""

    printf 'not-required\n' >"$TMP/reply"
    rc=0; out="$(bash "$ADMIN" reload 2>&1)" || rc=$?
    assert_exit "reload requires a per-request credential" "$rc" "1"
    assert_contains "reload rejects enrolment exception" "$out" "malformed request response"
    rc=0; out="$(script -qec "bash '$ADMIN' enroll-code" /dev/null </dev/null 2>&1)" || rc=$?
    assert_exit "first enrol-code accepts not-required" "$rc" "0"
    assert_contains "initial enrol-code executes" "$out" "ran enroll-code"
    teardown
}

test_signal_during_request() {
    local reply rc pid child state
    for reply in missing received; do
        dsetup; admin_tree; touch "$TMP/active" "$TMP/hold_request"
        if [[ "$reply" == received ]]; then touch "$TMP/early_reply"; fi
        bash "$ADMIN" config items <<< 'new = true' >"$TMP/request.out" 2>&1 &
        pid=$!
        await_file "$TMP/request_pid"
        child="$(cat "$TMP/request_pid")"
        assert_eq "request reply file is private" "$(cat "$TMP/reply_mode")" "600"
        kill -TERM "$pid"
        rc=0; /usr/bin/timeout 3 /usr/bin/tail --pid="$pid" -s 0.02 -f /dev/null || rc=$?
        assert_exit "signal interrupts initial request with reply $reply" "$rc" "0"
        if [[ $rc -ne 0 ]]; then kill -KILL "$pid" "$child" 2>/dev/null || true; fi
        rc=0; wait "$pid" || rc=$?
        assert_exit "wrapper exits on TERM during request" "$rc" "143"
        state="$(ps -o stat= -p "$child" 2>/dev/null || true)"
        assert_eq "request CLI is no longer running" "${state%%Z*}" ""
        rc=0; flock -n "$R/var/lib/opgate-build" /usr/bin/true || rc=$?
        assert_exit "signal releases the config lock" "$rc" "0"
        if [[ "$reply" == received ]]; then
            assert_contains "cancels known request from reply file" "$(stub_log)" "admin cancel req-42"
        else
            assert_not_contains "no cancellation without an ID" "$(stub_log)" "admin cancel"
        fi
        assert_not_contains "no credential on signal" "$(cat "$TMP/request.out")" "$TOKEN"
        assert_eq "signal removes staged config and reply" "$(find "$R/var/lib/opgate-build/staged" -mindepth 1)" ""
        teardown
    done
}

test_systemd_active_cutover() {
    dsetup; admin_tree
    local out rc=0 units="$R/etc/systemd/system" marker="$R/var/lib/opgate-build/.systemd-reload"
    local cutover="stop opgate.service, start opgate-admin.socket, then start opgate.service" commands
    local outage="opgate may be down; rerun install.sh to resume"
    rm "$units/opgate-admin.socket"
    printf '[Service]\n# legacy service without socket activation\n' >"$units/opgate.service"
    touch "$TMP/active"
    out="$("$INSTALL" --owner someone --dry-run)"
    assert_contains "active legacy service cutover is in the confirmed plan" "$out" "$cutover"
    assert_not_contains "preview never stops active service" "$(stub_log)" "systemctl stop"

    touch "$TMP/socket_fails"
    out="$(printf 'yes\n' | script -qec "'$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "failed socket start stops the cutover" "$rc" "1"
    assert_contains "cutover plan shown on terminal" "$out" "$cutover"
    assert_contains "failed socket start reports outage" "$out" "$outage"
    assert_file_absent "old service has stopped" "$TMP/active"
    assert_not_contains "service never starts before socket" "$(stub_log)" "systemctl start opgate.service"
    assert_eq "failed cutover is pending" "$(test -d "$marker/cutover" && printf present)" "present"

    rm "$TMP/socket_fails"
    touch "$TMP/status_hangs"
    : >"$L"
    rc=0; out="$(printf 'yes\n' | script -qec "'$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "unresponsive admin status stops the cutover" "$rc" "1"
    assert_contains "retry cutover is confirmed while the service is stopped" "$out" "$cutover"
    assert_contains "unresponsive admin status reports outage" "$out" "$outage"
    assert_not_contains "unresponsive admin status prevents completion" "$out" "Done."
    assert_eq "service start succeeded before readiness check" "$(test -e "$TMP/active" && printf active)" "active"
    assert_contains "readiness polling has a 30-second total timeout" "$(stub_log)" "timeout --signal=KILL 30s"
    assert_contains "readiness calls the installed admin CLI" "$(stub_log)" "opgate admin status"
    assert_eq "unresponsive admin status preserves marker" "$(test -d "$marker/cutover" && printf present)" "present"

    rm "$TMP/status_hangs"
    touch "$TMP/status_retry"
    : >"$L"
    rc=0; out="$(printf 'yes\n' | script -qec "'$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "installer succeeds when the retried status responds" "$rc" "0"
    assert_contains "retry cutover is confirmed" "$out" "$cutover"
    commands="$(grep -E '^(systemctl (daemon-reload|enable|start|stop)|opgate admin status)' "$L")"
    assert_eq "controlled cutover sequence" "$commands" \
        $'systemctl daemon-reload\nsystemctl enable opgate.service opgate-admin.socket\nsystemctl stop opgate.service\nsystemctl start opgate-admin.socket\nsystemctl start opgate.service\nopgate admin status\nopgate admin status'
    assert_eq "socket-activated service is running" "$(test -e "$TMP/active" && printf active)" "active"
    assert_file_absent "successful cutover clears marker" "$marker"
    teardown
}

test_privileged_bash_startup() {
    dsetup
    local p rc
    printf 'touch %q\n' "$TMP/bash_env_read" >"$TMP/bash_env"
    for p in "$INSTALL" "$ADMIN" "$DEPLOY/opgate-vault-pass"; do
        assert_eq "privileged shebang for ${p##*/}" "$(head -1 "$p")" '#!/bin/bash -p'
    done
    for p in "$INSTALL" "$ADMIN"; do
        rc=0; BASH_ENV="$TMP/bash_env" "$p" >/dev/null 2>&1 || rc=$?
        assert_exit "direct ${p##*/} invocation checks arguments" "$rc" "2"
        assert_file_absent "direct ${p##*/} ignores Bash startup file" "$TMP/bash_env_read"
    done
    teardown
}

test_systemd_reload_retry() {
    dsetup; touch "$TMP/reload_fails"
    local out rc=0 marker="$R/var/lib/opgate-build/.systemd-reload"
    out="$(printf 'yes\n' | script -qec "bash '$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "failed systemd reload stops apply" "$rc" "1"
    assert_eq "failed reload preserves marker" "$(test -d "$marker" && printf present)" "present"
    rm "$TMP/reload_fails"
    : >"$L"
    rc=0; out="$(printf 'yes\n' | script -qec "bash '$INSTALL' --owner someone" /dev/null 2>&1)" || rc=$?
    assert_exit "installer retries failed daemon reload" "$rc" "0"
    assert_contains "retry called systemd" "$(stub_log)" "systemctl daemon-reload"
    assert_contains "retry enables both units" "$(stub_log)" "systemctl enable opgate.service opgate-admin.socket"
    assert_file_absent "successful retry clears marker" "$marker"
    teardown
}

test_shellcheck() {
    if ! command -v shellcheck >/dev/null 2>&1; then echo "note: shellcheck not installed, skipped"; return; fi
    local out rc
    rc=0; out="$(cd "$DEPLOY_REPO" && shellcheck -x "$ADMIN" "$INSTALL" "$DEPLOY/opgate-vault-pass" "$DEPLOY/opgate-deploy-common" 2>&1)" || rc=$?
    assert_exit "shellcheck clean" "$rc" "0"
    [[ $rc -eq 0 ]] || echo "$out"
}

test_ssh_refuses
test_ssh_allows
test_test_mode_guards
test_deploy_sudo_allowlist
test_deploy_enroll_token
test_deploy_enroll_cf_minter
test_deploy_enroll_gh_minter
test_enroll_gh_minter_local
test_install_bad_commit
test_build_source_rejected
test_install_consume_refuses
test_request_prints_page_link
test_install_approved
test_install_refuses_after_concurrent_change
test_install_survives_noop_run_during_wait
test_builder_mounts
test_build_artifact_checks
test_external_assembly_include
test_install_refuses_modified_modcache
test_install_head_mismatch
test_bootstrap_needs_tty
test_bootstrap_never_from_deploy
test_config
test_config_rollback_checks_copy_rename_and_reactivation
test_config_prf_transition_survives_lost_activation_reply
test_restart_reload_need_grant
test_enrolment_local_only
test_status
test_install_sh_guards
test_install_sh_dry_run
test_builder_preflight
test_install_sh_apply
test_unit_file
test_unsafe_paths
test_existing_files_refused
test_reused_deploy_account
test_checkout_confinement
test_stalled_upload
test_request_cleanup
test_signal_during_request
test_systemd_active_cutover
test_systemd_reload_retry
test_privileged_bash_startup
test_shellcheck
report
