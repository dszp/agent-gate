#!/usr/bin/env bash
# Tests for broker/deploy: install.sh, opgate-admin, the unit and sudoers files.
# Runs unprivileged: OPGATE_TEST=1 + OPGATE_ROOT=<temp root> make both scripts
# prefix every path and use the stubs on PATH (git, go, systemctl, sudo, visudo).
# Run: bash tests/opgate_deploy_test.sh
. "$(dirname "$0")/harness.sh"
DEPLOY="$REPO/broker/deploy"
ADMIN="$DEPLOY/opgate-admin"
INSTALL="$DEPLOY/install.sh"
C1="0123456789abcdef0123456789abcdef01234567"
C0="fedcba9876543210fedcba9876543210fedcba98"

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
    stub systemctl "if [[ \$1 == is-active ]]; then [[ -e '$TMP/active' ]]; exit; fi; exit 0"
}

# A built tree for opgate-admin: config, build dir, installed binary stub, go stub.
admin_tree() { # [build_source line]
    local bs="${1:-build_source = \"/srv/agent-gate\"}"
    mkdir -p "$R/etc/opgate" "$R/var/lib/opgate-build/agent-gate/broker" "$R/usr/local/libexec/opgate" "$R/usr/local/go/bin"
    chmod 0700 "$R/var/lib/opgate-build"
    printf 'op_bin = "/usr/bin/op"\n%s\nwait_max = "10m"\n' "$bs" > "$R/etc/opgate/opgate.toml"
    printf 'old = true\n' > "$R/etc/opgate/items.toml"
    # Installed binary stub: answers the admin protocol from files in $TMP.
    cat > "$R/usr/local/libexec/opgate/opgate" <<EOF
#!/usr/bin/env bash
echo "opgate \$*" >> "$L"
[[ \$1 == admin ]] || exit 64
case "\$2" in
  status) echo "daemon ok";;
  request) [[ "\$*" == *--subject-file* ]] && cp "\${@: -5:1}" "$TMP/subject.seen" 2>/dev/null
           echo "req-42";;
  consume) exit "\$(cat "$TMP/consume_rc" 2>/dev/null || echo 77)";;
  validate-config) exit "\$(cat "$TMP/validate_rc" 2>/dev/null || echo 0)";;
  *) cat > "$TMP/admin_stdin.\$2"; echo "ran \$2";;
esac
EOF
    echo "# OLD-BINARY" >> "$R/usr/local/libexec/opgate/opgate"
    chmod 0755 "$R/usr/local/libexec/opgate/opgate"
    # go stub: logs its environment, writes a fake binary to -o.
    cat > "$R/usr/local/go/bin/go" <<EOF
#!/usr/bin/env bash
echo "go \$* ENV:GOFLAGS=\$GOFLAGS GOTOOLCHAIN=\$GOTOOLCHAIN GOPROXY=\$GOPROXY CGO_ENABLED=\$CGO_ENABLED GOMODCACHE=\$GOMODCACHE PWD=\$PWD HOMEVAR=\$HOME" >> "$L"
while [[ \$# -gt 0 ]]; do [[ \$1 == -o ]] && { printf 'NEW-BINARY\n' > "\$2"; }; shift; done
EOF
    chmod 0755 "$R/usr/local/go/bin/go"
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
             'ssh-new example' 'enroll-pushover' "install ${C1^^}" 'Status' '--ssh' 'restart now'; do
        out="$(ssh_run "$c")"; rc=$?
        assert_exit "ssh refuses [$c]" "$rc" "2"
        assert_contains "ssh refuses msg [$c]" "$out" "refused"
    done
    assert_not_contains "ssh refusals never reach sudo" "$(stub_log)" "sudo"
    # No SSH_ORIGINAL_COMMAND at all (an interactive login attempt).
    out="$(bash "$ADMIN" --ssh </dev/null 2>&1)"; rc=$?
    assert_exit "ssh refuses unset command" "$rc" "2"
    out="$(SSH_ORIGINAL_COMMAND=status bash "$ADMIN" --ssh extra </dev/null 2>&1)"; rc=$?
    assert_exit "ssh refuses extra argv" "$rc" "2"
    teardown
}

test_ssh_allows() {
    dsetup
    local out rc
    out="$(ssh_run 'status')"; rc=$?
    assert_exit "ssh status allowed" "$rc" "0"
    assert_contains "ssh status re-execs sudo" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin status"
    ssh_run "install $C1" >/dev/null
    assert_contains "ssh install passes commit only" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin install $C1"
    ssh_run "config items" >/dev/null
    assert_contains "ssh config" "$(stub_log)" "sudo -n /usr/local/sbin/opgate-admin config items"
    ssh_run "restart" >/dev/null; ssh_run "reload" >/dev/null
    assert_contains "ssh restart" "$(stub_log)" "opgate-admin restart"
    assert_contains "ssh reload" "$(stub_log)" "opgate-admin reload"
    teardown
}

test_test_mode_guards() {
    dsetup
    local out rc
    out="$(OPGATE_ROOT='' bash "$ADMIN" status 2>&1)"; rc=$?
    assert_exit "test mode needs OPGATE_ROOT" "$rc" "2"
    out="$(env -u OPGATE_TEST bash "$ADMIN" status 2>&1)"; rc=$?
    assert_exit "non-root without test mode refused" "$rc" "2"
    assert_contains "non-root msg" "$out" "root"
    teardown
}

test_deploy_sudo_allowlist() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    out="$(SUDO_USER=deploy bash "$ADMIN" enroll-code </dev/null 2>&1)"; rc=$?
    assert_exit "deploy via sudo cannot enroll" "$rc" "2"
    out="$(SUDO_USER=deploy bash "$ADMIN" ssh-import example </dev/null 2>&1)"; rc=$?
    assert_exit "deploy via sudo cannot ssh-import" "$rc" "2"
    assert_not_contains "no admin op ran" "$(stub_log)" "opgate admin ssh-import"
    teardown
}

test_install_bad_commit() {
    dsetup; admin_tree
    local out rc
    out="$(bash "$ADMIN" install abc </dev/null 2>&1)"; rc=$?
    assert_exit "install abc refused" "$rc" "2"
    out="$(bash "$ADMIN" install "$C1" extra </dev/null 2>&1)"; rc=$?
    assert_exit "install extra arg refused" "$rc" "2"
    assert_not_contains "no git for bad commit" "$(stub_log)" "git"
    teardown
}

test_build_source_rejected() {
    local bs out rc
    for bs in 'build_source = "/srv/a\"b"' 'build_source = "/srv/a\\b"' 'build_source = "srv/rel"' \
              'build_source = "http://example.com/r.git"' 'build_source = "ext::sh -c id"' \
              'build_source = "/srv/a b"' $'build_source = "/a"\nbuild_source = "/b"' '# no build_source'; do
        dsetup; admin_tree "$bs"; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
        out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
        assert_exit "build_source refused [$bs]" "$rc" "2"
        assert_contains "build_source msg [$bs]" "$out" "build_source"
        assert_not_contains "no fetch [$bs]" "$(stub_log)" "fetch"
        teardown
    done
}

test_install_consume_refuses() {
    dsetup; admin_tree; touch "$TMP/active"; echo 77 > "$TMP/consume_rc"
    local out rc
    out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
    assert_exit "install not approved" "$rc" "77"
    assert_contains "prints request id" "$out" "req-42"
    assert_contains "points at the page" "$out" "approve on the opgate page"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    assert_file_absent "no installed-commit" "$R/var/lib/opgate-build/installed-commit"
    assert_file_absent "no .new left in libexec" "$R/usr/local/libexec/opgate/opgate.new"
    assert_not_contains "no restart" "$(stub_log)" "systemctl restart"
    assert_contains "polled the right key" "$(stub_log)" "opgate admin consume install:$C1:"
    # Denied (78) stops at once.
    echo 78 > "$TMP/consume_rc"; : > "$L"
    out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
    assert_exit "install denied" "$rc" "78"
    assert_eq "denied polls once" "$(grep -c 'admin consume' "$L")" "1"
    assert_contains "binary still unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    teardown
}

test_install_approved() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    echo "$C0" > "$R/var/lib/opgate-build/installed-commit"
    local out rc sha
    out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
    assert_exit "install approved" "$rc" "0"
    assert_eq "root's build installed" "$(cat "$R/usr/local/libexec/opgate/opgate")" "NEW-BINARY"
    assert_eq "binary mode" "$(stat -c '%a' "$R/usr/local/libexec/opgate/opgate")" "755"
    assert_eq "commit recorded" "$(cat "$R/var/lib/opgate-build/installed-commit")" "$C1"
    assert_contains "restarted" "$(stub_log)" "systemctl restart opgate"
    sha="$(printf 'NEW-BINARY\n' | sha256sum)"; sha="${sha%% *}"
    assert_contains "request carries commit+sha" "$(stub_log)" "admin request install --commit $C1"
    assert_contains "request sha" "$(stub_log)" "--sha256 $sha"
    assert_contains "consume key" "$(stub_log)" "admin consume install:$C1:$sha"
    local log; log="$(stub_log)"
    assert_contains "fetch by hash" "$log" "fetch --no-tags --quiet /srv/agent-gate $C1"
    assert_contains "hooks off" "$log" "core.hooksPath=/dev/null"
    assert_contains "detached checkout" "$log" "checkout --quiet --force --detach $C1"
    assert_contains "diff vs installed" "$log" "diff --stat $C0..$C1"
    assert_contains "go readonly" "$log" "GOFLAGS=-mod=readonly"
    assert_contains "go local toolchain" "$log" "GOTOOLCHAIN=local"
    assert_contains "go proxy" "$log" "GOPROXY=https://proxy.golang.org"
    assert_contains "go no cgo" "$log" "CGO_ENABLED=0"
    assert_contains "go root modcache" "$log" "GOMODCACHE=$R/var/lib/opgate-build/modcache"
    assert_contains "go trimpath" "$log" "build -trimpath -o $R/var/lib/opgate-build/opgate.new ./cmd/opgate"
    assert_contains "go runs in root's clone" "$log" "PWD=$R/var/lib/opgate-build/agent-gate/broker"
    assert_not_contains "subject escape stripped" "$(cat "$TMP/subject.seen" 2>/dev/null)" $'\033'
    assert_contains "subject sent" "$(cat "$TMP/subject.seen" 2>/dev/null)" "Add feature"
    assert_eq "clone dir mode" "$(stat -c '%a' "$R/var/lib/opgate-build/agent-gate")" "700"
    teardown
}

test_install_head_mismatch() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"; echo "$C0" > "$TMP/head"
    local out rc
    out="$(bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
    assert_exit "HEAD mismatch refused" "$rc" "1"
    assert_not_contains "no build on mismatch" "$(stub_log)" "go build"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    teardown
}

test_bootstrap_needs_tty() {
    dsetup; admin_tree   # daemon not active
    local out rc
    out="$(setsid -w bash "$ADMIN" install "$C1" </dev/null 2>&1)"; rc=$?
    assert_exit "bootstrap without tty refused" "$rc" "2"
    assert_contains "bootstrap msg" "$out" "terminal"
    assert_contains "binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    assert_not_contains "no request without daemon" "$(stub_log)" "admin request"
    # With a terminal: anything but "yes" refuses; "yes" installs.
    printf 'y\n' | script -qec "bash '$ADMIN' install $C1" /dev/null >/dev/null 2>&1
    assert_contains "y is not yes" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    out="$(printf 'yes\n' | script -qec "bash '$ADMIN' install $C1" /dev/null 2>&1)"; rc=$?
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
    out="$(printf 'yes\n' | SUDO_USER=deploy script -qec "bash '$ADMIN' install $C1" /dev/null 2>&1)"; rc=$?
    assert_exit "deploy bootstrap refused" "$rc" "2"
    assert_contains "deploy bootstrap binary unchanged" "$(cat "$R/usr/local/libexec/opgate/opgate")" "OLD-BINARY"
    out="$(printf 'yes\n' | SUDO_USER=deploy script -qec "bash '$ADMIN' restart" /dev/null 2>&1)"; rc=$?
    assert_exit "deploy start-while-down refused" "$rc" "2"
    assert_not_contains "no restart from deploy" "$(stub_log)" "systemctl restart"
    teardown
}

test_config() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    out="$(printf 'new = 1\n' | bash "$ADMIN" config passwd 2>&1)"; rc=$?
    assert_exit "config bad kind" "$rc" "2"
    out="$(head -c 70000 /dev/zero | tr '\0' a | bash "$ADMIN" config items 2>&1)"; rc=$?
    assert_exit "config too large" "$rc" "2"
    echo 1 > "$TMP/validate_rc"
    out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)"; rc=$?
    assert_exit "config invalid" "$rc" "1"
    rm "$TMP/validate_rc"; echo 77 > "$TMP/consume_rc"
    out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)"; rc=$?
    assert_exit "config not approved" "$rc" "77"
    assert_eq "config unchanged" "$(cat "$R/etc/opgate/items.toml")" "old = true"
    echo 0 > "$TMP/consume_rc"; : > "$L"
    out="$(printf 'new = 1\n' | bash "$ADMIN" config items 2>&1)"; rc=$?
    assert_exit "config approved" "$rc" "0"
    assert_eq "config written" "$(cat "$R/etc/opgate/items.toml")" "new = 1"
    assert_eq "config mode" "$(stat -c '%a' "$R/etc/opgate/items.toml")" "644"
    assert_contains "config request" "$(stub_log)" "admin request config --file items --diff-file"
    assert_contains "config validated by installed binary" "$(stub_log)" "admin validate-config --file"
    assert_contains "config reload" "$(stub_log)" "systemctl reload opgate"
    teardown
}

test_restart_reload_need_grant() {
    dsetup; admin_tree; touch "$TMP/active"; echo 77 > "$TMP/consume_rc"
    local out rc
    out="$(bash "$ADMIN" restart </dev/null 2>&1)"; rc=$?
    assert_exit "restart not approved" "$rc" "77"
    assert_not_contains "no restart" "$(stub_log)" "systemctl restart"
    echo 0 > "$TMP/consume_rc"
    out="$(bash "$ADMIN" reload </dev/null 2>&1)"; rc=$?
    assert_exit "reload approved" "$rc" "0"
    assert_contains "reload request" "$(stub_log)" "admin request admin --op reload"
    assert_contains "reload consume" "$(stub_log)" "admin consume admin:reload"
    assert_contains "reloaded" "$(stub_log)" "systemctl reload opgate"
    teardown
}

test_enrolment_local_only() {
    dsetup; admin_tree; touch "$TMP/active"; echo 0 > "$TMP/consume_rc"
    local out rc
    out="$(setsid -w bash "$ADMIN" ssh-import example /etc/shadow </dev/null 2>&1)"; rc=$?
    assert_exit "ssh-import path arg refused" "$rc" "2"
    out="$(printf 'tok\n' | setsid -w bash "$ADMIN" enroll-token acct set1 2>&1)"; rc=$?
    assert_exit "enroll without terminal refused" "$rc" "2"
    assert_not_contains "no enroll ran" "$(stub_log)" "admin enroll-token"
    out="$(script -qec "bash '$ADMIN' enroll-token 'a b' set1" /dev/null </dev/null 2>&1)"; rc=$?
    assert_exit "enroll bad account name" "$rc" "2"
    # On a terminal, approved: token goes on stdin, never argv.
    printf 'tok-secret\n' > "$TMP/tok"
    out="$(script -qec "bash '$ADMIN' enroll-token acct set1 < '$TMP/tok'" /dev/null </dev/null 2>&1)"; rc=$?
    assert_exit "enroll-token ok" "$rc" "0"
    assert_contains "enroll grant requested" "$(stub_log)" "admin request admin --op enroll-token"
    assert_contains "enroll ran" "$(stub_log)" "opgate admin enroll-token acct set1"
    assert_not_contains "token never in argv" "$(stub_log)" "tok-secret"
    assert_eq "token on stdin" "$(cat "$TMP/admin_stdin.enroll-token" 2>/dev/null)" "tok-secret"
    teardown
}

test_status() {
    dsetup; admin_tree; touch "$TMP/active"
    local out rc
    out="$(bash "$ADMIN" status </dev/null 2>&1)"; rc=$?
    assert_exit "status" "$rc" "0"
    assert_contains "status asks daemon" "$out" "daemon ok"
    assert_not_contains "status needs no grant" "$(stub_log)" "admin request"
    teardown
}

install_paths=(/var/lib/opgate /var/log/opgate /var/lib/opgate-build /etc/opgate /usr/local/libexec/opgate
               /var/lib/opgate-deploy /var/lib/opgate-deploy/.ssh/authorized_keys
               /etc/systemd/system/opgate.service /usr/local/sbin/opgate-admin /etc/sudoers.d/opgate
               /usr/local/bin/opgate-vault-pass /usr/local/bin/opgate /etc/opgate/opgate.toml /etc/opgate/items.toml)

test_install_sh_guards() {
    dsetup
    local out rc
    out="$(bash "$INSTALL" --dry-run 2>&1)"; rc=$?
    assert_exit "owner required" "$rc" "2"
    out="$(bash "$INSTALL" --owner someone --yes 2>&1)"; rc=$?
    assert_exit "--yes refused" "$rc" "2"
    out="$(bash "$INSTALL" --owner 'bad;name' --dry-run 2>&1)"; rc=$?
    assert_exit "bad owner refused" "$rc" "2"
    out="$(env -u OPGATE_TEST bash "$INSTALL" --owner someone --dry-run 2>&1)"; rc=$?
    assert_exit "install.sh needs root" "$rc" "2"
    teardown
}

test_install_sh_dry_run() {
    dsetup
    local out rc p
    out="$(bash "$INSTALL" --owner someone --dry-run 2>&1)"; rc=$?
    assert_exit "dry-run exit" "$rc" "0"
    for p in "${install_paths[@]}"; do assert_contains "dry-run lists $p" "$out" "$p"; done
    assert_contains "dry-run user opgate" "$out" "create system user opgate"
    assert_contains "dry-run user deploy" "$out" "create system user deploy"
    assert_contains "dry-run group" "$out" "create group opgate-clients"
    assert_contains "dry-run owner join" "$out" "add someone to opgate-clients"
    assert_contains "dry-run visudo" "$out" "visudo -cf"
    assert_eq "dry-run changed nothing" "$(find "$R" -mindepth 1 | wc -l)" "0"
    assert_eq "dry-run ran no tools" "$(stub_log)" ""
    teardown
}

test_install_sh_apply() {
    dsetup
    local out rc p
    out="$(setsid -w bash "$INSTALL" --owner someone </dev/null 2>&1)"; rc=$?
    assert_exit "install without tty refused" "$rc" "2"
    assert_eq "no-tty changed nothing" "$(find "$R" -mindepth 1 | wc -l)" "0"
    out="$(printf 'yes\n' | script -qec "bash '$INSTALL' --owner someone" /dev/null 2>&1)"; rc=$?
    assert_exit "install apply" "$rc" "0"
    for p in "${install_paths[@]}"; do
        if [[ -e "$R$p" || -L "$R$p" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL install created $p"; fi
    done
    assert_eq "state 0700"   "$(stat -c '%a' "$R/var/lib/opgate")" "700"
    assert_eq "log 0750"     "$(stat -c '%a' "$R/var/log/opgate")" "750"
    assert_eq "build 0700"   "$(stat -c '%a' "$R/var/lib/opgate-build")" "700"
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
    for d in Type=simple User=opgate Group=opgate RuntimeDirectory=opgate RuntimeDirectoryMode=0750 \
             'ExecStart=/usr/local/libexec/opgate/opgate serve' 'ExecReload=/bin/kill -HUP $MAINPID' \
             Restart=on-failure NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
             PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectControlGroups=yes \
             RestrictSUIDSGID=yes RestrictNamespaces=yes LockPersonality=yes MemoryDenyWriteExecute=yes \
             'ReadWritePaths=/var/lib/opgate /var/log/opgate' \
             'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK' SystemCallArchitectures=native UMask=0077; do
        assert_contains "unit $d" "$u" $'\n'"$d"$'\n'
    done
    assert_contains "unit empty bounding set" "$u" $'\nCapabilityBoundingSet=\n'
    assert_contains "unit no ambient caps" "$u" $'\nAmbientCapabilities=\n'
    assert_not_contains "unit no SupplementaryGroups" "$u" "SupplementaryGroups=opgate"
    assert_contains "sudoers line" "$(cat "$DEPLOY/sudoers.d-opgate")" "deploy ALL=(root) NOPASSWD: /usr/local/sbin/opgate-admin"
    assert_contains "vault-pass reason" "$(cat "$DEPLOY/opgate-vault-pass")" 'OPGATE_REASON="ansible vault password"'
    assert_contains "vault-pass exec" "$(cat "$DEPLOY/opgate-vault-pass")" "exec /usr/local/bin/opgate vault-pass"
}

test_shellcheck() {
    if ! command -v shellcheck >/dev/null 2>&1; then echo "note: shellcheck not installed, skipped"; return; fi
    local out rc
    out="$(shellcheck "$ADMIN" "$INSTALL" "$DEPLOY/opgate-vault-pass" 2>&1)"; rc=$?
    assert_exit "shellcheck clean" "$rc" "0"
    [[ $rc -eq 0 ]] || echo "$out"
}

test_ssh_refuses
test_ssh_allows
test_test_mode_guards
test_deploy_sudo_allowlist
test_install_bad_commit
test_build_source_rejected
test_install_consume_refuses
test_install_approved
test_install_head_mismatch
test_bootstrap_needs_tty
test_bootstrap_never_from_deploy
test_config
test_restart_reload_need_grant
test_enrolment_local_only
test_status
test_install_sh_guards
test_install_sh_dry_run
test_install_sh_apply
test_unit_file
test_shellcheck
report
