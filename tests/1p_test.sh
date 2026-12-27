#!/usr/bin/env bash
# Dependency-free harness for bin/1p. Stubs op/systemd on a temp PATH,
# points HOME + XDG_RUNTIME_DIR at temp dirs. Run: bash tests/1p_test.sh
set -uo pipefail
. "$(dirname "$0")/sandbox.sh"
ONEP="${ONEP:-$GATE_SANDBOX/bin/1p}"
PASS=0; FAIL=0

setup() {
    TMP="$(mktemp -d)"
    export HOME="$TMP/home"; export XDG_RUNTIME_DIR="$TMP/run"
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$TMP/bin"
    # Unset every knob a developer's shell might carry in (mirrors harness.sh).
    unset GATE_SSH_KEY GATE_SSH_SOCK GATE_OP_BIN GATE_DEFAULT_TIMEOUT GATE_OP_READ_TIMEOUT GATE_OWNER \
          GATE_RT_BASE GATE_DIR GATE_1P_RT GATE_PASSPHRASE GATE_1P_PASSPHRASE OP_BIN \
          CLAUDE_UNLOCK_TIMEOUT CLAUDE_1P_TIMEOUT CLAUDE_1P_PASSPHRASE 2>/dev/null
    # stub op: log argv + token, answer whoami/read from env/log
    cat > "$TMP/bin/op" <<'OP'
#!/usr/bin/env bash
echo "TOKEN=${OP_SERVICE_ACCOUNT_TOKEN:-} ARGS=$*" >> "$XDG_RUNTIME_DIR/op.log"
case "$1" in
  whoami) echo "op-whoami-ok token=${OP_SERVICE_ACCOUNT_TOKEN:-none}";;
  read)   echo "SECRET_FOR:$2";;
  *)      echo "op-ran:$*";;
esac
OP
    # stubs that must never really schedule/talk to systemd in tests
    printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/systemd-run"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/systemctl"
    chmod +x "$TMP/bin/op" "$TMP/bin/systemd-run" "$TMP/bin/systemctl"
    export PATH="$TMP/bin:$PATH"
    export GATE_OP_BIN="$TMP/bin/op"   # 1p reads via $GATE_OP_BIN (real op in prod); tests use the stub
    # The sandbox copy's opgate locations live under OPGATE_TEST_DIR, absent
    # until a test creates them, so the legacy tests never see a real broker.
    unset OPGATE_SOCKET; gate_sandbox_reset
}
teardown() { rm -rf "$TMP"; }

run() { bash "$ONEP" "$@"; }   # captures nothing; caller redirects

assert_eq()      { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: expected [$3] got [$2]"; fi; }
assert_contains(){ if [[ "$2" == *"$3"* ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: [$2] missing [$3]"; fi; }
assert_not_contains(){ if [[ "$2" != *"$3"* ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: output contains [$3]"; fi; }
assert_exit()    { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: exit expected $3 got $2"; fi; }

test_help() {
    setup
    out="$(run help)"; rc=$?
    assert_exit "help exit" "$rc" "0"
    assert_contains "help text" "$out" "1p unlock"
    assert_contains "help no raw code" "$out" "1p status"
    assert_contains "help includes title line" "$out" "1p — scoped, passphrase-gated, auto-expiring, allowlisted access to 1Password"
    if [[ "$out" == *"set -uo pipefail"* ]]; then FAIL=$((FAIL+1)); echo "FAIL help leaks raw code"; else PASS=$((PASS+1)); fi
    teardown
}

test_status_empty() {
    setup
    out="$(run status)"; rc=$?
    assert_exit "status-empty exit" "$rc" "1"
    assert_contains "status-empty text" "$out" "No profiles enrolled"
    teardown
}

test_parse_timeout_default() {
    setup
    # unlock with no profiles must fail cleanly (exercised more in Task 3)
    out="$(run unlock 2>&1)"; rc=$?
    assert_exit "unlock-no-profiles exit" "$rc" "2"
    assert_contains "unlock-no-profiles text" "$out" "no profiles enrolled"
    teardown
}

test_enroll_writes_encrypted() {
    setup
    printf 'Agent-Test\nops_testtoken123\n' | GATE_1P_PASSPHRASE=pw run enroll acme >/dev/null
    rc=$?
    assert_exit "enroll exit" "$rc" "0"
    assert_eq "enroll file mode" "$(stat -c '%a' "$HOME/.config/agent-gate/1p/acme.enc")" "600"
    # decrypt it back and confirm the blob
    blob="$(GATE_1P_PASSPHRASE=pw openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
            -pass env:GATE_1P_PASSPHRASE -in "$HOME/.config/agent-gate/1p/acme.enc")"
    assert_contains "enroll blob tag"   "$blob" "OPSAv2"
    assert_contains "enroll blob vault" "$blob" "vaults=Agent-Test"
    assert_contains "enroll blob token" "$blob" "token=ops_testtoken123"
    teardown
}

test_enroll_rejects_bad_token() {
    setup
    out="$(printf 'Agent-Test\nnot-a-token\n' | GATE_1P_PASSPHRASE=pw run enroll acme 2>&1)"; rc=$?
    assert_exit "enroll bad-token exit" "$rc" "2"
    assert_contains "enroll bad-token text" "$out" "ops_"
    teardown
}

_enroll() { printf '%s\n%s\n' "$1" "$2" | GATE_1P_PASSPHRASE="${3:-pw}" run enroll "$4" >/dev/null; }

test_unlock_writes_tmpfs() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(GATE_1P_PASSPHRASE=pw run unlock acme 15m 2>&1)"; rc=$?
    assert_exit "unlock exit" "$rc" "0"
    assert_eq "token present" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token")" "ops_tok1"
    assert_eq "token mode" "$(stat -c '%a' "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token")" "600"
    assert_contains "meta vaults" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/meta")" "vaults=Agent-Test"
    # expiry ~ now + 900s
    now=$(date +%s); exp=$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/expiry")
    [[ "$exp" -gt $((now+800)) && "$exp" -lt $((now+1000)) ]] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "FAIL expiry window: $exp vs $now"; }
    teardown
}

test_unlock_passphrase_from_fd() { # the dispatcher hands over a passphrase it already read
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(GATE_PASSPHRASE_FD=3 run unlock acme 15m 3<<<"pw" 2>&1 </dev/null)"; rc=$?
    assert_exit "fd unlock exit" "$rc" "0"
    assert_eq "fd token" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token")" "ops_tok1"
    out="$(GATE_PASSPHRASE_FD=x run unlock acme 15m 2>&1 </dev/null)"; rc=$?
    assert_exit "bad fd rejected" "$rc" "2"
    teardown
}

test_unlock_wrong_passphrase() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(GATE_1P_PASSPHRASE=WRONG run unlock acme 15m 2>&1)"; rc=$?
    assert_exit "unlock wrong-pass exit" "$rc" "1"
    assert_contains "unlock wrong-pass text" "$out" "NOT unlocked"
    [[ -e "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token" ]] && { FAIL=$((FAIL+1)); echo "FAIL token written on wrong pass"; } || PASS=$((PASS+1))
    teardown
}

test_unlock_partial_write_scrubs_token() { # token write succeeds, expiry write fails
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    rt="$XDG_RUNTIME_DIR/agent-gate/1p/acme"; mkdir -p "$rt/expiry"
    out="$(GATE_1P_PASSPHRASE=pw run unlock acme 15m 2>"$TMP/err_pw")"; rc=$?
    assert_exit "unlock partial write exit" "$rc" "1"
    assert_contains "unlock partial write stderr" "$(cat "$TMP/err_pw")" "cannot write"
    [[ -e "$rt/token" ]] && { FAIL=$((FAIL+1)); echo "FAIL unlock partial write: token left behind"; } || PASS=$((PASS+1))
    teardown
}

test_unlock_write_fails_closed() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(GATE_1P_RT=/proc/nope GATE_1P_PASSPHRASE=pw run unlock acme 15m 2>"$TMP/err_wf")"; rc=$?
    assert_exit "unlock write fails-closed exit" "$rc" "1"
    if [[ "$out" == *"Unlocked"* ]]; then FAIL=$((FAIL+1)); echo "FAIL unlock write fails-closed: stdout has Unlocked: [$out]"; else PASS=$((PASS+1)); fi
    assert_contains "unlock write fails-closed stderr" "$(cat "$TMP/err_wf")" "cannot write"
    teardown
}

test_unlock_rejects_unknown_arg() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(GATE_1P_PASSPHRASE=pw run unlock notaprofile 2>&1)"; rc=$?
    assert_exit "unlock unknown-arg exit" "$rc" "2"
    assert_contains "unlock unknown-arg text" "$out" "'notaprofile' is not an enrolled profile or a timeout (profiles: acme)"
    teardown
}

test_unlock_single_default_profile() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock >/dev/null 2>&1; rc=$?
    assert_exit "unlock default-single exit" "$rc" "0"
    assert_eq "default token" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token")" "ops_tok1"
    teardown
}

test_status_unlocked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run status)"; rc=$?
    assert_exit "status-unlocked exit" "$rc" "0"
    assert_contains "status-unlocked text" "$out" "UNLOCKED — acme (Agent-Test)"
    teardown
}

test_lock_scrubs() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    run lock acme >/dev/null; rc=$?
    assert_exit "lock exit" "$rc" "0"
    [[ -e "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token" ]] && { FAIL=$((FAIL+1)); echo "FAIL token survived lock"; } || PASS=$((PASS+1))
    out="$(run status)"; assert_contains "status after lock" "$out" "LOCKED   — acme"
    teardown
}

test_lock_all() {
    setup
    _enroll "V1" "ops_a" pw acme
    _enroll "V2" "ops_b" pw beta
    GATE_1P_PASSPHRASE=pw run unlock all 15m >/dev/null 2>&1
    run lock >/dev/null
    [[ -e "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token" || -e "$XDG_RUNTIME_DIR/agent-gate/1p/beta/token" ]] \
        && { FAIL=$((FAIL+1)); echo "FAIL lock-all left a token"; } || PASS=$((PASS+1))
    teardown
}

test_lock_rejects_invalid_profile() {
    setup
    out="$(run lock '../x' 2>&1)"; rc=$?
    assert_exit "lock traversal exit" "$rc" "2"
    assert_contains "lock traversal text" "$out" "invalid profile"
    teardown
}

test_expiry_not_evaluated() { # a crafted expiry file is read as data, never as arithmetic
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    printf 'a[$(touch %s/pwned)]' "$TMP" > "$XDG_RUNTIME_DIR/agent-gate/1p/acme/expiry"
    out="$(run status 2>&1)"
    assert_contains "crafted expiry is locked" "$out" "LOCKED   — acme"
    [[ -e "$TMP/pwned" ]] && { FAIL=$((FAIL+1)); echo "FAIL expiry file was evaluated"; } || PASS=$((PASS+1))
    teardown
}

test_read_locked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(run read op://Agent-Test/x/y 2>&1)"; rc=$?
    assert_exit "read-locked exit" "$rc" "3"
    assert_contains "read-locked text" "$out" "LOCKED"
    teardown
}

test_read_injects_token() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run read op://Agent-Test/db/password)"; rc=$?
    assert_exit "read exit" "$rc" "0"
    assert_contains "read output" "$out" "SECRET_FOR:op://Agent-Test/db/password"
    assert_contains "token injected" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_tok1"
    teardown
}

test_blocked_verb() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    : > "$XDG_RUNTIME_DIR/op.log"
    # run/signin/vault (dangerous top-level) + bad item/document subverbs are all blocked,
    # exit 2, and must NEVER reach op.
    for bad in "run env" "signin" "vault list" "service-account list" "item bogus" "document bogus" "environment bogus"; do
        out="$(run $bad 2>&1)"; rc=$?
        assert_exit "blocked '$bad' exit" "$rc" "2"
        assert_contains "blocked '$bad' text" "$out" "blocked by 1p gate"
    done
    if [[ -s "$XDG_RUNTIME_DIR/op.log" ]]; then
        FAIL=$((FAIL+1)); echo "FAIL op ran a blocked verb: $(cat "$XDG_RUNTIME_DIR/op.log")"
    else PASS=$((PASS+1)); fi
    teardown
}

test_write_verbs_allowed() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    # item/document CRUD + environment read reach op with the token injected (single unlocked profile)
    for v in "item create --category login --title X" "item edit X foo=bar" "item delete X" \
             "document create ./f" "document delete Y" "environment read envid"; do
        : > "$XDG_RUNTIME_DIR/op.log"
        out="$(run $v 2>&1)"; rc=$?
        assert_exit "allowed '$v' exit" "$rc" "0"
        assert_contains "allowed '$v' injected token" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_tok1"
    done
    teardown
}

test_item_get_allowed() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run item list --vault Agent-Test)"; rc=$?
    assert_exit "item-list exit" "$rc" "0"
    assert_contains "item-list ran" "$out" "op-ran:item list"
    teardown
}

test_routing_by_vault() {
    setup
    _enroll "Agent-A" "ops_a" pw acme
    _enroll "Agent-B" "ops_b" pw beta
    GATE_1P_PASSPHRASE=pw run unlock all 15m >/dev/null 2>&1
    : > "$XDG_RUNTIME_DIR/op.log"
    run read op://Agent-B/x/y >/dev/null; rc=$?
    assert_exit "route exit" "$rc" "0"
    assert_contains "routed to B token" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_b"
    teardown
}

test_routing_ambiguous_requires_p() {
    setup
    _enroll "Agent-A" "ops_a" pw acme
    _enroll "Agent-B" "ops_b" pw beta
    GATE_1P_PASSPHRASE=pw run unlock all 15m >/dev/null 2>&1
    out="$(run inject 2>&1)"; rc=$?   # vault-less routed verb, 2 unlocked -> must disambiguate
    assert_exit "ambiguous exit" "$rc" "2"
    assert_contains "ambiguous text" "$out" "specify -p"
    # explicit -p resolves it
    out2="$(run -p acme whoami)"; rc2=$?
    assert_exit "forced -p exit" "$rc2" "0"
    assert_contains "forced -p token" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_a"
    teardown
}

test_whoami_all_when_multiple() {
    setup
    _enroll "Agent-A" "ops_a" pw acme
    _enroll "Agent-B" "ops_b" pw beta
    GATE_1P_PASSPHRASE=pw run unlock all 15m >/dev/null 2>&1
    out="$(run whoami 2>&1)"; rc=$?   # no -p, 2 unlocked -> show all
    assert_exit "whoami-all exit" "$rc" "0"
    assert_contains "whoami-all header A" "$out" "== acme =="
    assert_contains "whoami-all header B" "$out" "== beta =="
    assert_contains "whoami-all token A" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_a"
    assert_contains "whoami-all token B" "$(cat "$XDG_RUNTIME_DIR/op.log")" "TOKEN=ops_b"
    teardown
}

test_lock_shred_fallback() {
    setup
    # stub shred that always fails (simulates missing/broken shred binary)
    printf '#!/usr/bin/env bash\nexit 1\n' > "$TMP/bin/shred"
    chmod +x "$TMP/bin/shred"
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    run lock acme >/dev/null; rc=$?
    assert_exit "lock shred-fail exit" "$rc" "0"
    [[ -e "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token" ]] \
        && { FAIL=$((FAIL+1)); echo "FAIL token survived lock when shred fails"; } || PASS=$((PASS+1))
    teardown
}

test_enroll_rejects_invalid_profile_name() {
    setup
    out="$(printf 'Agent-Test\nops_testtoken123\n' | GATE_1P_PASSPHRASE=pw run enroll 'a/b' 2>&1)"; rc=$?
    assert_exit "enroll invalid-profile exit" "$rc" "2"
    assert_contains "enroll invalid-profile text" "$out" "invalid profile"
    shopt -s nullglob
    local -a leaked=("$XDG_CONFIG_HOME/agent-gate/1p"/*.enc)
    shopt -u nullglob
    [[ "${#leaked[@]}" -eq 0 ]] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "FAIL enroll invalid-profile created file(s): ${leaked[*]}"; }
    teardown
}

test_force_profile_rejects_traversal() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run -p '../x' whoami 2>&1)"; rc=$?
    assert_exit "force traversal exit" "$rc" "2"
    assert_contains "force traversal text" "$out" "invalid profile"
    teardown
}

test_internal_token_unlocked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run internal-token acme)"; rc=$?
    assert_exit "internal-token unlocked exit" "$rc" "0"
    assert_eq "internal-token value" "$out" "ops_tok1"
    teardown
}
test_internal_token_locked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(run internal-token acme 2>&1)"; rc=$?
    assert_exit "internal-token locked exit" "$rc" "3"
    [[ -z "$out" || "$out" != *ops_* ]] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "FAIL internal-token leaked while locked"; }
    teardown
}

test_profiles_lists_enrolled() {
    setup
    _enroll "Agent-A" "ops_a" pw acme
    _enroll "Agent-B" "ops_b" pw beta
    out="$(run _profiles)"; rc=$?
    assert_exit "_profiles exit" "$rc" "0"
    assert_contains "_profiles has acme" "$out" "acme"
    assert_contains "_profiles has beta" "$out" "beta"
    teardown
}

test_vaults_unlocked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    out="$(run _vaults acme)"; rc=$?
    assert_exit "_vaults unlocked exit" "$rc" "0"
    assert_eq "_vaults value" "$out" "Agent-Test"
    teardown
}
test_vaults_locked() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(run _vaults acme 2>&1)"; rc=$?
    assert_exit "_vaults locked exit" "$rc" "1"
    assert_eq "_vaults locked empty stdout" "$out" ""
    teardown
}

test_unlock_all_by_default() {
    setup
    _enroll "Agent-A" "ops_a" pw acme
    _enroll "Agent-B" "ops_b" pw beta
    out="$(GATE_1P_PASSPHRASE=pw run unlock 15m 2>&1)"; rc=$?
    assert_exit "bare-unlock-all exit" "$rc" "0"
    assert_eq "bare-unlock A token" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token" 2>/dev/null)" "ops_a"
    assert_eq "bare-unlock B token" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/beta/token" 2>/dev/null)" "ops_b"
    teardown
}

# ---- opgate routing ---------------------------------------------------------
# with_opgate: a socket at the production path (owned by this user, which the
# sandbox treats as the opgate user) and a fake client at the installed path.
# The fake records argv one per line, the socket it was handed, and whether it
# saw a token.
SOCK_UP='import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])'
with_opgate() {
    mkdir -p "$OPGATE_TEST_DIR"
    python3 -c "$SOCK_UP" "$OPGATE_TEST_DIR/opgate.sock"
    cat > "$OPGATE_TEST_CLIENT" <<'OPG'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$XDG_RUNTIME_DIR/opgate.argv"
echo "TOKEN=${OP_SERVICE_ACCOUNT_TOKEN:-none}" > "$XDG_RUNTIME_DIR/opgate.env"
echo "SOCKET=${OPGATE_SOCKET:-}" >> "$XDG_RUNTIME_DIR/opgate.env"
echo "opgate-ran"
exit "${FAKE_OPGATE_RC:-0}"
OPG
    chmod +x "$OPGATE_TEST_CLIENT"
}
opgate_argv() { cat "$XDG_RUNTIME_DIR/opgate.argv" 2>/dev/null; }
not_routed() { # <label>
    [[ -e "$XDG_RUNTIME_DIR/opgate.argv" ]] && { FAIL=$((FAIL+1)); echo "FAIL $1: reached opgate"; } || PASS=$((PASS+1))
}

test_opgate_read_routes() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1   # a legacy token is live
    with_opgate
    out="$(run read op://x/y/z)"; rc=$?
    assert_exit "opgate read exit" "$rc" "0"
    assert_eq "opgate read stdout" "$out" "opgate-ran"
    assert_eq "opgate read argv" "$(opgate_argv)" $'read\nop://x/y/z'
    assert_eq "opgate read env" "$(cat "$XDG_RUNTIME_DIR/opgate.env")" $'TOKEN=none\nSOCKET='"$OPGATE_TEST_DIR/opgate.sock"
    [[ -s "$XDG_RUNTIME_DIR/op.log" ]] && { FAIL=$((FAIL+1)); echo "FAIL op ran while opgate is present"; } || PASS=$((PASS+1))
    teardown
}

test_opgate_1p_off_uses_old_gate() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    with_opgate
    mkdir -p "$XDG_CONFIG_HOME/agent-gate"
    printf 'GATE_1P_OPGATE=off\n' >> "$XDG_CONFIG_HOME/agent-gate/config"
    run read op://x/y/z >/dev/null 2>&1
    not_routed "GATE_1P_OPGATE=off read"
    [[ -s "$XDG_RUNTIME_DIR/op.log" ]] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "FAIL GATE_1P_OPGATE=off: old op path not used"; }
    teardown
}

test_opgate_args_unchanged() {
    setup
    with_opgate
    run item get "My Item" --vault "Two Words" '--fields=a,b' >/dev/null; rc=$?
    assert_exit "opgate item exit" "$rc" "0"
    assert_eq "opgate item argv" "$(opgate_argv)" $'item\nget\nMy Item\n--vault\nTwo Words\n--fields=a,b'
    for v in inject whoami document environment; do
        run "$v" a >/dev/null
        assert_eq "opgate routes $v" "$(opgate_argv)" "$v"$'\na'
    done
    FAKE_OPGATE_RC=77 run read --wait 3m op://v/i/f >/dev/null; rc=$?
    assert_exit "opgate exit status passes through" "$rc" "77"
    assert_eq "opgate --wait passes through" "$(opgate_argv)" $'read\n--wait\n3m\nop://v/i/f'
    teardown
}

test_opgate_profile_becomes_account() {
    setup
    with_opgate
    run -p acme read op://x/y/z >/dev/null; rc=$?
    assert_exit "opgate -p exit" "$rc" "0"
    assert_eq "opgate -p argv" "$(opgate_argv)" $'read\n--account\nacme\nop://x/y/z'
    run --profile acme item list --vault V >/dev/null
    assert_eq "opgate --profile argv" "$(opgate_argv)" $'item\n--account\nacme\nlist\n--vault\nV'
    # The wrapper keeps every other argument intact; repeated selectors are
    # the client's to refuse (broker/internal/client), so a title that reads
    # "--account" still reaches it as data.
    run -p acme item create --title --account >/dev/null
    assert_eq "opgate -p keeps a flag-like value" "$(opgate_argv)" $'item\n--account\nacme\ncreate\n--title\n--account'
    run read --account other op://x/y/z >/dev/null   # --account alone is fine
    assert_eq "opgate --account alone" "$(opgate_argv)" $'read\n--account\nother\nop://x/y/z'
    teardown
}

test_opgate_ignores_path_and_bad_override() {
    setup
    with_opgate
    printf '#!/usr/bin/env bash\ntouch "$XDG_RUNTIME_DIR/path-opgate-ran"\n' > "$TMP/bin/opgate"; chmod +x "$TMP/bin/opgate"
    # an override that does not pass the check cannot hide the production broker
    OPGATE_SOCKET="$TMP/elsewhere/none.sock" run read op://x/y/z >/dev/null 2>&1; rc=$?
    assert_exit "bad override still routes exit" "$rc" "0"
    assert_contains "bad override: client gets the production socket" "$(cat "$XDG_RUNTIME_DIR/opgate.env")" "SOCKET=$OPGATE_TEST_DIR/opgate.sock"
    [[ -e "$XDG_RUNTIME_DIR/path-opgate-ran" ]] && { FAIL=$((FAIL+1)); echo "FAIL PATH opgate was executed"; } || PASS=$((PASS+1))
    # a stat shadowed on PATH cannot make the production socket look foreign
    printf '#!/usr/bin/env bash\necho nobody\n' > "$TMP/bin/stat"; chmod +x "$TMP/bin/stat"
    out="$(run read op://x/y/z 2>&1)"; rc=$?
    assert_exit "shadowed stat still routes exit" "$rc" "0"
    assert_eq "shadowed stat still routes" "$out" "opgate-ran"
    rm -f "$TMP/bin/stat"
    # relative and abstract-looking overrides are ignored, never narrowed to
    # Both names exist as eligible filesystem sockets in the working directory,
    # so only the absolute-path rule can explain falling back to production.
    python3 -c "$SOCK_UP" "$TMP/rel.sock"; python3 -c "$SOCK_UP" "$TMP/@rel.sock"
    for bad in rel.sock @rel.sock; do
        rm -f "$XDG_RUNTIME_DIR/opgate.env"
        (cd "$TMP" && OPGATE_SOCKET="$bad" bash "$ONEP" read op://x/y/z >/dev/null 2>&1); rc=$?
        assert_exit "override '$bad' exit" "$rc" "0"
        assert_contains "override '$bad' ignored" "$(cat "$XDG_RUNTIME_DIR/opgate.env" 2>/dev/null)" "SOCKET=$OPGATE_TEST_DIR/opgate.sock"
    done
    # control: the same socket given by absolute path is accepted
    rm -f "$XDG_RUNTIME_DIR/opgate.env"
    OPGATE_SOCKET="$TMP/@rel.sock" run read op://x/y/z >/dev/null 2>&1
    assert_contains "absolute override accepted" "$(cat "$XDG_RUNTIME_DIR/opgate.env" 2>/dev/null)" "SOCKET=$TMP/@rel.sock"
    # an override that passes the check narrows to it
    python3 -c "$SOCK_UP" "$TMP/alt.sock"
    OPGATE_SOCKET="$TMP/alt.sock" run read op://x/y/z >/dev/null 2>&1
    assert_contains "good override narrows" "$(cat "$XDG_RUNTIME_DIR/opgate.env")" "SOCKET=$TMP/alt.sock"
    teardown
}

test_opgate_internal_token_refused() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    with_opgate
    out="$(run internal-token acme 2>"$TMP/err_it")"; rc=$?
    assert_exit "opgate internal-token exit" "$rc" "2"
    assert_eq "opgate internal-token stdout empty" "$out" ""
    assert_contains "opgate internal-token guidance" "$(cat "$TMP/err_it")" "opgate read"
    out="$(run internal-token p 2>&1)"; rc=$?
    assert_exit "opgate internal-token unknown profile exit" "$rc" "2"
    not_routed "internal-token"
    teardown
}

test_opgate_unlock_enroll_point_elsewhere() {
    setup
    with_opgate
    out="$(GATE_1P_PASSPHRASE=pw run unlock 2>&1 </dev/null)"; rc=$?
    assert_exit "opgate unlock exit" "$rc" "2"
    assert_contains "opgate unlock guidance" "$out" "opgate page"
    out="$(printf 'V\nops_x\n' | GATE_1P_PASSPHRASE=pw run enroll acme 2>&1)"; rc=$?
    assert_exit "opgate enroll exit" "$rc" "2"
    assert_contains "opgate enroll guidance" "$out" "opgate-admin enroll-token"
    [[ -e "$HOME/.config/agent-gate/1p/acme.enc" ]] && { FAIL=$((FAIL+1)); echo "FAIL enroll wrote a blob under opgate"; } || PASS=$((PASS+1))
    teardown
}

test_opgate_blocked_verbs_stay_blocked() {
    setup
    with_opgate
    for bad in "run env" "signin" "vault list"; do
        out="$(run $bad 2>&1)"; rc=$?
        assert_exit "opgate blocked '$bad' exit" "$rc" "2"
        assert_contains "opgate blocked '$bad' text" "$out" "blocked by 1p gate"
    done
    not_routed "blocked verb"
    teardown
}

test_opgate_client_missing() {
    setup
    with_opgate
    rm -f "$OPGATE_TEST_CLIENT"
    out="$(run read op://x/y/z 2>&1)"; rc=$?
    assert_exit "opgate missing exit" "$rc" "2"
    assert_contains "opgate missing text" "$out" "not installed at $OPGATE_TEST_CLIENT"
    teardown
}

# Each of these leaves opgate installed but unusable: warn once, then the old gate.
test_opgate_unusable_warns_and_falls_back() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    GATE_1P_PASSPHRASE=pw run unlock acme 15m >/dev/null 2>&1
    with_opgate
    local sock="$OPGATE_TEST_DIR/opgate.sock" case
    for case in empty-dir regular-file read-only-socket; do
        rm -f "$sock"
        case "$case" in
            regular-file)     : > "$sock";;
            read-only-socket) python3 -c "$SOCK_UP" "$sock"; chmod 0444 "$sock";;
        esac
        out="$(run read op://Agent-Test/db/password 2>"$TMP/err_un")"; rc=$?
        assert_exit "$case: falls back exit" "$rc" "0"
        assert_contains "$case: old gate served" "$out" "SECRET_FOR:op://Agent-Test/db/password"
        assert_eq "$case: one warning" "$(cat "$TMP/err_un")" "1p: opgate is installed, but no usable opgate socket was found at $sock; using the old gate. If you were just added to the opgate-clients group, log out and back in."
    done
    not_routed "unusable socket"
    out="$(run status 2>&1)"
    [[ "$out" == *"no usable opgate socket"* ]] && { FAIL=$((FAIL+1)); echo "FAIL status warned"; } || PASS=$((PASS+1))
    teardown
}

test_opgate_socket_not_owned_by_broker() {
    setup
    gate_sandbox "$TMP/other" "opgate-test-nobody"   # the broker account is someone else
    with_opgate
    out="$(bash "$TMP/other/bin/1p" read op://x/y/z 2>&1)"; rc=$?
    assert_contains "foreign socket warns" "$out" "no usable opgate socket"
    not_routed "socket owned by another user"
    teardown
}

test_no_opgate_no_warning() {
    setup
    _enroll "Agent-Test" "ops_tok1" pw acme
    out="$(run read op://Agent-Test/x/y 2>&1)"
    [[ "$out" == *opgate* ]] && { FAIL=$((FAIL+1)); echo "FAIL legacy output mentions opgate: $out"; } || PASS=$((PASS+1))
    teardown
}

test_help; test_status_empty; test_parse_timeout_default
test_enroll_writes_encrypted; test_enroll_rejects_bad_token
test_unlock_writes_tmpfs; test_unlock_wrong_passphrase; test_unlock_write_fails_closed; test_unlock_partial_write_scrubs_token; test_unlock_rejects_unknown_arg
test_unlock_single_default_profile
test_status_unlocked; test_lock_scrubs; test_lock_all
# openssl must never hold the passphrase in its environment, which any
# process of the same user can read in /proc. A blob enrolled the old way
# (passphrase from the environment) still opens.
_openssl_spy() { # wraps openssl, appending each call's environment to $TMP/openssl.env
    local real; real="$(PATH="${PATH#"$TMP/bin:"}" command -v openssl)"
    printf '#!/usr/bin/env bash\ntr "\\0" "\\n" </proc/$$/environ >>"%s/openssl.env"\nexec "%s" "$@"\n' "$TMP" "$real" > "$TMP/bin/openssl"
    chmod +x "$TMP/bin/openssl"
}
test_openssl_passphrase_not_in_env() {
    setup; _openssl_spy
    local pw=fake-pass-9f3 out rc
    printf 'Agent-Test\nops_tok1\n' | GATE_PASSPHRASE_FD=3 run enroll acme 3<<<"$pw" >/dev/null; rc=$?
    assert_exit "fd enroll exit" "$rc" "0"
    out="$(GATE_PASSPHRASE_FD=3 run unlock acme 15m 3<<<"$pw" 2>&1 </dev/null)"; rc=$?
    assert_exit "fd unlock exit" "$rc" "0"
    assert_eq "token after fd unlock" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/acme/token")" "ops_tok1"
    assert_contains "openssl ran" "$(cat "$TMP/openssl.env" 2>/dev/null)" "PATH="
    assert_not_contains "no passphrase in openssl env" "$(cat "$TMP/openssl.env" 2>/dev/null)" "$pw"
    run lock acme >/dev/null 2>&1
    printf 'OPSAv2\nvaults=Old\ntoken=ops_old\n' | P="$pw" openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
        -pass env:P -out "$HOME/.config/agent-gate/1p/old.enc"
    out="$(GATE_PASSPHRASE_FD=3 run unlock old 15m 3<<<"$pw" 2>&1 </dev/null)"; rc=$?
    assert_exit "old blob unlock exit" "$rc" "0"
    assert_eq "old blob token" "$(cat "$XDG_RUNTIME_DIR/agent-gate/1p/old/token" 2>/dev/null)" "ops_old"
    teardown
}

test_read_locked; test_read_injects_token; test_blocked_verb; test_item_get_allowed
test_routing_by_vault; test_routing_ambiguous_requires_p; test_write_verbs_allowed
test_lock_shred_fallback; test_enroll_rejects_invalid_profile_name; test_force_profile_rejects_traversal
test_lock_rejects_invalid_profile; test_expiry_not_evaluated
test_unlock_passphrase_from_fd; test_unlock_all_by_default; test_whoami_all_when_multiple
test_internal_token_unlocked; test_internal_token_locked
test_openssl_passphrase_not_in_env
test_profiles_lists_enrolled
test_vaults_unlocked; test_vaults_locked
test_opgate_read_routes; test_opgate_1p_off_uses_old_gate; test_opgate_args_unchanged; test_opgate_profile_becomes_account; test_opgate_ignores_path_and_bad_override
test_opgate_internal_token_refused; test_opgate_unlock_enroll_point_elsewhere
test_opgate_blocked_verbs_stay_blocked; test_opgate_client_missing
test_opgate_unusable_warns_and_falls_back; test_opgate_socket_not_owned_by_broker; test_no_opgate_no_warning
echo "-----"; echo "PASS=$PASS FAIL=$FAIL"; [[ "$FAIL" -eq 0 ]]
