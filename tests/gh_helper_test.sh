#!/usr/bin/env bash
# Real git with the documented GitHub credential-helper config, against a local
# stand-in for github.com and a stub opgate. Touches neither the network nor
# the installed opgate. Run: bash tests/gh_helper_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if ! command -v go >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
    echo "gh_helper: skipped (needs go and git)"; exit 0
fi

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "FAIL $1"; }
assert_contains()     { if [[ "$2" == *"$3"* ]]; then ok; else bad "$1: [$2] missing [$3]"; fi; }
assert_not_contains() { if [[ "$2" != *"$3"* ]]; then ok; else bad "$1: output contains [$3]"; fi; }
assert_absent()       { if [[ ! -e "$2" ]]; then ok; else bad "$1: $2 exists"; fi; }

TMP="$(mktemp -d)"
SERVER=""
trap '[[ -n "$SERVER" ]] && kill "$SERVER" 2>/dev/null; rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/home" "$TMP/www/example-org"

(cd "$HERE/testdata" && CGO_ENABLED=0 go build -o "$TMP/ghserver" ghserver.go) || { echo "gh_helper: cannot build the server"; exit 1; }

# Nothing of the caller's environment may steer git.
while IFS= read -r v; do unset "$v"; done < <(compgen -e | grep -Ei '^(GIT_|SSH_ASKPASS|OPGATE_)|_proxy$')
export HOME="$TMP/home" XDG_CONFIG_HOME="$TMP/home/.config" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$TMP/gitconfig" LC_ALL=C

git -c init.defaultBranch=main init -q "$TMP/src"
echo hello > "$TMP/src/file"
git -C "$TMP/src" add file
git -C "$TMP/src" -c user.name=t -c user.email=t@example.test commit -qm one
git clone -q --bare "$TMP/src" "$TMP/www/example-org/example-repo.git"
git -C "$TMP/www/example-org/example-repo.git" update-server-info

TOKEN=ghs-fake-token
"$TMP/ghserver" "$TMP/www" "$TMP/cert.pem" "$TMP/addr" "$TOKEN" 2>"$TMP/server.log" &
SERVER=$!
for _ in $(seq 100); do [[ -s "$TMP/addr" ]] && break; sleep 0.1; done
[[ -s "$TMP/addr" ]] || { echo "gh_helper: server did not start"; cat "$TMP/server.log"; exit 1; }

# The stub opgate: records what git asked, then answers as the helper does.
# Only get's non-secret attributes are kept: store and erase carry the password.
cat > "$TMP/bin/opgate" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_DIR/args"
if [[ "$*" != "gh git-credential get" ]]; then cat >/dev/null; exit 0; fi
grep -E '^(protocol|host|path)=' >> "$STUB_DIR/stdin"
case "$STUB_MODE" in
    token)   printf 'username=x-access-token\npassword=%s\n' "$STUB_TOKEN" ;;
    refuse)  echo "opgate: not_approved: queued for the owner" >&2; echo quit=true ;;
    askpass) echo "opgate: locked: nothing unlocked" >&2 ;;
esac
STUB
# Stands for whatever else could have supplied a credential.
cat > "$TMP/bin/askpass" <<'ASK'
#!/usr/bin/env bash
: > "$STUB_DIR/asked"
echo wrong
ASK
cat > "$TMP/bin/earlier-helper" <<'OLD'
#!/usr/bin/env bash
: > "$STUB_DIR/earlier"
OLD
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH" STUB_DIR="$TMP/stub" STUB_TOKEN="$TOKEN"
export GIT_TERMINAL_PROMPT=1 GIT_ASKPASS="$TMP/bin/askpass"

# A helper set before the GitHub block, then the block exactly as documented.
cat > "$GIT_CONFIG_GLOBAL" <<CFG
[credential]
    helper = !earlier-helper
[credential "https://github.com"]
    helper =
    helper = !opgate gh git-credential
    useHttpPath = true
[http]
    proxy = http://$(cat "$TMP/addr")
    sslCAInfo = $TMP/cert.pem
    curloptResolve = github.com:443:127.0.0.1
CFG

clone() { # mode
    rm -rf "$STUB_DIR" "$TMP/clone"; mkdir -p "$STUB_DIR"
    export STUB_MODE="$1"
    OUT="$(cd "$TMP" && timeout 30 git clone https://github.com/example-org/example-repo.git clone 2>&1 </dev/null)"
    RC=$?
}

clone token
if [[ $RC == 0 && "$(cat "$TMP/clone/file" 2>/dev/null)" == hello ]]; then ok; else bad "clone with a token: rc $RC: $OUT"; fi
assert_contains "the helper is asked" "$(cat "$STUB_DIR/args")" "gh git-credential get"
assert_contains "git passes the path" "$(cat "$STUB_DIR/stdin")" "path=example-org/example-repo.git"
assert_contains "git passes the host" "$(cat "$STUB_DIR/stdin")" "host=github.com"
assert_absent "no prompt" "$STUB_DIR/asked"
assert_absent "earlier helpers are reset" "$STUB_DIR/earlier"
assert_not_contains "token not in git's output" "$OUT" "$TOKEN"
# git follows a successful get with store, which carries the password.
assert_contains "git stores after success" "$(cat "$STUB_DIR/args")" "gh git-credential store"
assert_not_contains "token not captured on disk" "$(grep -rlF -- "$TOKEN" "$STUB_DIR" "$TMP/clone")" "/"

clone refuse
if [[ $RC != 0 ]]; then ok; else bad "a refused clone succeeded"; fi
assert_contains "opgate's reason" "$OUT" "opgate: not_approved: queued for the owner"
assert_contains "git stops" "$OUT" "told us to quit"
assert_absent "no askpass after a refusal" "$STUB_DIR/asked"
assert_absent "no earlier helper after a refusal" "$STUB_DIR/earlier"

# The askpass fallback; it also shows that the marker above can appear.
clone askpass
if [[ $RC != 0 ]]; then ok; else bad "clone with a wrong askpass password succeeded"; fi
assert_contains "opgate's reason, fallback" "$OUT" "opgate: locked: nothing unlocked"
if [[ -e "$STUB_DIR/asked" ]]; then ok; else bad "askpass fallback did not reach GIT_ASKPASS: $OUT"; fi

echo "gh_helper: PASS=$PASS FAIL=$FAIL"
[[ $FAIL == 0 ]]
