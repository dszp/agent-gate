#!/usr/bin/env bash
# Source from a *_test.sh. Builds a private copy of the shell tools whose fixed
# opgate locations (gate_opgate_classify in lib/gate-lib.sh) point into a temp
# dir, so no test sees a real broker on the host and no environment variable is
# needed to redirect them. Sets:
#   OPGATE_TEST_DIR     stands in for /run/opgate (absent until a test creates it)
#   OPGATE_TEST_CLIENT  stands in for /usr/local/bin/opgate (absent until written)
#   OPGATE_TEST_CONF    stands in for /etc/opgate/opgate.toml (absent until written)
#   GATE_SANDBOX        the copy; bin/, lib/, gates.d/, examples/, install.sh
GATE_SANDBOX_ROOT="$(mktemp -d)"
trap 'rm -rf "$GATE_SANDBOX_ROOT"' EXIT
OPGATE_TEST_DIR="$GATE_SANDBOX_ROOT/opgate-run"
OPGATE_TEST_CLIENT="$GATE_SANDBOX_ROOT/opgate-client"
OPGATE_TEST_CONF="$GATE_SANDBOX_ROOT/opgate.toml"

gate_sandbox() { # <dest> <socket owner> -> copy of the tools at <dest>
    local src; src="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    mkdir -p "$1"
    cp -a "$src/bin" "$src/lib" "$src/gates.d" "$src/examples" "$src/install.sh" "$1/"
    sed -i "s|^    local dir=/run/opgate owner=opgate client=/usr/local/bin/opgate conf=/etc/opgate/opgate.toml |    local dir='$OPGATE_TEST_DIR' owner='$2' client='$OPGATE_TEST_CLIENT' conf='$OPGATE_TEST_CONF' |" "$1/lib/gate-lib.sh"
    grep -q "owner='$2' client='$OPGATE_TEST_CLIENT' conf=" "$1/lib/gate-lib.sh" \
        || { echo "sandbox: opgate locations line not found in lib/gate-lib.sh" >&2; exit 1; }
}
gate_sandbox_reset() { rm -rf "$OPGATE_TEST_DIR" "$OPGATE_TEST_CLIENT" "$OPGATE_TEST_CONF"; }

GATE_SANDBOX="$GATE_SANDBOX_ROOT/repo"
gate_sandbox "$GATE_SANDBOX" "$(id -un)"
