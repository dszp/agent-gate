#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
rc=0
for t in ./*_test.sh; do bash "$t" || rc=1; done
if command -v go >/dev/null 2>&1; then
    (cd ../broker && CGO_ENABLED=0 go test ./...) || rc=1
    # The client half must keep building for macOS; the daemon is linux-only.
    for arch in arm64 amd64; do
        (cd ../broker && CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -o /dev/null ./cmd/opgate) || rc=1
    done
    (cd ../broker && CGO_ENABLED=0 GOOS=darwin go vet ./internal/client/... ./internal/peer/... ./internal/relay/... ./cmd/opgate/...) || rc=1
fi
exit $rc
