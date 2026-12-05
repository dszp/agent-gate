//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/daemon"
)

func TestServerVerbUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"serve", "--admin-listen", "/unused"}, {"admin"}} {
		if got := run(args); got != 64 {
			t.Errorf("run(%v) = %d, want 64", args, got)
		}
	}
}

func TestAdminCLIReadsFilesAndPreservesCodes(t *testing.T) {
	dir := t.TempDir()
	subject, diff, token := filepath.Join(dir, "subject"), filepath.Join(dir, "diff"), filepath.Join(dir, "token")
	for name, value := range map[string]string{subject: "subject\n", diff: "+setting\n", token: strings.Repeat("A", 43) + "\n"} {
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	commit, hash := strings.Repeat("a", 40), strings.Repeat("b", 64)
	got := admin([]string{"request", "install", "--commit", commit, "--subject-file", subject, "--diffstat-file", diff, "--sha256", hash}, strings.NewReader(""), &stdout, &stderr, func(r daemon.AdminRequest) daemon.AdminResponse {
		if r.Payload.Install == nil || *r.Payload.Install != (approve.Install{Commit: commit, SHA256: hash, Subject: "subject\n", DiffStat: "+setting\n"}) {
			t.Fatalf("request %#v", r)
		}
		return daemon.AdminResponse{Out: "id token\n"}
	})
	if got != 0 || stdout.String() != "id token\n" {
		t.Fatalf("request exit=%d stdout=%q stderr=%q", got, &stdout, &stderr)
	}
	for _, code := range []int{77, 78} {
		got = admin([]string{"consume", "id", "--token-file", token}, strings.NewReader(""), &stdout, &stderr, func(r daemon.AdminRequest) daemon.AdminResponse {
			if !slices.Equal(r.Args, []string{"id", strings.Repeat("A", 43)}) {
				t.Fatal("token was not read from its file")
			}
			return daemon.AdminResponse{Code: code}
		})
		if got != code {
			t.Fatalf("consume returned %d, want %d", got, code)
		}
	}
	valid := filepath.Join(dir, "items.toml")
	if err := os.WriteFile(valid, nil, 0600); err != nil {
		t.Fatal(err)
	}
	got = admin([]string{"validate-config", "--file", valid, "--kind", "items"}, strings.NewReader(""), &stdout, &stderr, func(daemon.AdminRequest) daemon.AdminResponse {
		t.Fatal("validate-config contacted daemon")
		return daemon.AdminResponse{}
	})
	if got != 0 {
		t.Fatalf("local config validation returned %d", got)
	}
}
