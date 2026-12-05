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

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{nil, 64},
		{[]string{"bogus"}, 64},
		{[]string{"serve", "--admin-listen", "/unused"}, 64},
		{[]string{"admin"}, 64},
		{[]string{"read"}, 64},
	}
	for _, c := range cases {
		if got := run(c.args); got != c.want {
			t.Errorf("run(%v) = %d, want %d", c.args, got, c.want)
		}
	}
}

func TestGitSignLinkName(t *testing.T) {
	if got := argsFor("/home/user/.local/bin/opgate-git-sign", []string{"-Y", "sign"}); !slices.Equal(got, []string{"git-sign", "-Y", "sign"}) {
		t.Errorf("link name: %v", got)
	}
	if got := argsFor("/usr/local/bin/opgate", []string{"status"}); !slices.Equal(got, []string{"status"}) {
		t.Errorf("plain name: %v", got)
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
