package sshsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func signers(t *testing.T) map[string]ssh.Signer {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ssh.Signer{}
	for name, k := range map[string]any{"ed25519": ed, "rsa": rk, "ecdsa": ek} {
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = s
	}
	return out
}

const tagPayload = "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1.2.3\ntagger Example <dev@example.com> 1700000000 +0000\n\nRelease 1.2.3\n"

func TestSignVerifiesInGo(t *testing.T) {
	for name, s := range signers(t) {
		t.Run(name, func(t *testing.T) {
			sig, err := Sign(s, "git", []byte(tagPayload))
			if err != nil {
				t.Fatal(err)
			}
			pub, err := Verify(sig, "git", []byte(tagPayload))
			if err != nil || string(pub.Marshal()) != string(s.PublicKey().Marshal()) {
				t.Fatalf("verify: %v", err)
			}
			if _, err := Verify(sig, "file", []byte(tagPayload)); err == nil {
				t.Fatal("verified under another namespace")
			}
			if _, err := Verify(sig, "git", []byte(tagPayload+"x")); err == nil {
				t.Fatal("verified altered data")
			}
			for _, line := range strings.Split(strings.TrimSpace(string(sig)), "\n") {
				if len(line) > lineLen {
					t.Fatalf("armor line of %d characters", len(line))
				}
			}
		})
	}
}

// ssh-keygen is the reference verifier: git runs it to check signatures.
func TestSignVerifiesWithSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	for name, s := range signers(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			sig, err := Sign(s, "git", []byte(tagPayload))
			if err != nil {
				t.Fatal(err)
			}
			sigPath := filepath.Join(dir, "msg.sig")
			allowed := filepath.Join(dir, "allowed_signers")
			if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
				t.Fatal(err)
			}
			line := "dev@example.com namespaces=\"git\" " + string(ssh.MarshalAuthorizedKey(s.PublicKey()))
			if err := os.WriteFile(allowed, []byte(line), 0o644); err != nil {
				t.Fatal(err)
			}
			run := func(args ...string) error {
				cmd := exec.Command(keygen, args...)
				cmd.Stdin = strings.NewReader(tagPayload)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Logf("ssh-keygen %v: %s", args, out)
				}
				return err
			}
			if err := run("-Y", "check-novalidate", "-n", "git", "-s", sigPath); err != nil {
				t.Fatal(err)
			}
			if err := run("-Y", "verify", "-f", allowed, "-I", "dev@example.com", "-n", "git", "-s", sigPath); err != nil {
				t.Fatal(err)
			}
			if run("-Y", "verify", "-f", allowed, "-I", "dev@example.com", "-n", "file", "-s", sigPath) == nil {
				t.Fatal("ssh-keygen accepted another namespace")
			}
		})
	}
}
