//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

// enroll-gh-minter reads the PEM key, newlines and all, from stdin.
func TestAdminRequestEnrollGHMinterReadsStdin(t *testing.T) {
	pemText := "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\n"
	req, err := adminRequest([]string{"enroll-gh-minter", "personal"}, strings.NewReader(pemText))
	if err != nil {
		t.Fatal(err)
	}
	if req.Op != "enroll-gh-minter" || len(req.Args) != 1 || req.Args[0] != "personal" || !bytes.Equal(req.Input, []byte(pemText)) {
		t.Fatalf("request: op %q args %q input %d bytes", req.Op, req.Args, len(req.Input))
	}
	if _, err := adminRequest([]string{"enroll-gh-minter"}, strings.NewReader(pemText)); err == nil {
		t.Fatal("enroll-gh-minter without a name accepted")
	}
}
