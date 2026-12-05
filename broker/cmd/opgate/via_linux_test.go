//go:build linux

package main

import (
	"testing"

	"github.com/dszp/agent-gate/broker/internal/approve"
)

func TestParseAdminPayloadVia(t *testing.T) {
	p, err := parseAdminPayload([]string{"admin", "--via", "deploy-ssh", "--op", "enroll-token", "acct", "project"})
	if err != nil || p.Via != approve.ViaDeploySSH || p.Admin != "enroll-token acct project" {
		t.Fatalf("via: %+v %v", p, err)
	}
	if p, err = parseAdminPayload([]string{"admin", "--op", "restart"}); err != nil || p.Via != "" {
		t.Fatalf("no via: %+v %v", p, err)
	}
	if _, err = parseAdminPayload([]string{"admin", "--via", "elsewhere", "--op", "restart"}); err == nil {
		t.Fatal("unknown via accepted")
	}
}
