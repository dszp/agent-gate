package approve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	testRP     = "opgate.example.net"
	testOrigin = "https://opgate.example.net"
)

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func samplePayload(nonce uint16) Payload {
	return Payload{
		Action:    "approve",
		Approvals: []store.Approval{{Project: "p", Ref: "op://V/I/f", Account: "acct"}},
		Exp:       t0.Add(2 * time.Minute),
		Nonce:     []byte{byte(nonce >> 8), byte(nonce)},
	}
}

func verifier() Verifier { return Verifier{RPID: testRP, Origin: testOrigin} }

// registered returns a software authenticator and the store.Passkey the
// verifier produced for it.
func registered(t *testing.T, alg int) (*softAuth, store.Passkey) {
	t.Helper()
	a := newSoft(t, alg, testRP, testOrigin)
	cd, ad, spki := a.register("chal")
	pk, err := verifier().VerifyRegistration(cd, ad, spki, alg, "chal", a.id())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return a, pk
}

func TestRegisterAndApprove(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  int
	}{{"ES256", AlgES256}, {"EdDSA", AlgEdDSA}, {"RS256", AlgRS256}} {
		t.Run(tc.name, func(t *testing.T) {
			a, pk := registered(t, tc.alg)
			if pk.ID != a.id() || pk.Alg != tc.alg {
				t.Fatalf("passkey = %+v", pk)
			}
			ch := NewChallenges(&fakeClock{now: t0})
			p := samplePayload(1)
			c, stored, err := ch.Issue(p)
			if err != nil {
				t.Fatal(err)
			}
			cd, ad, sig := a.assert(c)
			got, flags, err := verifier().VerifyAssertion(pk, cd, ad, sig)
			if err != nil {
				t.Fatal(err)
			}
			if got != c {
				t.Fatalf("challenge %q != %q", got, c)
			}
			if !flags.UP || !flags.UV {
				t.Fatalf("flags = %+v", flags)
			}
			back, err := ch.Take(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(Canonical(back), Canonical(stored)) {
				t.Fatal("Take returned a different payload")
			}
		})
	}
}

func TestChallengeIsPayloadHash(t *testing.T) {
	ch := NewChallenges(&fakeClock{now: t0})
	got, stored, err := ch.Issue(samplePayload(1))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(Canonical(stored))
	if want := b64(sum[:]); got != want {
		t.Fatalf("challenge %q, want %q", got, want)
	}
}

func TestIssueOwnsNonceAndExp(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	p := samplePayload(1)
	p.Nonce = []byte("caller-chosen")
	p.Exp = time.Time{}
	_, s1, err := ch.Issue(p)
	if err != nil {
		t.Fatal(err)
	}
	_, s2, _ := ch.Issue(p)
	if len(s1.Nonce) != 32 || bytes.Equal(s1.Nonce, []byte("caller-chosen")) || bytes.Equal(s1.Nonce, s2.Nonce) {
		t.Fatalf("nonce not random per issue: %x %x", s1.Nonce, s2.Nonce)
	}
	if !s1.Exp.Equal(t0.Add(2 * time.Minute)) {
		t.Fatalf("zero Exp -> %v", s1.Exp)
	}
	p.Exp = t0.Add(time.Hour)
	if _, s, _ := ch.Issue(p); !s.Exp.Equal(t0.Add(2 * time.Minute)) {
		t.Fatalf("far Exp not clamped: %v", s.Exp)
	}
	p.Exp = t0.Add(10 * time.Second)
	if _, s, _ := ch.Issue(p); !s.Exp.Equal(t0.Add(10 * time.Second)) {
		t.Fatalf("shorter Exp must be kept: %v", s.Exp)
	}
}

// constReader yields the same bytes forever, forcing a repeated nonce.
type constReader struct{}

func (constReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 7
	}
	return len(b), nil
}

func TestTakenChallengeCannotBeRevived(t *testing.T) {
	ch := NewChallenges(&fakeClock{now: t0})
	ch.rand = constReader{}
	p := samplePayload(1)
	c, _, err := ch.Issue(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.Issue(p); !errors.Is(err, ErrCollision) {
		t.Fatalf("re-issue of outstanding id = %v, want ErrCollision", err)
	}
	if _, err := ch.Take(c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.Issue(p); !errors.Is(err, ErrCollision) {
		t.Fatalf("re-issue of consumed id = %v, want ErrCollision", err)
	}
	if _, err := ch.Take(c); !errors.Is(err, ErrReused) {
		t.Fatalf("Take after refused revive = %v, want ErrReused", err)
	}
}

func TestRegistrationChallenges(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	c, err := ch.IssueRegistration()
	if err != nil || len(c) != 43 {
		t.Fatalf("challenge %q err %v", c, err)
	}
	// Not redeemable as an approval challenge, and vice versa.
	if _, err := ch.Take(c); !errors.Is(err, ErrUnknown) {
		t.Fatalf("registration challenge via Take = %v", err)
	}
	ac, _, _ := ch.Issue(samplePayload(1))
	if err := ch.TakeRegistration(ac); !errors.Is(err, ErrUnknown) {
		t.Fatalf("approval challenge via TakeRegistration = %v", err)
	}
	if err := ch.TakeRegistration(c); err != nil {
		t.Fatal(err)
	}
	if err := ch.TakeRegistration(c); !errors.Is(err, ErrReused) {
		t.Fatalf("second TakeRegistration = %v, want ErrReused", err)
	}
	c2, _ := ch.IssueRegistration()
	clk.Advance(2*time.Minute + time.Nanosecond)
	if err := ch.TakeRegistration(c2); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired = %v, want ErrExpired", err)
	}
	if err := ch.TakeRegistration("nope"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown = %v", err)
	}
	// Bound.
	for i := 0; i < 300; i++ {
		ch.IssueRegistration()
	}
	if n := len(ch.reg.open); n > 256 {
		t.Fatalf("%d outstanding registration challenges", n)
	}
}

func TestValidateRejectsBadStrings(t *testing.T) {
	mk := func(ref string) Payload {
		return Payload{Action: "approve", Approvals: []store.Approval{{Project: "p", Ref: ref, Account: "a"}}}
	}
	// Two refs differing only by an invalid byte would canonicalize to the same JSON.
	if !bytes.Equal(Canonical(mk("op://V/I/\xff")), Canonical(mk("op://V/I/\xfe"))) {
		t.Log("encoding/json no longer collapses invalid UTF-8; Validate still rejects it")
	}
	for name, p := range map[string]Payload{
		"invalid utf8 ref a":  mk("op://V/I/\xff"),
		"invalid utf8 ref b":  mk("op://V/I/\xfe"),
		"newline in ref":      mk("op://V/I/\nf"),
		"NUL in ref":          mk("op://V/I/\x00"),
		"DEL in ref":          mk("op://V/I/\x7f"),
		"bad utf8 once id":    {Action: "once", Once: []string{"r\xff"}},
		"control in deny id":  {Action: "deny", Deny: []string{"r\t1"}},
		"bad utf8 item key":   {Action: "unlock", Unlock: &grants.Unlock{Items: map[string]time.Duration{"op://V/\xff/f": time.Hour}}},
		"bad utf8 open set":   {Action: "unlock", Unlock: &grants.Unlock{Open: time.Hour, OpenSets: []string{"sh\xffared"}}},
		"bad utf8 install":    {Action: "install", Install: &Install{Commit: "abc", Subject: "ok", SHA256: "h\xff"}},
		"bad utf8 subject":    {Action: "install", Install: &Install{Commit: "abc", Subject: "s\xff"}},
		"bad utf8 diff":       {Action: "config", Config: &ConfigChange{File: "f", Diff: "d\xff"}},
		"bad utf8 admin":      {Action: "admin", Admin: "a\xff"},
		"bad utf8 newpasskey": {Action: "add-passkey", NewPasskey: &NewPasskey{ID: "i\xff", SPKISHA256: "h"}},
	} {
		if err := p.Validate(); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%s: Validate = %v", name, err)
		}
		if c, _, err := NewChallenges(&fakeClock{now: t0}).Issue(p); err == nil || c != "" {
			t.Errorf("%s: Issue accepted it", name)
		}
	}
	// Newlines stay legal in free text.
	ok := Payload{Action: "config", Config: &ConfigChange{File: "f", Diff: "-a\n+b\n", NewSHA256: "h"}}
	if err := ok.Validate(); err != nil {
		t.Errorf("multi-line diff rejected: %v", err)
	}
}

func TestNewPasskeyPayload(t *testing.T) {
	np := &NewPasskey{ID: "cred", SPKISHA256: "ab12"}
	if err := (Payload{Action: "add-passkey", NewPasskey: np}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]Payload{
		"add-passkey without NewPasskey": {Action: "add-passkey", Admin: "x"},
		"NewPasskey on approve":          {Action: "approve", Pending: []string{"r1"}, NewPasskey: np},
		"empty id":                       {Action: "add-passkey", NewPasskey: &NewPasskey{SPKISHA256: "h"}},
		"empty hash":                     {Action: "add-passkey", NewPasskey: &NewPasskey{ID: "i"}},
	} {
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s accepted", name)
		}
	}
	a := Payload{Action: "add-passkey", NewPasskey: np, Nonce: []byte{1}}
	b := a
	b.NewPasskey = &NewPasskey{ID: "cred", SPKISHA256: "ab13"}
	if bytes.Equal(Canonical(a), Canonical(b)) {
		t.Fatal("NewPasskey.SPKISHA256 not covered by canonical bytes")
	}
	if !bytes.Contains(Canonical(a), []byte(`"new_passkey":{"id":"cred","spki_sha256":"ab12"}`)) {
		t.Fatalf("shape: %s", Canonical(a))
	}
}

func TestCanonicalKeysAreSnakeCase(t *testing.T) {
	c := string(Canonical(Payload{
		Action:  "install",
		Install: &Install{Commit: "c", Subject: "s", DiffStat: "d", SHA256: "h"},
		Config:  &ConfigChange{File: "f", Diff: "x", NewSHA256: "n"},
	}))
	for _, want := range []string{`"install":{"commit":"c","subject":"s","diff_stat":"d","sha256":"h"}`, `"config":{"file":"f","diff":"x","new_sha256":"n"}`} {
		if !bytes.Contains([]byte(c), []byte(want)) {
			t.Errorf("missing %s in %s", want, c)
		}
	}
}

func TestNewVerifier(t *testing.T) {
	if v, err := NewVerifier(testRP, testOrigin); err != nil || v.RPID != testRP || v.Origin != testOrigin {
		t.Fatalf("valid: %+v %v", v, err)
	}
	for _, tc := range [][2]string{
		{"", testOrigin}, {testRP, ""}, {"", ""},
		{testRP, "http://" + testRP}, {testRP, testOrigin + ":8443"},
		{testRP, testOrigin + "/"}, {testRP, "https://other.example.net"},
	} {
		if _, err := NewVerifier(tc[0], tc[1]); err == nil {
			t.Errorf("NewVerifier(%q, %q) accepted", tc[0], tc[1])
		}
	}
}

func TestZeroVerifierFails(t *testing.T) {
	a, pk := registered(t, AlgES256)
	var v Verifier
	cd, ad, sig := a.assert("c")
	if _, _, err := v.VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("zero Verifier verified an assertion")
	}
	cd, ad, spki := a.register("c")
	if _, err := v.VerifyRegistration(cd, ad, spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("zero Verifier verified a registration")
	}
}

func TestAAGUIDLabels(t *testing.T) {
	for _, tc := range []struct {
		aaguid string
		want   string
	}{
		{"bada5566-a7aa-401f-bd96-45619a55120d", "1Password"},
		{"fbfc3007-154e-4ecc-8c0b-6e020557d7bd", "iCloud Keychain"},
		{"00000000-0000-0000-0000-000000000000", "unknown (zeroed)"},
		{"11111111-2222-3333-4444-555555555555", "unknown"},
	} {
		a := newSoft(t, AlgES256, testRP, testOrigin)
		raw := bytes.Repeat([]byte{0}, 16)
		hex := bytes.ReplaceAll([]byte(tc.aaguid), []byte("-"), nil)
		for i := 0; i < 16; i++ {
			fmt.Sscanf(string(hex[2*i:2*i+2]), "%02x", &raw[i])
		}
		copy(a.aaguid[:], raw)
		cd, ad, spki := a.register("c")
		pk, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "c", a.id())
		if err != nil {
			t.Fatal(err)
		}
		if pk.Authenticator != tc.want {
			t.Errorf("%s: label %q, want %q", tc.aaguid, pk.Authenticator, tc.want)
		}
	}
}

func TestReusedChallenge(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	c := issue(t, ch, samplePayload(1))
	if _, err := ch.Take(c); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Take(c); !errors.Is(err, ErrReused) {
		t.Fatalf("second Take = %v, want ErrReused", err)
	}
	if _, err := ch.Take("never-issued"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("Take(unknown) = %v, want ErrUnknown", err)
	}
	// Reuse memory lasts 10 minutes, then the id is simply unknown.
	clk.Advance(10*time.Minute + time.Second)
	if _, err := ch.Take(c); !errors.Is(err, ErrUnknown) {
		t.Fatalf("after memory window = %v, want ErrUnknown", err)
	}
}

func TestConcurrentTake(t *testing.T) {
	ch := NewChallenges(&fakeClock{now: t0})
	c := issue(t, ch, samplePayload(1))
	var ok, reused atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := ch.Take(c)
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrReused):
				reused.Add(1)
			default:
				t.Errorf("unexpected %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 || reused.Load() != 7 {
		t.Fatalf("ok=%d reused=%d", ok.Load(), reused.Load())
	}
}

func TestExpiredChallenge(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	c := issue(t, ch, samplePayload(1))
	clk.Advance(2 * time.Minute)
	c2 := issue(t, ch, samplePayload(2))
	if _, err := ch.Take(c); err != nil {
		t.Fatalf("exactly 2m must still be valid: %v", err)
	}
	clk.Advance(2*time.Minute + time.Nanosecond)
	if _, err := ch.Take(c2); !errors.Is(err, ErrExpired) {
		t.Fatalf("Take = %v, want ErrExpired", err)
	}
	if _, err := ch.Take(c2); errors.Is(err, ErrExpired) {
		t.Fatal("expired entry must be deleted on first Take")
	}
}

func TestPayloadExpIsEnforced(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	p := samplePayload(1)
	p.Exp = t0.Add(30 * time.Second)
	c := issue(t, ch, p)
	clk.Advance(31 * time.Second)
	if _, err := ch.Take(c); !errors.Is(err, ErrExpired) {
		t.Fatalf("Take = %v, want ErrExpired", err)
	}
}

func TestChallengeMapBounded(t *testing.T) {
	clk := &fakeClock{now: t0}
	ch := NewChallenges(clk)
	var first string
	for i := 0; i < 300; i++ {
		clk.Advance(time.Millisecond)
		c := issue(t, ch, samplePayload(uint16(i)))
		if i == 0 {
			first = c
		}
		ch.mu.Lock()
		n := len(ch.app.open)
		ch.mu.Unlock()
		if n > 256 {
			t.Fatalf("after %d issues: %d outstanding", i+1, n)
		}
	}
	if _, err := ch.Take(first); !errors.Is(err, ErrUnknown) {
		t.Fatalf("oldest should have been evicted, got %v", err)
	}
	last := issue(t, ch, samplePayload(1000))
	if _, err := ch.Take(last); err != nil {
		t.Fatalf("newest must survive: %v", err)
	}
}

func TestIssueRejectsInvalidPayload(t *testing.T) {
	ch := NewChallenges(&fakeClock{now: t0})
	for name, p := range map[string]Payload{
		"unknown action": {Action: "frobnicate", Once: []string{"r1"}},
		"empty action":   {Once: []string{"r1"}},
		"no components":  {Action: "approve"},
	} {
		if c, _, err := ch.Issue(p); err == nil || c != "" {
			t.Errorf("%s: Issue returned %q, %v", name, c, err)
		}
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: Validate = %v", name, p.Validate())
		}
	}
	for _, act := range []string{"approve", "unlock", "revoke", "deny", "add-passkey", "once", "require-prf", "install", "config", "admin"} {
		p := Payload{Action: act, Admin: "x"}
		if act == "add-passkey" {
			p = Payload{Action: act, NewPasskey: &NewPasskey{ID: "i", SPKISHA256: "h"}}
		}
		if err := p.Validate(); err != nil {
			t.Errorf("action %s: %v", act, err)
		}
	}
}

func TestTamperedSignature(t *testing.T) {
	a, pk := registered(t, AlgES256)
	cd, ad, sig := a.assert("c")
	sig[len(sig)-1] ^= 1
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("tampered signature verified")
	}
	// Altered clientDataJSON (different challenge) under the original signature.
	cd2, ad2, sig2 := a.assert("c")
	cd2 = bytes.Replace(cd2, []byte(`"c"`), []byte(`"d"`), 1)
	if _, _, err := verifier().VerifyAssertion(pk, cd2, ad2, sig2); err == nil {
		t.Fatal("altered clientDataJSON verified")
	}
	// Altered authData.
	cd3, ad3, sig3 := a.assert("c")
	ad3[36] = 1 // sign count byte
	if _, _, err := verifier().VerifyAssertion(pk, cd3, ad3, sig3); err == nil {
		t.Fatal("altered authData verified")
	}
}

func TestES256RawSignatureRejected(t *testing.T) {
	a, pk := registered(t, AlgES256)
	cd, ad, _ := a.assert("c")
	h := sha256.Sum256(cd)
	msg := append(append([]byte{}, ad...), h[:]...)
	d := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, a.signer.(*ecdsa.PrivateKey), d[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, raw); err == nil {
		t.Fatal("raw r||s signature accepted; WebAuthn requires DER")
	}
}

func TestWrongOriginPort(t *testing.T) {
	a, pk := registered(t, AlgES256)
	a.origin = "https://opgate.example.net:5678"
	cd, ad, sig := a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("origin with extra port accepted")
	}
	a.origin = "https://opgate.example.net/"
	cd, ad, sig = a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("origin with trailing slash accepted")
	}
	cd, ad, spki := a.register("c")
	if _, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("registration with wrong origin accepted")
	}
}

func TestWrongRPAndType(t *testing.T) {
	a, pk := registered(t, AlgES256)
	other := *a
	other.rpID = "evil.example.net"
	cd, ad, sig := other.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("wrong rpIdHash accepted")
	}
	cd = a.clientData("webauthn.create", "c")
	ad = a.authData(flagsUPUV, false)
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, a.sign(ad, cd)); err == nil {
		t.Fatal("assertion with type webauthn.create accepted")
	}
	rcd, rad, spki := a.register("c")
	rcd = a.clientData("webauthn.get", "c")
	if _, err := verifier().VerifyRegistration(rcd, rad, spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("registration with type webauthn.get accepted")
	}
}

func TestMissingUV(t *testing.T) {
	a, pk := registered(t, AlgES256)
	a.flags = flagUP
	cd, ad, sig := a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("assertion without UV accepted")
	}
	a.flags = flagUV
	cd, ad, sig = a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Fatal("assertion without UP accepted")
	}
	a.flags = flagUP
	rcd, rad, spki := a.register("c")
	if _, err := verifier().VerifyRegistration(rcd, rad, spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("registration without UV accepted")
	}
}

func TestSignCountNotEnforced(t *testing.T) {
	a, pk := registered(t, AlgES256)
	a.count = 5
	cd, ad, sig := a.assert("c")
	if _, f, err := verifier().VerifyAssertion(pk, cd, ad, sig); err != nil || f.SignCount != 5 {
		t.Fatalf("count 5: %v %+v", err, f)
	}
	a.count = 0 // a decrease must still pass: 1Password always sends 0
	cd, ad, sig = a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err != nil {
		t.Fatalf("count back to 0 rejected: %v", err)
	}
}

func TestAlgKeyTypeMismatchRejected(t *testing.T) {
	ec := newSoft(t, AlgES256, testRP, testOrigin)
	ed := newSoft(t, AlgEdDSA, testRP, testOrigin)
	cd, ad, spki := ec.register("c")
	for _, alg := range []int{AlgEdDSA, AlgRS256, 0, -35, -36} {
		if _, err := verifier().VerifyRegistration(cd, ad, spki, alg, "c", ec.id()); err == nil {
			t.Errorf("EC key registered under alg %d", alg)
		}
	}
	cd, ad, spki = ed.register("c")
	if _, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "c", ed.id()); err == nil {
		t.Error("Ed25519 key registered under ES256")
	}
	// A stored passkey whose alg disagrees with its key must not verify.
	a, pk := registered(t, AlgES256)
	pk.Alg = AlgRS256
	cd, ad, sig := a.assert("c")
	if _, _, err := verifier().VerifyAssertion(pk, cd, ad, sig); err == nil {
		t.Error("assertion verified with mismatched stored alg")
	}
	if _, err := verifier().VerifyRegistration(cd, ad, []byte("garbage"), AlgES256, "c", a.id()); err == nil {
		t.Error("garbage SPKI accepted")
	}
}

func TestRegistrationCredentialIDMismatch(t *testing.T) {
	a := newSoft(t, AlgES256, testRP, testOrigin)
	cd, ad, spki := a.register("c")
	other := bytes.Repeat([]byte{9}, 32)
	if _, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "c", b64(other)); err == nil {
		t.Fatal("credential id mismatch accepted")
	}
	if _, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "c", "!!notb64!!"); err == nil {
		t.Fatal("undecodable credential id accepted")
	}
	if _, err := verifier().VerifyRegistration(cd, ad, spki, AlgES256, "other-challenge", a.id()); err == nil {
		t.Fatal("registration challenge mismatch accepted")
	}
	// Missing AT flag.
	a.flags = flagsUPUV
	noAT := a.authData(flagsUPUV, false)
	if _, err := verifier().VerifyRegistration(cd, noAT, spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("registration without AT accepted")
	}
	// Truncated attested data.
	if _, err := verifier().VerifyRegistration(cd, ad[:60], spki, AlgES256, "c", a.id()); err == nil {
		t.Fatal("truncated credential id accepted")
	}
}

func TestCanonicalStable(t *testing.T) {
	ny := time.FixedZone("EST", -5*3600)
	at := time.Date(2026, 11, 29, 7, 0, 0, 123456789, ny) // == 12:00:00.123456789 UTC
	mk := func(shuffled bool) Payload {
		ap := []store.Approval{
			{Project: "b", Ref: "op://V/Z/f", Account: "a", ApprovedAt: at, Passkey: "k"},
			{Project: "a", Ref: "op://V/Y/f", Account: "a", ApprovedAt: at, Passkey: "k"},
			{Project: "a", Ref: "op://V/X/f", Account: "a", ApprovedAt: at, Passkey: "k"},
		}
		once, deny, pend := []string{"r3", "r1", "r2"}, []string{"d2", "d1"}, []string{"p2", "p1"}
		sets := []string{"shared", "project"}
		items := map[string]time.Duration{"op://V/A/f": time.Hour, "op://V/B/f": time.Minute, "op://V/C/f": time.Second}
		exp := at.Add(2 * time.Minute)
		if shuffled {
			ap[0], ap[2] = ap[2], ap[0]
			once[0], once[2] = once[2], once[0]
			deny[0], deny[1] = deny[1], deny[0]
			pend[0], pend[1] = pend[1], pend[0]
			sets[0], sets[1] = sets[1], sets[0]
			exp = exp.UTC()
			ap[1].ApprovedAt = ap[1].ApprovedAt.UTC()
		}
		return Payload{
			Action: "approve", Approvals: ap, Pending: pend, Once: once, Deny: deny,
			Unlock: &grants.Unlock{Arm: time.Hour, Open: 10 * time.Minute, OpenSets: sets, Items: items},
			Exp:    exp, Nonce: []byte{1, 2, 3},
		}
	}
	a, b := Canonical(mk(false)), Canonical(mk(true))
	if !bytes.Equal(a, b) {
		t.Fatalf("not stable:\n%s\n%s", a, b)
	}
	if !bytes.Contains(a, []byte(`"2026-11-29T12:00:00.123456789Z"`)) {
		t.Fatalf("times not UTC RFC3339Nano: %s", a)
	}
	if !bytes.Contains(a, []byte(`"nonce":"AQID"`)) {
		t.Fatalf("nonce not base64url: %s", a)
	}
	// Each component is covered: changing any one changes the bytes.
	base := mk(false)
	for name, mutate := range map[string]func(*Payload){
		"once":     func(p *Payload) { p.Once = append(p.Once, "r4") },
		"deny":     func(p *Payload) { p.Deny[0] = "dX" },
		"pending":  func(p *Payload) { p.Pending = nil },
		"approval": func(p *Payload) { p.Approvals[0].Account = "other" },
		"unlock":   func(p *Payload) { p.Unlock.Open = time.Hour },
		"item":     func(p *Payload) { p.Unlock.Items["op://V/A/f"] = 2 * time.Hour },
		"nonce":    func(p *Payload) { p.Nonce = []byte{9} },
		"exp":      func(p *Payload) { p.Exp = p.Exp.Add(time.Nanosecond) },
		"action":   func(p *Payload) { p.Action = "unlock" },
	} {
		p := mk(false)
		mutate(&p)
		if bytes.Equal(Canonical(base), Canonical(p)) {
			t.Errorf("%s change not reflected in canonical bytes", name)
		}
	}
	// Canonical must not mutate its input (slices stay as the caller ordered them).
	in := mk(true)
	first := in.Once[0]
	Canonical(in)
	if in.Once[0] != first {
		t.Error("Canonical sorted the caller's slice in place")
	}
}

func TestCanonicalInstallConfig(t *testing.T) {
	p := Payload{Action: "install", Install: &Install{Commit: "abc", Subject: "s", DiffStat: "d", SHA256: "h"}}
	q := p
	q.Install = &Install{Commit: "abc", Subject: "s", DiffStat: "d", SHA256: "h2"}
	if bytes.Equal(Canonical(p), Canonical(q)) {
		t.Fatal("Install.SHA256 not covered")
	}
	c1 := Payload{Action: "config", Config: &ConfigChange{File: "f", Diff: "d", NewSHA256: "a"}}
	c2 := Payload{Action: "config", Config: &ConfigChange{File: "f", Diff: "d", NewSHA256: "b"}}
	if bytes.Equal(Canonical(c1), Canonical(c2)) {
		t.Fatal("ConfigChange.NewSHA256 not covered")
	}
}

func TestPlatform(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1":                "ios",
		"Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) AppleWebKit/605.1.15":                                                    "ios",
		"Mozilla/5.0 (iPod touch; CPU iPhone OS 15_0 like Mac OS X)":                                                            "ios",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15": "macos",
		"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":                                                "other",
		"": "other",
	} {
		if got := Platform(ua); got != want {
			t.Errorf("Platform(%q) = %q, want %q", ua, got, want)
		}
	}
}

func issue(t *testing.T, ch *Challenges, p Payload) string {
	t.Helper()
	c, _, err := ch.Issue(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func b64(b []byte) string { return base64RawURL(b) }

func base64RawURL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// The passkey signs remote windows: two unlocks that differ only in
// RemoteOpen (machine, duration or sets) must not share canonical bytes, and
// an unlock without remote windows keeps its earlier canonical form.
func TestCanonRemoteOpenSigned(t *testing.T) {
	mk := func(remote map[string]grants.OpenSel) Payload {
		return Payload{Action: "unlock", Unlock: &grants.Unlock{Open: time.Hour, OpenSets: []string{"shared"}, RemoteOpen: remote, Items: map[string]time.Duration{}}}
	}
	base := Canonical(mk(nil))
	if bytes.Contains(base, []byte("remote_open")) {
		t.Fatalf("unlock without remote windows changed shape: %s", base)
	}
	seen := map[string]string{"none": string(base)}
	for name, remote := range map[string]map[string]grants.OpenSel{
		"mac-dev 1h shared":  {"mac-dev": {Duration: time.Hour, Sets: []string{"shared"}}},
		"mac-dev 2h shared":  {"mac-dev": {Duration: 2 * time.Hour, Sets: []string{"shared"}}},
		"mac-dev 1h project": {"mac-dev": {Duration: time.Hour, Sets: []string{"project"}}},
		"mac-two 1h shared":  {"mac-two": {Duration: time.Hour, Sets: []string{"shared"}}},
	} {
		c := string(Canonical(mk(remote)))
		for other, oc := range seen {
			if c == oc {
				t.Errorf("%s and %s canonicalize identically", name, other)
			}
		}
		seen[name] = c
	}
	a := Canonical(mk(map[string]grants.OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"shared", "project"}}}))
	b := Canonical(mk(map[string]grants.OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"project", "shared"}}}))
	if !bytes.Equal(a, b) {
		t.Errorf("set order changed the canonical bytes:\n%s\n%s", a, b)
	}
	if !bytes.Contains(a, []byte(`"remote_open":{"mac-dev":{"ns":3600000000000,"sets":["project","shared"]}}`)) {
		t.Errorf("shape: %s", a)
	}
	bad := Payload{Action: "unlock", Unlock: &grants.Unlock{RemoteOpen: map[string]grants.OpenSel{"mac\x00dev": {Duration: time.Hour, Sets: []string{"shared"}}}}}
	if !errors.Is(bad.Validate(), ErrInvalidPayload) {
		t.Error("control character in a remote name accepted")
	}
}

// goldenPayload covers the components a pre-Cloudflare signature can carry.
func goldenPayload() Payload {
	return Payload{
		Action: "approve",
		Approvals: []store.Approval{
			{Project: "/work/p", Ref: "op://V/I/f", Account: "acct", ApprovedAt: t0, Passkey: "pk1"},
		},
		Unlock:      &grants.Unlock{Arm: time.Hour, Open: 30 * time.Minute, OpenSets: []string{"project"}, Items: map[string]time.Duration{"x": time.Minute}},
		Pending:     []string{"b", "a"},
		Once:        []string{"c"},
		OnceTargets: map[string]store.Approval{"c": {Project: "/work/p", Ref: "op://V/I/g", Account: "acct"}},
		Deny:        []string{"d"},
		Admin:       "enroll-token acct",
		Via:         ViaDeploySSH,
		Exp:         t0.Add(2 * time.Minute),
		Nonce:       []byte{1, 2},
	}
}

// goldenCanonical is Canonical(goldenPayload()) captured before any
// Cloudflare field existed. A payload without Cloudflare content must keep
// producing exactly these bytes, or every stored signature stops verifying.
const goldenCanonical = `{"action":"approve","approvals":[{"project":"/work/p","ref":"op://V/I/f","account":"acct","approved_at":"2026-11-29T12:00:00Z","passkey":"pk1"}],"unlock":{"arm_ns":3600000000000,"open_ns":1800000000000,"open_sets":["project"],"items_ns":{"x":60000000000}},"pending":["a","b"],"once":["c"],"once_targets":{"c":{"project":"/work/p","ref":"op://V/I/g","account":"acct","approved_at":"","passkey":""}},"deny":["d"],"install":null,"config":null,"new_passkey":null,"admin":"enroll-token acct","via":"deploy-ssh","exp":"2026-11-29T12:02:00Z","nonce":"AQI"}`

func TestCanonNonCFGolden(t *testing.T) {
	if got := string(Canonical(goldenPayload())); got != goldenCanonical {
		t.Fatalf("canonical bytes changed:\n got %s\nwant %s", got, goldenCanonical)
	}
}

// A payload with no Cloudflare decision keeps the pre-Cloudflare bytes, even
// with the new fields present and empty, so stored signatures still verify.
func TestCanonCFOmitEmpty(t *testing.T) {
	p := goldenPayload()
	p.CF, p.CFRevoke = []CFDecision{}, []string{}
	if got := string(Canonical(p)); got != goldenCanonical {
		t.Fatalf("canonical bytes changed:\n got %s\nwant %s", got, goldenCanonical)
	}
	if bytes.Contains(Canonical(goldenPayload()), []byte(`"cf`)) {
		t.Fatal("an empty Cloudflare field reached the canonical bytes")
	}
}

func cfPayload() Payload {
	return Payload{
		Action:  "approve",
		Pending: []string{"row-1"},
		CF:      []CFDecision{{ID: "row-1", Kind: "scope", Project: "/work/p", Minter: "main", Digest: "aa11", Mode: "daily"}},
		Exp:     t0.Add(2 * time.Minute),
		Nonce:   []byte{1, 2},
	}
}

// Every field of a Cloudflare decision is signed: changing any one of them
// changes the canonical bytes, so a signature cannot be moved to another scope.
func TestCanonCFSigned(t *testing.T) {
	base := Canonical(cfPayload())
	if !bytes.Contains(base, []byte(`"cf":[{`)) || !bytes.Contains(base, []byte(`"digest":"aa11"`)) {
		t.Fatalf("decision missing from canonical bytes: %s", base)
	}
	for name, edit := range map[string]func(*CFDecision){
		"digest":   func(d *CFDecision) { d.Digest = "aa12" },
		"minter":   func(d *CFDecision) { d.Minter = "other" },
		"project":  func(d *CFDecision) { d.Project = "/work/q" },
		"mode":     func(d *CFDecision) { d.Mode = "stored" },
		"kind":     func(d *CFDecision) { d.Kind = "change" },
		"vault":    func(d *CFDecision) { d.Vault = "v" },
		"lifetime": func(d *CFDecision) { d.Lifetime = time.Hour },
	} {
		p := cfPayload()
		edit(&p.CF[0])
		if bytes.Equal(Canonical(p), base) {
			t.Errorf("%s: a changed decision gives the same canonical bytes", name)
		}
	}
	rev := Payload{Action: "revoke", CFRevoke: []string{"/work/p"}, Exp: t0, Nonce: []byte{1}}
	rev2 := rev
	rev2.CFRevoke = []string{"/work/q"}
	if bytes.Equal(Canonical(rev), Canonical(rev2)) || !bytes.Contains(Canonical(rev), []byte(`"cf_revoke":["/work/p"]`)) {
		t.Errorf("revoke list not signed: %s", Canonical(rev))
	}
}

// Ruling F6: every Cloudflare decision's row is in Pending, so the existing
// all-or-nothing removal covers it.
func TestCFDecisionMustBePending(t *testing.T) {
	if err := cfPayload().Validate(); err != nil {
		t.Fatalf("valid payload refused: %v", err)
	}
	for name, edit := range map[string]func(*Payload){
		"id not pending":   func(p *Payload) { p.Pending = nil },
		"other id pending": func(p *Payload) { p.Pending = []string{"row-2"} },
		"unknown kind":     func(p *Payload) { p.CF[0].Kind = "wide" },
		"control char":     func(p *Payload) { p.CF[0].Project = "/work/\x00p" },
		"bad utf-8":        func(p *Payload) { p.CF[0].Digest = "\xff" },
		"duplicate":        func(p *Payload) { p.CF = append(p.CF, p.CF[0]) },
		"negative life":    func(p *Payload) { p.CF[0].Lifetime = -time.Hour },
		"on a revoke":      func(p *Payload) { p.Action = "revoke" },
	} {
		p := cfPayload()
		edit(&p)
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: accepted", name)
		}
	}
	rev := Payload{Action: "revoke", CFRevoke: []string{"/work/p"}}
	if err := rev.Validate(); err != nil {
		t.Errorf("a revoke of one Cloudflare scope is a component on its own: %v", err)
	}
	for name, p := range map[string]Payload{
		"revoke list on approve": {Action: "approve", Pending: []string{"x"}, CFRevoke: []string{"/work/p"}},
		"control char":           {Action: "revoke", CFRevoke: []string{"/work/\np"}},
		"empty project":          {Action: "revoke", CFRevoke: []string{""}},
	} {
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: accepted", name)
		}
	}
}
