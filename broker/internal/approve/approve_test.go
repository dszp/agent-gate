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
			c := ch.Issue(p)
			if c == "" {
				t.Fatal("Issue rejected a valid payload")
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
			if !bytes.Equal(Canonical(back), Canonical(p)) {
				t.Fatal("Take returned a different payload")
			}
		})
	}
}

func TestChallengeIsPayloadHash(t *testing.T) {
	ch := NewChallenges(&fakeClock{now: t0})
	p := samplePayload(1)
	sum := sha256.Sum256(Canonical(p))
	want := fmt.Sprintf("%s", b64(sum[:]))
	if got := ch.Issue(p); got != want {
		t.Fatalf("challenge %q, want %q", got, want)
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
	c := ch.Issue(samplePayload(1))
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
	c := ch.Issue(samplePayload(1))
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
	c := ch.Issue(samplePayload(1))
	clk.Advance(2 * time.Minute)
	c2 := ch.Issue(samplePayload(2))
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
	c := ch.Issue(p)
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
		c := ch.Issue(samplePayload(uint16(i)))
		if i == 0 {
			first = c
		}
		ch.mu.Lock()
		n := len(ch.open)
		ch.mu.Unlock()
		if n > 256 {
			t.Fatalf("after %d issues: %d outstanding", i+1, n)
		}
	}
	if _, err := ch.Take(first); !errors.Is(err, ErrUnknown) {
		t.Fatalf("oldest should have been evicted, got %v", err)
	}
	last := ch.Issue(samplePayload(1000))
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
		if c := ch.Issue(p); c != "" {
			t.Errorf("%s: Issue returned %q", name, c)
		}
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: Validate = %v", name, p.Validate())
		}
	}
	for _, act := range []string{"approve", "unlock", "revoke", "deny", "add-passkey", "once", "require-prf", "install", "config", "admin"} {
		if err := (Payload{Action: act, Admin: "x"}).Validate(); err != nil {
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

func b64(b []byte) string { return base64RawURL(b) }

func base64RawURL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
