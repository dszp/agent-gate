package sshagent

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type fixture struct {
	g        *Group
	client   agent.ExtendedAgent
	pub      ssh.PublicKey
	open     *atomic.Bool
	keyCalls *atomic.Int32
	events   func() []audit.Event
}

func edSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, _ := Generate()
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func appendStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// userauth builds the signed blob exactly as x/crypto's client does for a
// publickey auth attempt (RFC 4252 section 7).
func userauth(pub ssh.PublicKey, user string) []byte {
	return userauthAlg(pub, user, pub.Type())
}

func userauthAlg(pub ssh.PublicKey, user, alg string) []byte {
	var b []byte
	b = appendStr(b, "session-id-0123456789abcdef0123456789")
	b = append(b, 50)
	b = appendStr(b, user)
	b = appendStr(b, "ssh-connection")
	b = appendStr(b, "publickey")
	b = append(b, 1)
	b = appendStr(b, alg)
	b = appendStr(b, string(pub.Marshal()))
	return b
}

func userauthHostbound(pub ssh.PublicKey, user string, tail ...string) []byte {
	var b []byte
	b = appendStr(b, "session-id-0123456789abcdef0123456789")
	b = append(b, 50)
	b = appendStr(b, user)
	b = appendStr(b, "ssh-connection")
	b = appendStr(b, "publickey-hostbound-v00@openssh.com")
	b = append(b, 1)
	b = appendStr(b, pub.Type())
	b = appendStr(b, string(pub.Marshal()))
	for _, s := range tail {
		b = appendStr(b, s)
	}
	return b
}

func newGroup(s ssh.Signer, open *atomic.Bool, keyCalls *atomic.Int32, acquire func() (string, error), log func(audit.Event)) *Group {
	return NewGroup("deploy", s.PublicKey(), open.Load, func(SignRequest) (string, error) { return acquire() },
		func() (ssh.Signer, error) { keyCalls.Add(1); return s, nil }, log)
}

func setup(t *testing.T, signer ssh.Signer) *fixture {
	t.Helper()
	f := &fixture{pub: signer.PublicKey(), open: new(atomic.Bool), keyCalls: new(atomic.Int32)}
	f.open.Store(true)
	var mu sync.Mutex
	var evs []audit.Event
	f.g = newGroup(signer, f.open, f.keyCalls, func() (string, error) {
		if !f.open.Load() {
			return "locked", errors.New("locked")
		}
		return "", nil
	}, func(e audit.Event) { mu.Lock(); defer mu.Unlock(); evs = append(evs, e) })
	c, s := net.Pipe()
	t.Cleanup(func() { c.Close(); s.Close() })
	go agent.ServeAgent(f.g, s)
	f.client = agent.NewClient(c)
	f.events = func() []audit.Event { mu.Lock(); defer mu.Unlock(); return append([]audit.Event(nil), evs...) }
	return f
}

func TestLockedListsNothingAndListNeverUnseals(t *testing.T) {
	f := setup(t, edSigner(t))
	f.open.Store(false)
	keys, err := f.client.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("locked List = %v, %v; want empty, nil", keys, err)
	}
	f.open.Store(true)
	keys, err = f.client.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "deploy" {
		t.Fatalf("unlocked List = %v, %v; want 1 key commented with group", keys, err)
	}
	if n := f.keyCalls.Load(); n != 0 {
		t.Errorf("List called key() %d times, want 0", n)
	}
}

func TestUnlockedSignsAndLogs(t *testing.T) {
	f := setup(t, edSigner(t))
	data := userauth(f.pub, "alice")
	sig, err := f.client.Sign(f.pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	evs := f.events()
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1", len(evs))
	}
	e := evs[0]
	if e.Type != "ssh-sign" || e.Item != "deploy" || e.Result != "served" {
		t.Errorf("event = %+v", e)
	}
	for _, want := range []string{"fp=" + ssh.FingerprintSHA256(f.pub), "alg=ssh-ed25519", `user="alice"`} {
		if !strings.Contains(e.Detail, want) {
			t.Errorf("detail %q missing %q", e.Detail, want)
		}
	}
}

func TestCannotAddOrExport(t *testing.T) {
	f := setup(t, edSigner(t))
	priv, _ := Generate()
	if err := f.client.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Error("Add succeeded")
	}
	if err := f.client.Remove(f.pub); err == nil {
		t.Error("Remove succeeded")
	}
	if err := f.client.RemoveAll(); err == nil {
		t.Error("RemoveAll succeeded")
	}
	if err := f.client.Lock([]byte("x")); err == nil {
		t.Error("Lock succeeded")
	}
	if err := f.client.Unlock([]byte("x")); err == nil {
		t.Error("Unlock succeeded")
	}
	if _, err := f.client.Extension("query", nil); err == nil {
		t.Error("Extension succeeded")
	}
}

func TestDirectMethodErrors(t *testing.T) {
	s := edSigner(t)
	var kc atomic.Int32
	var open atomic.Bool
	g := newGroup(s, &open, &kc, func() (string, error) { return "", nil }, func(audit.Event) {})
	if _, err := g.Signers(); err == nil || err.Error() != "not supported" {
		t.Errorf("Signers err = %v", err)
	}
	if err := g.Add(agent.AddedKey{}); err == nil || err.Error() != "not supported" {
		t.Errorf("Add err = %v", err)
	}
	if _, err := g.Extension("x", nil); err != agent.ErrExtensionUnsupported {
		t.Errorf("Extension err = %v", err)
	}
}

func TestRelockStopsSigningWithoutUnsealing(t *testing.T) {
	f := setup(t, edSigner(t))
	data := userauth(f.pub, "alice")
	if _, err := f.client.Sign(f.pub, data); err != nil {
		t.Fatal(err)
	}
	f.open.Store(false)
	if _, err := f.client.Sign(f.pub, data); err == nil {
		t.Fatal("Sign succeeded while locked")
	}
	if n := f.keyCalls.Load(); n != 1 {
		t.Errorf("key() calls = %d, want 1 (refused sign must not unseal)", n)
	}
	evs := f.events()
	if len(evs) != 2 {
		t.Fatalf("events = %d, want 2", len(evs))
	}
	if r := evs[1]; r.Type != "ssh-sign" || r.Result != "refused" || r.Word != "locked" || r.Item != "deploy" {
		t.Errorf("refusal event = %+v", r)
	}
}

func TestUnknownKeyRefusedAndAudited(t *testing.T) {
	f := setup(t, edSigner(t))
	other := edSigner(t).PublicKey()
	if _, err := f.client.Sign(other, userauth(other, "x")); err == nil {
		t.Fatal("signed with a key the group does not hold")
	}
	evs := f.events()
	if len(evs) != 1 || evs[0].Result != "refused" || evs[0].Word != "unknown-key" {
		t.Errorf("events = %+v", evs)
	}
	if f.keyCalls.Load() != 0 {
		t.Error("key() called for unknown key")
	}
}

func TestOnlyUserauthIsSigned(t *testing.T) {
	f := setup(t, edSigner(t))
	// SSHSIG-style blob: magic preamble, namespace, hash alg, hash.
	sshsig := append([]byte("SSHSIG"), make([]byte, 64)...)
	good := userauth(f.pub, "alice")
	other := edSigner(t).PublicKey()
	cases := map[string][]byte{
		"sshsig":         sshsig,
		"empty":          nil,
		"truncated":      good[:len(good)-5],
		"trailing":       append(append([]byte(nil), good...), 0),
		"other-key-blob": userauth(other, "alice"),
	}
	for name, data := range cases {
		if _, err := f.client.Sign(f.pub, data); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	evs := f.events()
	if len(evs) != len(cases) {
		t.Fatalf("events = %d, want %d", len(evs), len(cases))
	}
	for _, e := range evs {
		if e.Result != "refused" || e.Word != "not-userauth" {
			t.Errorf("event = %+v", e)
		}
	}
	if f.keyCalls.Load() != 0 {
		t.Error("key() called for refused payloads")
	}
}

func TestRSAFlagsHonored(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, s)
	for flag, alg := range map[agent.SignatureFlags]string{
		agent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256,
		agent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512,
	} {
		data := userauthAlg(f.pub, "alice", alg)
		sig, err := f.client.SignWithFlags(f.pub, data, flag)
		if err != nil {
			t.Fatalf("flag %d: %v", flag, err)
		}
		if sig.Format != alg {
			t.Errorf("flag %d: format %q, want %q", flag, sig.Format, alg)
		}
		if err := f.pub.Verify(data, sig); err != nil {
			t.Errorf("flag %d: verify: %v", flag, err)
		}
	}
	evs := f.events()
	if len(evs) != 2 || !strings.Contains(evs[0].Detail+evs[1].Detail, "alg=rsa-sha2-") {
		t.Errorf("events = %+v", evs)
	}
}

func marshal(b *pem.Block) []byte { return pem.EncodeToMemory(b) }

func TestImportEncryptedKey(t *testing.T) {
	priv, _ := Generate()
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("hunter2-test"))
	if err != nil {
		t.Fatal(err)
	}
	p := marshal(blk)
	if _, err := ParseImport(p, []byte("hunter2-test")); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	_, err = ParseImport(p, []byte("wrong-pass-xyz"))
	if err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if strings.Contains(err.Error(), "wrong-pass-xyz") || strings.Contains(err.Error(), "hunter2-test") {
		t.Errorf("error leaks passphrase: %v", err)
	}
	if _, err := ParseImport(p, nil); err == nil {
		t.Error("encrypted key parsed with no passphrase")
	}
}

func TestImportUnencrypted(t *testing.T) {
	priv, _ := Generate()
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ParseImport(marshal(blk), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cs.Public() == nil {
		t.Error("no public key")
	}
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, sock
}

func TestServeOverUnixSocket(t *testing.T) {
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	done := make(chan struct{})
	go func() { Serve(l, f.g); close(done) }()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data := userauth(f.pub, "bob")
	sig, err := agent.NewClient(conn).Sign(f.pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	l.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after listener closed")
	}
}

// A budget of one under 20 concurrent connections yields exactly one signature.
func TestBudgetOfOneUnderConcurrency(t *testing.T) {
	s := edSigner(t)
	var open atomic.Bool
	open.Store(true)
	var kc, budget atomic.Int32
	budget.Store(1)
	g := newGroup(s, &open, &kc, func() (string, error) {
		if budget.Add(-1) < 0 {
			return "budget", errors.New("budget exhausted")
		}
		return "", nil
	}, func(audit.Event) {})
	l, sock := listen(t)
	go Serve(l, g)
	data := userauth(s.PublicKey(), "carol")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("unix", sock)
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := agent.NewClient(c).Sign(s.PublicKey(), data); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || kc.Load() != 1 {
		t.Errorf("signatures = %d, key() calls = %d; want 1 and 1", ok.Load(), kc.Load())
	}
}

type flakyListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
	calls int
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	f.calls++
	if f.fails > 0 {
		f.fails--
		f.mu.Unlock()
		return nil, errors.New("accept: too many open files")
	}
	f.mu.Unlock()
	return f.Listener.Accept()
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	fl := &flakyListener{Listener: l, fails: 4}
	done := make(chan struct{})
	go func() { Serve(fl, f.g); close(done) }()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data := userauth(f.pub, "dave")
	if _, err := agent.NewClient(conn).Sign(f.pub, data); err != nil {
		t.Fatalf("sign after accept errors: %v", err)
	}
	select {
	case <-done:
		t.Fatal("Serve returned on a transient accept error")
	default:
	}
	l.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after close")
	}
}

func TestIdleConnectionClosed(t *testing.T) {
	old := idleTimeout
	idleTimeout = 100 * time.Millisecond
	defer func() { idleTimeout = old }()
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	go Serve(l, f.g)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("idle conn not closed by server: %v", err)
	}
}

func TestLifetimeCapsTricklingConnection(t *testing.T) {
	oi, ol := idleTimeout, maxLifetime
	idleTimeout, maxLifetime = time.Second, 200*time.Millisecond
	defer func() { idleTimeout, maxLifetime = oi, ol }()
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	go Serve(l, f.g)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := conn.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("conn not closed by lifetime cap: %v", err)
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("closed after %v, want about the 200ms lifetime", d)
	}
}

func TestOversizedFrameRejected(t *testing.T) {
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	go Serve(l, f.g)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 1<<20)
	conn.Write(hdr[:])
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := conn.Read(make([]byte, 16)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("oversized frame not rejected: n=%d err=%v", n, err)
	}
}

func TestConnectionCap(t *testing.T) {
	old := maxConns
	maxConns = 2
	defer func() { maxConns = old }()
	f := setup(t, edSigner(t))
	l, sock := listen(t)
	go Serve(l, f.g)
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		defer c.Close()
	}
	time.Sleep(100 * time.Millisecond) // let the server take both slots
	over, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	over.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("over-cap connection not closed: %v", err)
	}
	_ = held
}

func TestHostboundUserauth(t *testing.T) {
	f := setup(t, edSigner(t))
	host := edSigner(t).PublicKey()
	data := userauthHostbound(f.pub, "alice", string(host.Marshal()))
	sig, err := f.client.Sign(f.pub, data)
	if err != nil {
		t.Fatalf("hostbound refused: %v", err)
	}
	if err := f.pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	evs := f.events()
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "host="+ssh.FingerprintSHA256(host)) {
		t.Errorf("events = %+v", evs)
	}
}

func TestHostboundBadTailRefused(t *testing.T) {
	f := setup(t, edSigner(t))
	host := edSigner(t).PublicKey()
	good := string(host.Marshal())
	cases := map[string][]byte{
		"garbage-hostkey": userauthHostbound(f.pub, "a", "not a key"),
		"missing-hostkey": userauthHostbound(f.pub, "a"),
		"two-strings":     userauthHostbound(f.pub, "a", good, good),
		"trailing-bytes":  append(userauthHostbound(f.pub, "a", good), 0),
	}
	for name, data := range cases {
		if _, err := f.client.Sign(f.pub, data); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	// Plain publickey with a trailing host key is not hostbound: refused.
	plain := append(userauth(f.pub, "a"), appendStr(nil, good)...)
	if _, err := f.client.Sign(f.pub, plain); err == nil {
		t.Error("plain publickey with trailing bytes signed")
	}
	for _, e := range f.events() {
		if e.Result != "refused" || e.Word != "not-userauth" {
			t.Errorf("event = %+v", e)
		}
	}
	if f.keyCalls.Load() != 0 {
		t.Error("key() called")
	}
}

func TestAlgMustMatchKeyAndFlags(t *testing.T) {
	// ed25519: alg must be the key type.
	f := setup(t, edSigner(t))
	bad := userauth(f.pub, "a")
	bad = []byte(strings.Replace(string(bad), "ssh-ed25519", "ssh-ed25518", 1)) // same length, different name
	if _, err := f.client.Sign(f.pub, bad); err == nil {
		t.Error("ed25519 with wrong alg signed")
	}
	if len(f.events()) != 1 || f.events()[0].Word != "not-userauth" {
		t.Errorf("events = %+v", f.events())
	}

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(k)
	r := setup(t, s)
	ua := func(alg string) []byte { return userauthAlg(r.pub, "u", alg) }
	type tc struct {
		alg   string
		flags agent.SignatureFlags
		ok    bool
	}
	for _, c := range []tc{
		{"rsa-sha2-256", agent.SignatureFlagRsaSha256, true},
		{"rsa-sha2-512", agent.SignatureFlagRsaSha512, true},
		{"ssh-rsa", 0, true},
		{"rsa-sha2-256", agent.SignatureFlagRsaSha512, false},
		{"rsa-sha2-512", 0, false},
		{"ssh-rsa", agent.SignatureFlagRsaSha256, false},
		{"ssh-ed25519", 0, false},
	} {
		_, err := r.client.SignWithFlags(r.pub, ua(c.alg), c.flags)
		if (err == nil) != c.ok {
			t.Errorf("alg %s flags %d: err=%v, want ok=%v", c.alg, c.flags, err, c.ok)
		}
	}
}

func TestUserIsQuotedInDetail(t *testing.T) {
	f := setup(t, edSigner(t))
	if _, err := f.client.Sign(f.pub, userauth(f.pub, "x fp=forged")); err != nil {
		t.Fatal(err)
	}
	d := f.events()[0].Detail
	if !strings.Contains(d, `user="x fp=forged"`) {
		t.Errorf("detail = %q", d)
	}
}

// Final review m17: an empty session ID is not a userauth request.
func TestEmptySessionIDRefused(t *testing.T) {
	s := edSigner(t)
	data := userauth(s.PublicKey(), "deploy")
	sid := len("session-id-0123456789abcdef0123456789")
	empty := append(binary.BigEndian.AppendUint32(nil, 0), data[4+sid:]...)
	if _, _, err := parseUserauth(empty, s.PublicKey(), 0); err == nil {
		t.Fatal("empty session ID accepted")
	}
	if _, _, err := parseUserauth(data, s.PublicKey(), 0); err != nil {
		t.Fatal(err)
	}
}

// Re-review Minor 4: a remote user over 64 bytes is not a userauth request.
func TestLongUserRefused(t *testing.T) {
	s := edSigner(t)
	if _, _, err := parseUserauth(userauth(s.PublicKey(), strings.Repeat("u", 65)), s.PublicKey(), 0); err == nil {
		t.Fatal("65-byte user accepted")
	}
	if _, _, err := parseUserauth(userauth(s.PublicKey(), strings.Repeat("u", 64)), s.PublicKey(), 0); err != nil {
		t.Fatal(err)
	}
}
