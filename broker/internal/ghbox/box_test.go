package ghbox

import (
	"bytes"
	"testing"
)

var secret = []byte("ghs_fakeTokenForTestsOnly")

func keys(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv, pub, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func seal(t *testing.T, pub []byte) []byte {
	t.Helper()
	box, err := Seal(pub, secret)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// mustFail asserts Open rejects box and returns no plaintext. Messages
// never print the values involved.
func mustFail(t *testing.T, name string, priv, box []byte) {
	t.Helper()
	got, err := Open(priv, box)
	if err == nil {
		t.Errorf("%s: Open succeeded, want error", name)
		return
	}
	if got != nil {
		t.Errorf("%s: Open returned data with its error", name)
	}
	if bytes.Contains([]byte(err.Error()), secret) {
		t.Errorf("%s: error text contains the plaintext", name)
	}
}

func TestRoundTrip(t *testing.T) {
	priv, pub := keys(t)
	if len(priv) != 32 || len(pub) != 32 {
		t.Fatalf("key lengths %d/%d, want 32/32", len(priv), len(pub))
	}
	box := seal(t, pub)
	if bytes.Contains(box, secret) {
		t.Fatal("box contains the plaintext")
	}
	if want := 1 + 32 + 12 + len(secret) + 16; len(box) != want {
		t.Fatalf("box length %d, want %d", len(box), want)
	}
	if box[0] != 1 {
		t.Fatalf("box version %d, want 1", box[0])
	}
	got, err := Open(priv, box)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("round trip changed the plaintext")
	}
}

func TestWrongKeyFails(t *testing.T) {
	_, pub := keys(t)
	other, _ := keys(t)
	mustFail(t, "other key", other, seal(t, pub))
}

func TestTamperFails(t *testing.T) {
	priv, pub := keys(t)
	box := seal(t, pub)
	for name, i := range map[string]int{
		"version":    0,
		"ephemeral":  1,
		"eph top":    32, // X25519 ignores the top bit of this byte
		"nonce":      33,
		"ciphertext": 45,
		"tag":        len(box) - 1,
	} {
		bad := bytes.Clone(box)
		bad[i] ^= 0x80
		mustFail(t, name, priv, bad)
	}
	mustFail(t, "appended byte", priv, append(bytes.Clone(box), 0))
	for n := range len(box) {
		if _, err := Open(priv, box[:n]); err == nil {
			t.Errorf("truncated to %d bytes: Open succeeded", n)
		}
	}
}

func TestTwoSealsDiffer(t *testing.T) {
	_, pub := keys(t)
	a, b := seal(t, pub), seal(t, pub)
	if bytes.Equal(a[1:33], b[1:33]) {
		t.Error("ephemeral key repeated")
	}
	if bytes.Equal(a[33:45], b[33:45]) {
		t.Error("nonce repeated")
	}
	if bytes.Equal(a[45:], b[45:]) {
		t.Error("ciphertext repeated")
	}
}

func TestBadVersion(t *testing.T) {
	priv, pub := keys(t)
	box := seal(t, pub)
	for _, v := range []byte{0, 2, 255} {
		bad := bytes.Clone(box)
		bad[0] = v
		mustFail(t, "version", priv, bad)
	}
}

func TestBadKeys(t *testing.T) {
	priv, pub := keys(t)
	box := seal(t, pub)
	for name, k := range map[string][]byte{
		"nil": nil, "short": make([]byte, 31), "long": make([]byte, 33),
	} {
		if _, err := Seal(k, secret); err == nil {
			t.Errorf("Seal with %s public key succeeded", name)
		}
		mustFail(t, name+" private key", k, box)
	}
	// A low-order point gives an all-zero shared secret.
	if _, err := Seal(make([]byte, 32), secret); err == nil {
		t.Error("Seal to the zero point succeeded")
	}
	zeroEph := bytes.Clone(box)
	clear(zeroEph[1:33])
	mustFail(t, "zero ephemeral point", priv, zeroEph)
}
