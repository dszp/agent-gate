package approve

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"
)

// softAuth is a software passkey: it builds authData and clientDataJSON and
// signs like a real authenticator, so tests exercise the verifier end to end.
type softAuth struct {
	t      *testing.T
	rpID   string
	origin string
	signer crypto.Signer
	alg    int
	credID []byte
	aaguid [16]byte
	flags  byte // flags for assertions; registration adds AT
	count  uint32
}

const flagsUPUV = flagUP | flagUV

func newSoft(t *testing.T, alg int, rpID, origin string) *softAuth {
	t.Helper()
	var s crypto.Signer
	var err error
	switch alg {
	case AlgES256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, s, err = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	cred := make([]byte, 32)
	rand.Read(cred)
	return &softAuth{t: t, rpID: rpID, origin: origin, signer: s, alg: alg, credID: cred, flags: flagsUPUV}
}

func (a *softAuth) spki() []byte {
	b, err := x509.MarshalPKIXPublicKey(a.signer.Public())
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

func (a *softAuth) id() string { return base64.RawURLEncoding.EncodeToString(a.credID) }

func (a *softAuth) authData(flags byte, attested bool) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, a.count)
	if attested {
		ad = append(ad, a.aaguid[:]...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.credID)))
		ad = append(ad, a.credID...)
		ad = append(ad, 0xa0) // stand-in COSE key; the verifier does not parse it
	}
	return ad
}

func (a *softAuth) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

// register returns clientDataJSON, authData, spki for a webauthn.create.
func (a *softAuth) register(challenge string) (cd, ad, spki []byte) {
	return a.clientData("webauthn.create", challenge), a.authData(a.flags|flagAT, true), a.spki()
}

// assert returns clientDataJSON, authData, signature for a webauthn.get.
func (a *softAuth) assert(challenge string) (cd, ad, sig []byte) {
	cd = a.clientData("webauthn.get", challenge)
	ad = a.authData(a.flags, false)
	return cd, ad, a.sign(ad, cd)
}

func (a *softAuth) sign(ad, cd []byte) []byte {
	h := sha256.Sum256(cd)
	msg := append(append([]byte{}, ad...), h[:]...)
	var sig []byte
	var err error
	switch a.alg {
	case AlgEdDSA:
		sig, err = a.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		d := sha256.Sum256(msg)
		sig, err = a.signer.Sign(rand.Reader, d[:], crypto.SHA256) // ECDSA: DER; RSA: PKCS1v15
	}
	if err != nil {
		a.t.Fatal(err)
	}
	return sig
}

// fakeClock is an injectable grants.Clock.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }
