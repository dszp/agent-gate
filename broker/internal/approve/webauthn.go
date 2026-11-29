package approve

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// COSE algorithm identifiers this package accepts.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// Flags are the authenticator-data flag bits plus the signature counter.
// SignCount is reported but never enforced: 1Password (and other synced
// passkey providers) always send 0, so a counter check would reject them.
type Flags struct {
	UP, UV, BE, BS, AT bool
	SignCount          uint32
}

// Verifier checks WebAuthn ceremonies for one relying party. Origin is the
// exact string the browser reports (scheme + host + port, no trailing slash).
//
// The PRF extension output is not covered by the assertion signature, so this
// package neither sees nor validates it; the web layer passes it through.
type Verifier struct {
	RPID, Origin string
}

// NewVerifier requires a non-empty rpID and origin == "https://"+rpID (no
// port, no trailing slash). A zero Verifier fails every verification.
func NewVerifier(rpID, origin string) (Verifier, error) {
	if rpID == "" || origin == "" {
		return Verifier{}, errors.New("approve: rpID and origin are required")
	}
	if origin != "https://"+rpID {
		return Verifier{}, fmt.Errorf("approve: origin %q must be https://%s", origin, rpID)
	}
	return Verifier{RPID: rpID, Origin: origin}, nil
}

var errUnconfigured = errors.New("approve: verifier has no RPID/Origin")

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (v Verifier) checkClientData(raw []byte, wantType string) (clientData, error) {
	var cd clientData
	if v.RPID == "" || v.Origin == "" {
		return cd, errUnconfigured
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return cd, fmt.Errorf("approve: clientDataJSON: %w", err)
	}
	if cd.Type != wantType {
		return cd, fmt.Errorf("approve: clientData type %q, want %q", cd.Type, wantType)
	}
	if cd.Origin != v.Origin {
		return cd, fmt.Errorf("approve: origin %q, want %q", cd.Origin, v.Origin)
	}
	if cd.CrossOrigin {
		return cd, errors.New("approve: cross-origin ceremony")
	}
	return cd, nil
}

// parseAuthData checks the rpIdHash and returns the flags. UP and UV are both
// required for every ceremony here.
func (v Verifier) parseAuthData(ad []byte) (Flags, error) {
	if len(ad) < 37 {
		return Flags{}, errors.New("approve: authenticator data too short")
	}
	rp := sha256.Sum256([]byte(v.RPID))
	if !bytes.Equal(ad[:32], rp[:]) {
		return Flags{}, errors.New("approve: rpIdHash mismatch")
	}
	b := ad[32]
	f := Flags{
		UP: b&flagUP != 0, UV: b&flagUV != 0, BE: b&flagBE != 0, BS: b&flagBS != 0, AT: b&flagAT != 0,
		SignCount: binary.BigEndian.Uint32(ad[33:37]),
	}
	if !f.UP || !f.UV {
		return f, fmt.Errorf("approve: user presence/verification missing (UP=%v UV=%v)", f.UP, f.UV)
	}
	return f, nil
}

var aaguidLabels = map[string]string{
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud Keychain",
	"00000000-0000-0000-0000-000000000000": "unknown (zeroed)",
}

func aaguidString(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func aaguidLabel(b []byte) string {
	if l, ok := aaguidLabels[aaguidString(b)]; ok {
		return l
	}
	return "unknown"
}

// parsePublicKey parses an SPKI key and checks its type matches alg.
func parsePublicKey(spki []byte, alg int) (crypto.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("approve: public key: %w", err)
	}
	switch alg {
	case AlgES256:
		if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			return k, nil
		}
	case AlgEdDSA:
		if k, ok := pub.(ed25519.PublicKey); ok {
			return k, nil
		}
	case AlgRS256:
		if k, ok := pub.(*rsa.PublicKey); ok && k.N.BitLen() >= 2048 {
			return k, nil
		}
	default:
		return nil, fmt.Errorf("approve: unsupported algorithm %d", alg)
	}
	return nil, fmt.Errorf("approve: public key type %T does not match algorithm %d", pub, alg)
}

// VerifyRegistration checks the shape of a webauthn.create ceremony and
// returns the new Passkey (Label and Created are left for the caller). credID
// is the base64url credential id the browser reported; it must equal the id
// inside the attested credential data. wantChallenge should come from
// Challenges.TakeRegistration.
//
// This proves nothing about who is registering. With attestation "none"
// nothing in a registration is signed by a key the broker already trusts, so
// anyone who can reach the endpoint and holds a fresh challenge can register
// a key they control. The web layer must authorize registration separately:
// either an existing passkey's assertion over an add-passkey Payload whose
// NewPasskey names this credential (ID and SHA-256 of the SPKI), or, for the
// first key only, a root-printed one-time enrolment code. spki is parsed and
// type-checked against alg but not otherwise vetted.
func (v Verifier) VerifyRegistration(clientDataJSON, authData, spki []byte, alg int, wantChallenge, credID string) (store.Passkey, error) {
	cd, err := v.checkClientData(clientDataJSON, "webauthn.create")
	if err != nil {
		return store.Passkey{}, err
	}
	if wantChallenge == "" || cd.Challenge != wantChallenge {
		return store.Passkey{}, errors.New("approve: challenge mismatch")
	}
	f, err := v.parseAuthData(authData)
	if err != nil {
		return store.Passkey{}, err
	}
	if !f.AT {
		return store.Passkey{}, errors.New("approve: attested credential data missing (AT flag)")
	}
	if len(authData) < 55 {
		return store.Passkey{}, errors.New("approve: attested credential data truncated")
	}
	aaguid := authData[37:53]
	n := int(binary.BigEndian.Uint16(authData[53:55]))
	if n == 0 || len(authData) < 55+n {
		return store.Passkey{}, errors.New("approve: credential id truncated")
	}
	got := authData[55 : 55+n]
	want, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(credID, "="))
	if err != nil || !bytes.Equal(got, want) {
		return store.Passkey{}, errors.New("approve: credential id mismatch")
	}
	if _, err := parsePublicKey(spki, alg); err != nil {
		return store.Passkey{}, err
	}
	return store.Passkey{
		ID:            base64.RawURLEncoding.EncodeToString(got),
		Authenticator: aaguidLabel(aaguid),
		PublicKeySPKI: append([]byte(nil), spki...),
		Alg:           alg,
	}, nil
}

// VerifyAssertion checks a webauthn.get ceremony against pk and returns the
// challenge from clientDataJSON, which the caller must redeem with
// Challenges.Take. The signature covers authData || SHA-256(clientDataJSON).
//
// Order matters: verify the assertion first, then Take. Taking before
// verifying lets anyone who knows a challenge id burn it with a junk
// signature.
func (v Verifier) VerifyAssertion(pk store.Passkey, clientDataJSON, authData, sig []byte) (string, Flags, error) {
	cd, err := v.checkClientData(clientDataJSON, "webauthn.get")
	if err != nil {
		return "", Flags{}, err
	}
	f, err := v.parseAuthData(authData)
	if err != nil {
		return "", f, err
	}
	pub, err := parsePublicKey(pk.PublicKeySPKI, pk.Alg)
	if err != nil {
		return "", f, err
	}
	h := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authData...), h[:]...)
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		d := sha256.Sum256(signed)
		ok = ecdsa.VerifyASN1(k, d[:], sig) // DER only; raw r||s fails
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, signed, sig)
	case *rsa.PublicKey:
		d := sha256.Sum256(signed)
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil
	}
	if !ok {
		return "", f, errors.New("approve: signature did not verify")
	}
	return cd.Challenge, f, nil
}

// Platform classifies a User-Agent. iPadOS 13+ Safari reports "Macintosh",
// so an iPad in desktop mode is indistinguishable from a Mac here and is
// labelled "macos".
func Platform(userAgent string) string {
	switch {
	case strings.Contains(userAgent, "iPhone"), strings.Contains(userAgent, "iPad"), strings.Contains(userAgent, "iPod"):
		return "ios"
	case strings.Contains(userAgent, "Macintosh"):
		return "macos"
	}
	return "other"
}
