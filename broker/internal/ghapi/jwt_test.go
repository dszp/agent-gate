package ghapi_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghapi"
)

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("PRIVATE KEY", der)
}

func decodeSegment(t *testing.T, seg string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSignJWTClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt, err := ghapi.SignJWT(testKey(), "example-client-id", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d segments", len(parts))
	}
	if h := decodeSegment(t, parts[0]); h["alg"] != "RS256" || h["typ"] != "JWT" {
		t.Errorf("header = %v", h)
	}
	c := decodeSegment(t, parts[1])
	if c["iss"] != "example-client-id" {
		t.Errorf("iss = %v", c["iss"])
	}
	if c["iat"] != float64(now.Unix()-60) {
		t.Errorf("iat = %v, want now-60", c["iat"])
	}
	if c["exp"] != float64(now.Unix()+540) {
		t.Errorf("exp = %v, want now+540", c["exp"])
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&testKey().PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature: %v", err)
	}
}

func TestSignJWTRefusesMissingInputs(t *testing.T) {
	if _, err := ghapi.SignJWT(nil, "example-client-id", time.Now()); err == nil {
		t.Error("nil key accepted")
	}
	if _, err := ghapi.SignJWT(testKey(), "", time.Now()); err == nil {
		t.Error("empty client ID accepted")
	}
}

func TestParseKeyFormats(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(testKey()))

	for name, in := range map[string][]byte{"PKCS#1": pkcs1, "PKCS#8": pkcs8(t, testKey())} {
		k, err := ghapi.ParseKey(in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !k.Equal(testKey()) {
			t.Errorf("%s: parsed a different key", name)
		}
	}
	for name, in := range map[string][]byte{
		"1024-bit PKCS#1": pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(small)),
		"1024-bit PKCS#8": pkcs8(t, small),
		"EC SEC1":         pemBlock("EC PRIVATE KEY", ecDER),
		"EC PKCS#8":       pkcs8(t, ec),
		"wrong label":     pemBlock("CERTIFICATE", x509.MarshalPKCS1PrivateKey(testKey())),
		"bad DER":         pemBlock("RSA PRIVATE KEY", []byte("nonsense")),
		"two keys":        append(append([]byte{}, pkcs1...), pkcs1...),
		"garbage":         []byte("not a key"),
		"leading text":    append([]byte("junk\n"), pkcs1...),
		"broken first":    append([]byte("-----BEGIN JUNK\n"), pkcs1...),
		"empty":           nil,
	} {
		if _, err := ghapi.ParseKey(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
