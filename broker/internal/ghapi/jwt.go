package ghapi

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const (
	minKeyBits = 2048
	// GitHub allows exp at most 10 minutes ahead; the minute of backdating
	// covers a clock that runs ahead of GitHub's.
	jwtBackdate = 60 * time.Second
	jwtLifetime = 9 * time.Minute
)

// ParseKey reads an app private key: one PEM block, PKCS#1 ("RSA PRIVATE
// KEY") or PKCS#8 ("PRIVATE KEY"), RSA of at least 2048 bits. Its errors
// never carry any of the input.
func ParseKey(data []byte) (*rsa.PrivateKey, error) {
	// pem.Decode skips whatever precedes a block it can read.
	whole := bytes.TrimSpace(data)
	block, rest := pem.Decode(whole)
	if !bytes.HasPrefix(whole, []byte("-----BEGIN ")) || bytes.Count(whole, []byte("-----BEGIN ")) != 1 ||
		block == nil || len(rest) != 0 {
		return nil, errors.New("ghapi: the key must be a single PEM block")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("ghapi: not a valid PKCS#1 RSA private key")
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("ghapi: not a valid PKCS#8 private key")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("ghapi: the key is not RSA")
		}
		key = rk
	default:
		return nil, errors.New("ghapi: the PEM block is not a private key")
	}
	if key.N.BitLen() < minKeyBits {
		return nil, fmt.Errorf("ghapi: the RSA key is under %d bits", minKeyBits)
	}
	return key, nil
}

// SignJWT returns the RS256 app JWT that authenticates as clientID.
func SignJWT(key *rsa.PrivateKey, clientID string, now time.Time) (string, error) {
	if key == nil || clientID == "" {
		return "", errors.New("ghapi: a JWT needs a key and a client ID")
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", fmt.Errorf("ghapi: encode JWT header: %w", err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": clientID,
		"iat": now.Add(-jwtBackdate).Unix(),
		"exp": now.Add(jwtLifetime).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("ghapi: encode JWT claims: %w", err)
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("ghapi: sign JWT: %w", err)
	}
	return signed + "." + enc.EncodeToString(sig), nil
}
