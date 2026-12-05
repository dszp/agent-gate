// Package sshsig produces and checks OpenSSH signatures in the SSHSIG format
// (OpenSSH PROTOCOL.sshsig), the format `ssh-keygen -Y sign` writes and git
// verifies for gpg.format = ssh. golang.org/x/crypto/ssh has no SSHSIG
// support, so the small wire format lives here.
package sshsig

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	magic    = "SSHSIG"
	version  = 1
	hashAlg  = "sha512"
	armorBeg = "-----BEGIN SSH SIGNATURE-----"
	armorEnd = "-----END SSH SIGNATURE-----"
	// lineLen matches ssh-keygen's base64 wrapping.
	lineLen = 70
)

// signedData is what the key actually signs: the magic preamble, the
// namespace, an empty reserved field, the hash name and H(message). Signing a
// hash under a namespace means a signature made here can never pass as an SSH
// authentication signature, or as one for another namespace.
func signedData(namespace string, message []byte) []byte {
	h := sha512.Sum512(message)
	return append([]byte(magic), ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Digest                    []byte
	}{namespace, "", hashAlg, h[:]})...)
}

// blob is the signature's wire form before armoring.
type blob struct {
	Version   uint32
	PublicKey []byte
	Namespace string
	Reserved  string
	Hash      string
	Signature []byte
}

// Sign signs message for namespace with signer and returns the armored
// signature, newline-terminated, as ssh-keygen writes it to <file>.sig.
//
// RSA keys sign with rsa-sha2-512: SSHSIG verifiers refuse SHA-1 ssh-rsa
// signatures.
func Sign(signer ssh.Signer, namespace string, message []byte) ([]byte, error) {
	if namespace == "" {
		return nil, errors.New("sshsig: empty namespace")
	}
	pub := signer.PublicKey()
	data := signedData(namespace, message)
	var sig *ssh.Signature
	var err error
	if pub.Type() == ssh.KeyAlgoRSA {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("sshsig: RSA signer cannot use rsa-sha2-512")
		}
		sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, err
	}
	raw := append([]byte(magic), ssh.Marshal(blob{
		Version: version, PublicKey: pub.Marshal(), Namespace: namespace,
		Hash: hashAlg, Signature: ssh.Marshal(sig),
	})...)
	return armor(raw), nil
}

func armor(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b bytes.Buffer
	b.WriteString(armorBeg + "\n")
	for len(enc) > lineLen {
		b.WriteString(enc[:lineLen] + "\n")
		enc = enc[lineLen:]
	}
	b.WriteString(enc + "\n" + armorEnd + "\n")
	return b.Bytes()
}

// Verify checks an armored signature over message for namespace and returns
// the public key that made it. The caller decides whether that key is
// trusted; Verify only proves the signature is internally valid.
func Verify(armored []byte, namespace string, message []byte) (ssh.PublicKey, error) {
	text := strings.TrimSpace(string(armored))
	body, ok := strings.CutPrefix(text, armorBeg)
	if !ok {
		return nil, errors.New("sshsig: missing armor")
	}
	body, ok = strings.CutSuffix(body, armorEnd)
	if !ok {
		return nil, errors.New("sshsig: missing armor")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, errors.New("sshsig: bad base64")
	}
	rest, ok := bytes.CutPrefix(raw, []byte(magic))
	if !ok {
		return nil, errors.New("sshsig: bad magic")
	}
	var b blob
	if err := ssh.Unmarshal(rest, &b); err != nil {
		return nil, errors.New("sshsig: malformed signature")
	}
	if b.Version != version || b.Namespace != namespace || b.Hash != hashAlg {
		return nil, errors.New("sshsig: version, namespace or hash mismatch")
	}
	pub, err := ssh.ParsePublicKey(b.PublicKey)
	if err != nil {
		return nil, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(b.Signature, &sig); err != nil {
		return nil, errors.New("sshsig: malformed signature")
	}
	if pub.Type() == ssh.KeyAlgoRSA && sig.Format != ssh.KeyAlgoRSASHA512 && sig.Format != ssh.KeyAlgoRSASHA256 {
		return nil, errors.New("sshsig: RSA signature must use SHA-2")
	}
	if err := pub.Verify(signedData(namespace, message), &sig); err != nil {
		return nil, err
	}
	return pub, nil
}
