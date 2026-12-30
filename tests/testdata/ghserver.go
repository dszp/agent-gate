// ghserver stands in for github.com in gh_helper_test.sh: an HTTP proxy that
// answers every CONNECT itself, so nothing leaves the machine, then serves
// the repositories in a directory over git's dumb HTTP protocol behind basic
// auth. It writes its certificate and proxy address to files.
//
// Usage: ghserver <repo dir> <cert file> <address file> <password>
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

type oneConn struct {
	c    chan net.Conn
	addr net.Addr
}

func (l oneConn) Accept() (net.Conn, error) { return <-l.c, nil }
func (l oneConn) Close() error              { return nil }
func (l oneConn) Addr() net.Addr            { return l.addr }

func main() {
	dir, certFile, addrFile, password := os.Args[1], os.Args[2], os.Args[3], os.Args[4]

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"github.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	check(err)
	check(os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	tunnels := oneConn{make(chan net.Conn), ln.Addr()}
	files := http.FileServer(http.Dir(dir))
	inner := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "x-access-token" || pass != password {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		files.ServeHTTP(w, r)
	})}
	go inner.Serve(tls.NewListener(tunnels, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))

	check(os.WriteFile(addrFile+".tmp", []byte(ln.Addr().String()), 0o600))
	check(os.Rename(addrFile+".tmp", addrFile))
	check(http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "github.com:443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			c.Close()
			return
		}
		tunnels.c <- c
	})))
}
