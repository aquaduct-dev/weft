package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/aquaduct-dev/weft/src/internal/util"
)

func selfSignedPEM(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func allocFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestStartProxyTLSPassthroughAndConflicts(t *testing.T) {
	pm := NewProxyManager()
	port := allocFreePort(t)

	// EnsurePort defaults tls:// to 443.
	u, _ := url.Parse("tls://k8s.brahma-s.dev")
	if err := util.EnsurePort(u); err != nil {
		t.Fatalf("EnsurePort(tls) failed: %v", err)
	}
	if u.Host != "k8s.brahma-s.dev:443" {
		t.Fatalf("EnsurePort(tls) = %q, want k8s.brahma-s.dev:443", u.Host)
	}

	// Start tcp>tls passthrough route.
	src, _ := url.Parse("tcp://127.0.0.1:6443")
	dst, _ := url.Parse(fmt.Sprintf("tls://k8s.brahma-s.dev:%d", port))
	p1, err := pm.StartProxy(src, dst, "k8s-tls", nil, nil, nil, "127.0.0.1")
	if err != nil {
		t.Fatalf("StartProxy tcp>tls failed: %v", err)
	}
	defer pm.Close("k8s-tls")
	if pm.Pool("k8s-tls") == nil {
		t.Fatal("expected pool to be registered for tls passthrough proxy")
	}
	if p1.BytesTotal() != 0 {
		t.Fatalf("expected 0 initial bytes, got %d", p1.BytesTotal())
	}

	// Different hostname on same port via http>https MUST coexist.
	certPEM, keyPEM := selfSignedPEM(t, "iron.brahma-s.dev")
	webSrc, _ := url.Parse("http://127.0.0.1:8080")
	webDst, _ := url.Parse(fmt.Sprintf("https://iron.brahma-s.dev:%d", port))
	if _, err := pm.StartProxy(webSrc, webDst, "iron-https", nil, certPEM, keyPEM, "127.0.0.1"); err != nil {
		t.Fatalf("http>https for distinct host should coexist with tcp>tls: %v", err)
	}
	defer pm.Close("iron-https")

	// Same hostname (case-insensitive) via http>https MUST conflict.
	k8sCert, k8sKey := selfSignedPEM(t, "k8s.brahma-s.dev")
	dupHTTPSDst, _ := url.Parse(fmt.Sprintf("https://K8S.BRAHMA-S.DEV:%d", port))
	if _, err := pm.StartProxy(webSrc, dupHTTPSDst, "k8s-https-dup", nil, k8sCert, k8sKey, "127.0.0.1"); !errors.Is(err, ErrProxyConflict) {
		t.Fatalf("expected ErrProxyConflict for same host https vs tls, got %v", err)
	}

	// Same hostname via tcp>tls MUST conflict.
	dupTLSDst, _ := url.Parse(fmt.Sprintf("tls://k8s.brahma-s.dev:%d", port))
	if _, err := pm.StartProxy(src, dupTLSDst, "k8s-tls-dup", nil, nil, nil, "127.0.0.1"); !errors.Is(err, ErrProxyConflict) {
		t.Fatalf("expected ErrProxyConflict for duplicate tls host, got %v", err)
	}

	// Raw tcp>tcp on same port MUST conflict.
	rawDst, _ := url.Parse(fmt.Sprintf("tcp://127.0.0.1:%d", port))
	if _, err := pm.StartProxy(src, rawDst, "raw-tcp", nil, nil, nil, "127.0.0.1"); !errors.Is(err, ErrProxyConflict) {
		t.Fatalf("expected ErrProxyConflict for tcp>tcp on same port, got %v", err)
	}

	// Plain http>http on same port MUST conflict.
	httpDst, _ := url.Parse(fmt.Sprintf("http://other.brahma-s.dev:%d", port))
	if _, err := pm.StartProxy(webSrc, httpDst, "plain-http", nil, nil, nil, "127.0.0.1"); !errors.Is(err, ErrProxyConflict) {
		t.Fatalf("expected ErrProxyConflict for http>http on TLS port, got %v", err)
	}

	// Client-side tls>tcp starts a TCPProxy on its own port.
	cliPort := allocFreePort(t)
	cliSrc, _ := url.Parse("tls://127.0.0.1:6443")
	cliDst, _ := url.Parse(fmt.Sprintf("tcp://127.0.0.1:%d", cliPort))
	if _, err := pm.StartProxy(cliSrc, cliDst, "k8s-client-side", nil, nil, nil, "127.0.0.1"); err != nil {
		t.Fatalf("StartProxy tls>tcp failed: %v", err)
	}
	defer pm.Close("k8s-client-side")
}
