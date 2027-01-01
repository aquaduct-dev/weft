package vhost

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestCAAndLeaf(t *testing.T, cn string, ips []net.IP, dnsNames []string) (caPEM, leafCertPEM, leafKeyPEM []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + "-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	return caPEM, leafCertPEM, leafKeyPEM
}

func startCustomTLSBackend(t *testing.T, certPEM, keyPEM []byte, handler http.Handler) *httptest.Server {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load backend keypair: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func allocFreeVHostPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestHTTPSUpstreamUsesServiceAccountCAAndRejectsUntrusted(t *testing.T) {
	caPEM, leafCertPEM, leafKeyPEM := generateTestCAAndLeaf(t, "k3s-backend", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	backend := startCustomTLSBackend(t, leafCertPEM, leafKeyPEM, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"kind":"Status","code":401}`))
	}))

	targetURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}

	// 1. Without the custom CA loaded, x509 validation MUST fail (no InsecureSkipVerify).
	origCAPath := serviceAccountCAPath
	serviceAccountCAPath = filepath.Join(t.TempDir(), "missing-ca.crt")
	t.Cleanup(func() { serviceAccountCAPath = origCAPath })
	t.Setenv("WEFT_UPSTREAM_CA_FILE", "")

	mgrUntrusted := NewVHostProxyManager()
	portUntrusted := allocFreeVHostPort(t)
	vpUntrusted := mgrUntrusted.Proxy("127.0.0.1", portUntrusted)
	closer1, _, err := vpUntrusted.AddHost(RouteConfig{
		Host:   "k8s.example.test",
		Target: targetURL,
	})
	if err != nil {
		t.Fatalf("AddHost untrusted: %v", err)
	}
	t.Cleanup(func() { _ = closer1.Close() })

	req1, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/version", portUntrusted), nil)
	req1.Host = "k8s.example.test"
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("request to proxy (untrusted backend): %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when upstream CA is untrusted, got %d", resp1.StatusCode)
	}

	// 2. With serviceAccountCAPath pointing to the backend's CA, request succeeds and forwards headers.
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	serviceAccountCAPath = caFile

	mgrTrusted := NewVHostProxyManager()
	portTrusted := allocFreeVHostPort(t)
	vpTrusted := mgrTrusted.Proxy("127.0.0.1", portTrusted)
	closer2, _, err := vpTrusted.AddHost(RouteConfig{
		Host:   "k8s.example.test",
		Target: targetURL,
	})
	if err != nil {
		t.Fatalf("AddHost trusted: %v", err)
	}
	t.Cleanup(func() { _ = closer2.Close() })

	req2, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/version", portTrusted), nil)
	req2.Host = "k8s.example.test"
	req2.Header.Set("Authorization", "Bearer test-sa-token")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("request to proxy (trusted backend): %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from backend, got %d (%s)", resp2.StatusCode, string(body2))
	}
	if got := resp2.Header.Get("X-Backend-Auth"); got != "Bearer test-sa-token" {
		t.Fatalf("X-Backend-Auth = %q, want Bearer test-sa-token", got)
	}
}

func TestHTTPSUpstreamPreservesUpgradeStreaming(t *testing.T) {
	caPEM, leafCertPEM, leafKeyPEM := generateTestCAAndLeaf(t, "k3s-upgrade", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	backend := startCustomTLSBackend(t, leafCertPEM, leafKeyPEM, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "SPDY/3.1") {
			http.Error(w, "missing upgrade header", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "SPDY/3.1")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = buf.Flush()
		line, err := buf.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "echo:"+line)
	}))

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	origCAPath := serviceAccountCAPath
	serviceAccountCAPath = caFile
	t.Cleanup(func() { serviceAccountCAPath = origCAPath })
	t.Setenv("WEFT_UPSTREAM_CA_FILE", "")

	targetURL, _ := url.Parse(backend.URL)
	mgr := NewVHostProxyManager()
	port := allocFreeVHostPort(t)
	vp := mgr.Proxy("127.0.0.1", port)
	closer, _, err := vp.AddHost(RouteConfig{
		Host:   "k8s.example.test",
		Target: targetURL,
	})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq := "POST /api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n" +
		"Host: k8s.example.test:6443\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: SPDY/3.1\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "kubectl-exec-payload\n"); err != nil {
		t.Fatalf("write upgraded payload: %v", err)
	}
	got, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read upgraded echo: %v", err)
	}
	if got != "echo:kubectl-exec-payload\n" {
		t.Fatalf("upgraded stream echo = %q, want %q", got, "echo:kubectl-exec-payload\n")
	}
}
