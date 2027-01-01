package proxy

import (
	"bufio"
	"context"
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

func generateCAAndCert(t *testing.T, cn string, ips []net.IP, dnsNames []string) (caPEM, certPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: cn + "-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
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
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestStartProxyHTTPSTerminationAndReencryption(t *testing.T) {
	// Distinct CAs for the upstream HTTPS backend (simulating k3s-server-ca)
	// and the public Weft TLS listener (simulating Let's Encrypt).
	backendCAPEM, backendCertPEM, backendKeyPEM := generateCAAndCert(t, "k3s-api", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	edgeCAPEM, edgeCertPEM, edgeKeyPEM := generateCAAndCert(t, "k8s.brahma-s.dev", nil, []string{"k8s.brahma-s.dev"})

	backendPair, err := tls.X509KeyPair(backendCertPEM, backendKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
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
			_, _ = io.WriteString(conn, "ws:"+line)
			return
		}
		w.Header().Set("X-Got-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("k8s-reencrypted-ok"))
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{backendPair}}
	backend.StartTLS()
	defer backend.Close()

	caFile := filepath.Join(t.TempDir(), "backend-ca.crt")
	if err := os.WriteFile(caFile, backendCAPEM, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEFT_UPSTREAM_CA_FILE", caFile)

	// Simulate the 2-hop tunnel:
	//   Hop 2 (client side): https>http  (local https://backend -> internal http://k8s.brahma-s.dev:<midPort>)
	//   Hop 1 (server side): http>https  (internal http://127.0.0.1:<midPort> -> public https://k8s.brahma-s.dev:<edgePort>)
	midPort := allocFreePort(t)
	edgePort := allocFreePort(t)

	clientPM := NewProxyManager()
	backendURL, _ := url.Parse(backend.URL)
	midURL, _ := url.Parse(fmt.Sprintf("http://k8s.brahma-s.dev:%d", midPort))
	if _, err := clientPM.StartProxy(backendURL, midURL, "k8s-client-hop", nil, nil, nil, "127.0.0.1"); err != nil {
		t.Fatalf("StartProxy https>http failed: %v", err)
	}
	defer clientPM.Close("k8s-client-hop")

	serverPM := NewProxyManager()
	midSrcURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", midPort))
	edgeDstURL, _ := url.Parse(fmt.Sprintf("https://k8s.brahma-s.dev:%d", edgePort))
	if _, err := serverPM.StartProxy(midSrcURL, edgeDstURL, "k8s-server-hop", nil, edgeCertPEM, edgeKeyPEM, "127.0.0.1"); err != nil {
		t.Fatalf("StartProxy http>https failed: %v", err)
	}
	defer serverPM.Close("k8s-server-hop")

	// Client trusts ONLY the edge CA (simulating system roots trusting Let's Encrypt, NOT k3s-server-ca).
	edgeRoots := x509.NewCertPool()
	edgeRoots.AppendCertsFromPEM(edgeCAPEM)

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: edgeRoots},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", edgePort))
			},
		},
	}

	// Simulate router port-forwarding external :6443 -> edgePort (:8443) so Host includes :6443.
	req, _ := http.NewRequest(http.MethodGet, "https://k8s.brahma-s.dev:6443/version", nil)
	req.Header.Set("Authorization", "Bearer user-oidc-token")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET through 2-hop TLS-terminating tunnel failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "k8s-reencrypted-ok" {
		t.Fatalf("got status=%d body=%q, want 200 k8s-reencrypted-ok", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Got-Auth") != "Bearer user-oidc-token" {
		t.Fatalf("X-Got-Auth = %q, want Bearer user-oidc-token", resp.Header.Get("X-Got-Auth"))
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].Subject.CommonName != "k8s.brahma-s.dev" {
		t.Fatalf("expected Weft edge cert CN=k8s.brahma-s.dev, got %+v", resp.TLS)
	}

	// Verify HTTP/1.1 Upgrade (WebSocket) survives end-to-end across both hops.
	tlsConn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", edgePort), &tls.Config{
		RootCAs:    edgeRoots,
		ServerName: "k8s.brahma-s.dev",
	})
	if err != nil {
		t.Fatalf("tls dial edge: %v", err)
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))

	rawUpgrade := "GET /api/v1/watch HTTP/1.1\r\n" +
		"Host: k8s.brahma-s.dev:6443\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n\r\n"
	if _, err := io.WriteString(tlsConn, rawUpgrade); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(tlsConn)
	upResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", upResp.StatusCode)
	}
	if _, err := io.WriteString(tlsConn, "ping\n"); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
	gotWS, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read ws echo: %v", err)
	}
	if gotWS != "ws:ping\n" {
		t.Fatalf("ws echo = %q, want %q", gotWS, "ws:ping\n")
	}

	// Also verify standalone https>https re-encryption (used by `weft proxy`).
	directPort := allocFreePort(t)
	directPM := NewProxyManager()
	directDst, _ := url.Parse(fmt.Sprintf("https://k8s.brahma-s.dev:%d", directPort))
	if _, err := directPM.StartProxy(backendURL, directDst, "k8s-direct-https", nil, edgeCertPEM, edgeKeyPEM, "127.0.0.1"); err != nil {
		t.Fatalf("StartProxy https>https failed: %v", err)
	}
	defer directPM.Close("k8s-direct-https")

	directClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: edgeRoots},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", directPort))
			},
		},
	}
	dResp, err := directClient.Get("https://k8s.brahma-s.dev:6443/version")
	if err != nil {
		t.Fatalf("GET through https>https failed: %v", err)
	}
	dBody, _ := io.ReadAll(dResp.Body)
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK || string(dBody) != "k8s-reencrypted-ok" {
		t.Fatalf("https>https got status=%d body=%q, want 200 k8s-reencrypted-ok", dResp.StatusCode, string(dBody))
	}
}
