package vhost

import (
	"bytes"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquaduct-dev/weft/src/proxy/pool"
)

type testPKI struct {
	caCert     *x509.Certificate
	caPool     *x509.CertPool
	serverCert tls.Certificate
	serverPEM  string
	serverKey  string
	clientCert tls.Certificate
}

func makeTestPKI(t *testing.T, dnsNames []string, cn string) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + "-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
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
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	srvTLSCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "k8s-admin-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	cliTLSCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}),
	)
	if err != nil {
		t.Fatalf("load client keypair: %v", err)
	}

	return testPKI{
		caCert:     caCert,
		caPool:     caPool,
		serverCert: srvTLSCert,
		serverPEM:  string(srvCertPEM),
		serverKey:  string(srvKeyPEM),
		clientCert: cliTLSCert,
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startMTLSBackend(t *testing.T, pki testPKI) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := "anonymous"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, _ = fmt.Fprintf(w, "ok:%s:%s", cn, r.URL.Path)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func doHTTPSRequest(t *testing.T, addr, serverName string, caPool *x509.CertPool, clientCert *tls.Certificate, path string) (int, string, string, error) {
	t.Helper()
	tlsCfg := &tls.Config{
		ServerName: serverName,
		RootCAs:    caPool,
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}
	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + serverName + path)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", resp.Proto, err
	}
	return resp.StatusCode, string(body), resp.Proto, nil
}

func TestTLSPassthroughCoexistsWithHTTPSVHostAndPreservesMTLS(t *testing.T) {
	k8sPKI := makeTestPKI(t, []string{"k8s.brahma-s.dev"}, "k8s-apiserver")
	webPKI := makeTestPKI(t, []string{"iron.brahma-s.dev"}, "iron-edge")

	k8sBackend := startMTLSBackend(t, k8sPKI)
	webBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "web:%s", r.URL.Path)
	}))
	defer webBackend.Close()

	port := freeTCPPort(t)
	mgr := NewVHostProxyManager()
	vp := mgr.Proxy("127.0.0.1", port)
	vp.enableHTTP3 = false

	// 1. Register terminating HTTPS route FIRST (simulates production startup
	// where iron.brahma-s.dev is already listening on :443).
	webTarget, _ := url.Parse(webBackend.URL)
	webCloser, _, err := vp.AddHostWithTLS(RouteConfig{
		Host:    "iron.brahma-s.dev",
		Target:  webTarget,
		CertPEM: webPKI.serverPEM,
		KeyPEM:  webPKI.serverKey,
	})
	if err != nil {
		t.Fatalf("AddHostWithTLS failed: %v", err)
	}
	defer webCloser.Close()

	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Verify HTTPS works before any passthrough route exists (fast path).
	code, body, proto, err := doHTTPSRequest(t, addr, "iron.brahma-s.dev", webPKI.caPool, nil, "/before")
	if err != nil || code != 200 || body != "web:/before" {
		t.Fatalf("pre-passthrough HTTPS failed: code=%d body=%q proto=%s err=%v", code, body, proto, err)
	}

	// 2. Dynamically register SNI TLS passthrough route on the SAME live port.
	k8sTarget, _ := url.Parse(k8sBackend.URL)
	k8sCloser, ptRoute, err := vp.AddHostWithTLSPassthrough(RouteConfig{
		Host:      "k8s.brahma-s.dev",
		Target:    k8sTarget,
		Pool:      pool.New("k8s-passthrough", k8sTarget.Host),
		ProxyName: "k8s-passthrough",
	})
	if err != nil {
		t.Fatalf("AddHostWithTLSPassthrough failed: %v", err)
	}
	defer k8sCloser.Close()

	// 3. Verify mTLS passthrough succeeds end-to-end with k8s CA + client cert!
	code, body, proto, err = doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, "/livez")
	if err != nil || code != 200 || body != "ok:k8s-admin-client:/livez" {
		t.Fatalf("passthrough mTLS failed: code=%d body=%q proto=%s err=%v", code, body, proto, err)
	}
	if ptRoute.BytesRx() == 0 || ptRoute.BytesTx() == 0 || ptRoute.BytesTotal() != ptRoute.BytesRx()+ptRoute.BytesTx() {
		t.Fatalf("expected non-zero byte counters, got rx=%d tx=%d total=%d", ptRoute.BytesRx(), ptRoute.BytesTx(), ptRoute.BytesTotal())
	}

	// 4. Verify case-insensitive SNI matching routes to passthrough.
	code, body, _, err = doHTTPSRequest(t, addr, "K8S.BRAHMA-S.DEV", k8sPKI.caPool, &k8sPKI.clientCert, "/version")
	if err != nil || code != 200 || body != "ok:k8s-admin-client:/version" {
		t.Fatalf("uppercase SNI passthrough failed: code=%d body=%q err=%v", code, body, err)
	}

	// 5. Verify terminating HTTPS route on the SAME port continues serving (including HTTP/2).
	code, body, proto, err = doHTTPSRequest(t, addr, "iron.brahma-s.dev", webPKI.caPool, nil, "/after")
	if err != nil || code != 200 || body != "web:/after" {
		t.Fatalf("post-passthrough HTTPS failed: code=%d body=%q proto=%s err=%v", code, body, proto, err)
	}
	if proto != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0 on terminating vhost, got %s", proto)
	}

	// 6. Concurrent mixed traffic across both passthrough and terminating routes (race detector).
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			c, b, _, e := doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, fmt.Sprintf("/k8s/%d", idx))
			if e != nil || c != 200 || b != fmt.Sprintf("ok:k8s-admin-client:/k8s/%d", idx) {
				errs <- fmt.Errorf("k8s[%d]: code=%d body=%q err=%v", idx, c, b, e)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			c, b, _, e := doHTTPSRequest(t, addr, "iron.brahma-s.dev", webPKI.caPool, nil, fmt.Sprintf("/web/%d", idx))
			if e != nil || c != 200 || b != fmt.Sprintf("web:/web/%d", idx) {
				errs <- fmt.Errorf("web[%d]: code=%d body=%q err=%v", idx, c, b, e)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// 7. Close passthrough route; HTTPS must stay up while passthrough SNI stops routing.
	if err := k8sCloser.Close(); err != nil {
		t.Fatalf("close passthrough: %v", err)
	}
	code, body, _, err = doHTTPSRequest(t, addr, "iron.brahma-s.dev", webPKI.caPool, nil, "/still-up")
	if err != nil || code != 200 || body != "web:/still-up" {
		t.Fatalf("HTTPS after closing passthrough failed: code=%d body=%q err=%v", code, body, err)
	}
	if _, _, _, err := doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, "/gone"); err == nil {
		t.Fatal("expected removed passthrough SNI to fail TLS handshake")
	}
}

func TestTLSPassthroughRegisteredBeforeHTTPS(t *testing.T) {
	k8sPKI := makeTestPKI(t, []string{"k8s.brahma-s.dev"}, "k8s-apiserver")
	webPKI := makeTestPKI(t, []string{"iron.brahma-s.dev"}, "iron-edge")

	k8sBackend := startMTLSBackend(t, k8sPKI)
	webBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("web-ok"))
	}))
	defer webBackend.Close()

	port := freeTCPPort(t)
	mgr := NewVHostProxyManager()
	vp := mgr.Proxy("127.0.0.1", port)
	vp.enableHTTP3 = false

	// Register passthrough FIRST.
	k8sTarget, _ := url.Parse(k8sBackend.URL)
	k8sCloser, _, err := vp.AddHostWithTLSPassthrough(RouteConfig{
		Host:      "k8s.brahma-s.dev",
		Target:    k8sTarget,
		ProxyName: "k8s-first",
	})
	if err != nil {
		t.Fatalf("AddHostWithTLSPassthrough failed: %v", err)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	code, body, _, err := doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, "/livez")
	if err != nil || code != 200 || body != "ok:k8s-admin-client:/livez" {
		t.Fatalf("passthrough-first failed: code=%d body=%q err=%v", code, body, err)
	}

	// Now add terminating HTTPS route onto the same already-running listener.
	webTarget, _ := url.Parse(webBackend.URL)
	webCloser, _, err := vp.AddHostWithTLS(RouteConfig{
		Host:    "iron.brahma-s.dev",
		Target:  webTarget,
		CertPEM: webPKI.serverPEM,
		KeyPEM:  webPKI.serverKey,
	})
	if err != nil {
		t.Fatalf("AddHostWithTLS after passthrough failed: %v", err)
	}

	code, body, _, err = doHTTPSRequest(t, addr, "iron.brahma-s.dev", webPKI.caPool, nil, "/")
	if err != nil || code != 200 || body != "web-ok" {
		t.Fatalf("HTTPS after passthrough-first failed: code=%d body=%q err=%v", code, body, err)
	}

	// Closing HTTPS keeps passthrough alive; closing passthrough tears down listener.
	_ = webCloser.Close()
	code, body, _, err = doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, "/still-alive")
	if err != nil || code != 200 || body != "ok:k8s-admin-client:/still-alive" {
		t.Fatalf("passthrough after HTTPS close failed: code=%d body=%q err=%v", code, body, err)
	}
	_ = k8sCloser.Close()
}

func TestTLSPassthroughPoolFailover(t *testing.T) {
	k8sPKI := makeTestPKI(t, []string{"k8s.brahma-s.dev"}, "k8s-apiserver")
	k8sBackend := startMTLSBackend(t, k8sPKI)
	k8sTarget, _ := url.Parse(k8sBackend.URL)

	// Dead first endpoint + live second endpoint.
	deadPort := freeTCPPort(t)
	pl := pool.New("k8s-ha", fmt.Sprintf("127.0.0.1:%d", deadPort))
	pl.Add(k8sTarget.Host)

	port := freeTCPPort(t)
	mgr := NewVHostProxyManager()
	vp := mgr.Proxy("127.0.0.1", port)
	vp.enableHTTP3 = false

	closer, _, err := vp.AddHostWithTLSPassthrough(RouteConfig{
		Host:      "k8s.brahma-s.dev",
		Target:    k8sTarget,
		Pool:      pl,
		ProxyName: "k8s-ha",
	})
	if err != nil {
		t.Fatalf("AddHostWithTLSPassthrough failed: %v", err)
	}
	defer closer.Close()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	code, body, _, err := doHTTPSRequest(t, addr, "k8s.brahma-s.dev", k8sPKI.caPool, &k8sPKI.clientCert, "/ha")
	if err != nil || code != 200 || body != "ok:k8s-admin-client:/ha" {
		t.Fatalf("pool failover passthrough failed: code=%d body=%q err=%v", code, body, err)
	}
}

func TestPeekClientHelloSNIEdgeCases(t *testing.T) {
	t.Run("non-TLS plaintext replays bytes", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		payload := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
		go func() {
			_, _ = c1.Write([]byte(payload))
			_ = c1.Close()
		}()

		sni, replayed, err := peekClientHelloSNI(c2, time.Second, maxClientHelloPeekBytes)
		if err != nil {
			t.Fatalf("unexpected err for plaintext: %v", err)
		}
		if sni != "" {
			t.Fatalf("expected empty SNI, got %q", sni)
		}
		got, _ := io.ReadAll(replayed)
		if string(got) != payload {
			t.Fatalf("replayed=%q, want %q", string(got), payload)
		}
	})

	t.Run("immediate EOF returns error", func(t *testing.T) {
		c1, c2 := net.Pipe()
		_ = c1.Close()
		defer c2.Close()

		if _, _, err := peekClientHelloSNI(c2, time.Second, maxClientHelloPeekBytes); err == nil {
			t.Fatal("expected error on immediate EOF")
		}
	})

	t.Run("stalling client times out", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		if _, _, err := peekClientHelloSNI(c2, 100*time.Millisecond, maxClientHelloPeekBytes); err == nil {
			t.Fatal("expected timeout error")
		}
	})

	t.Run("oversized ClientHello rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		// Valid TLS handshake record header claiming 16000 bytes, sent into a 64-byte cap.
		go func() {
			hdr := []byte{0x16, 0x03, 0x01, 0x3e, 0x80}
			_, _ = c1.Write(hdr)
			_, _ = c1.Write(bytes.Repeat([]byte("A"), 200))
		}()

		_, _, err := peekClientHelloSNI(c2, time.Second, 64)
		if err == nil || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("expected limit error, got %v", err)
		}
	})

	t.Run("duplicate or conflicting host rejected", func(t *testing.T) {
		port := freeTCPPort(t)
		mgr := NewVHostProxyManager()
		vp := mgr.Proxy("127.0.0.1", port)
		vp.enableHTTP3 = false
		u, _ := url.Parse("tcp://127.0.0.1:6443")

		c, _, err := vp.AddHostWithTLSPassthrough(RouteConfig{Host: "k8s.brahma-s.dev", Target: u})
		if err != nil {
			t.Fatalf("first add failed: %v", err)
		}
		defer c.Close()

		if _, _, err := vp.AddHostWithTLSPassthrough(RouteConfig{Host: "K8S.BRAHMA-S.DEV", Target: u}); err == nil {
			t.Fatal("expected duplicate passthrough host error")
		}
		pki := makeTestPKI(t, []string{"k8s.brahma-s.dev"}, "dup")
		if _, _, err := vp.AddHostWithTLS(RouteConfig{Host: "k8s.brahma-s.dev", Target: u, CertPEM: pki.serverPEM, KeyPEM: pki.serverKey}); err == nil {
			t.Fatal("expected conflict between passthrough and AddHostWithTLS")
		}
	})
}
