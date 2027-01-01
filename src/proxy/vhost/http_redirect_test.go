package vhost

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"testing"

	"github.com/aquaduct-dev/weft/src/acme"
	"github.com/aquaduct-dev/weft/src/crypto"
	"github.com/aquaduct-dev/weft/src/proxy/vhost/meter"
)

func serveReq(p *VHostProxy, req *http.Request) *http.Response {
	raw := httptest.NewRecorder()
	p.ServeHTTP(&meter.MeteredResponseWriter{ResponseWriter: raw}, meter.NewMeteredRequestForTest(req))
	return raw.Result()
}

func makeTestRoute(t *testing.T, body string, pathPrefix string) *Route {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	r := &Route{
		Handler: meter.MakeMeteredHTTPHandler(httputil.NewSingleHostReverseProxy(u)),
	}
	if pathPrefix != "" {
		r.Matchers = append(r.Matchers, &PathMatcher{Prefix: pathPrefix})
	}
	return r
}

func newRedirectTestManager(t *testing.T) (*VHostProxyManager, *VHostProxy, *VHostProxy) {
	t.Helper()
	noPeers(t)
	m := NewVHostProxyManager()
	m.SetCertsCachePath(t.TempDir())
	httpProxy := m.Proxy("127.0.0.1", 80)
	httpsProxy := m.Proxy("127.0.0.1", 443)
	return m, httpProxy, httpsProxy
}

// Priority 1: ACME HTTP-01 challenges must NEVER be redirected, even when the
// host has an active HTTPS route and no explicit HTTP route.
func TestHTTPToHTTPSRedirect_Priority1_ACMEChallengeNeverRedirected(t *testing.T) {
	m, httpProxy, httpsProxy := newRedirectTestManager(t)

	host := "iron.brahma-s.dev"
	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes[host] = []*Route{makeTestRoute(t, "https-ok", "")}
	httpsProxy.mu.Unlock()

	m.mu.Lock()
	m.acmeHosts[host] = true
	m.mu.Unlock()

	cases := []struct {
		name   string
		method string
		host   string
		path   string
	}{
		{"challenge_token_get", http.MethodGet, host, acme.ChallengePathPrefix + "abc123"},
		{"challenge_probe_head", http.MethodHead, host, acme.ChallengePathPrefix + "?" + acme.NoProxyParam + "=true"},
		{"challenge_uppercase_host_with_port", http.MethodGet, "IRON.BRAHMA-S.DEV:80", acme.ChallengePathPrefix + "abc123"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
			req.Host = tc.host
			resp := serveReq(httpProxy, req)
			defer resp.Body.Close()

			if resp.StatusCode == http.StatusPermanentRedirect || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound {
				t.Fatalf("ACME challenge was redirected: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
			}
			// autocert returns 404 for unknown token on an allowed ACME host.
			if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
				t.Fatalf("got status %d, want 404 or 403 from ACME handler", resp.StatusCode)
			}
		})
	}
}

// Priority 2: Explicit HTTP routes on :80 must be served normally and NEVER
// redirected, even if an HTTPS route also exists for the same host.
func TestHTTPToHTTPSRedirect_Priority2_ExplicitHTTPRoutePreserved(t *testing.T) {
	_, httpProxy, httpsProxy := newRedirectTestManager(t)

	host := "dual.brahma-s.dev"
	httpProxy.mu.Lock()
	httpProxy.routes[host] = []*Route{makeTestRoute(t, "explicit-http-backend", "")}
	httpProxy.mu.Unlock()

	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes[host] = []*Route{makeTestRoute(t, "https-backend", "")}
	httpsProxy.mu.Unlock()

	for _, reqHost := range []string{host, host + ":80", "DUAL.BRAHMA-S.DEV", "Dual.Brahma-S.Dev:80"} {
		t.Run(reqHost, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+reqHost+"/hello?x=1", nil)
			req.Host = reqHost
			resp := serveReq(httpProxy, req)
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("host %q: got status %d (location=%q), want 200", reqHost, resp.StatusCode, resp.Header.Get("Location"))
			}
			if string(body) != "explicit-http-backend" {
				t.Fatalf("host %q: got body %q, want explicit-http-backend", reqHost, string(body))
			}
		})
	}
}

// When a host has an explicit path-scoped HTTP route on :80 AND an HTTPS route
// on :443, an unmatched path on :80 returns 404 rather than redirecting because
// an explicit HTTP server is registered for that host.
func TestHTTPToHTTPSRedirect_Priority2_PathScopedExplicitHTTPDoesNotRedirectUnmatched(t *testing.T) {
	_, httpProxy, httpsProxy := newRedirectTestManager(t)

	host := "scoped.brahma-s.dev"
	httpProxy.mu.Lock()
	httpProxy.routes[host] = []*Route{makeTestRoute(t, "http-api", "/api")}
	httpProxy.mu.Unlock()

	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes[host] = []*Route{makeTestRoute(t, "https-root", "")}
	httpsProxy.mu.Unlock()

	// Matching path goes to HTTP backend.
	reqOK := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/status", nil)
	reqOK.Host = host
	respOK := serveReq(httpProxy, reqOK)
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("/api/status: got %d, want 200", respOK.StatusCode)
	}

	// Non-matching path returns 404 (not redirected).
	reqMiss := httptest.NewRequest(http.MethodGet, "http://"+host+"/other", nil)
	reqMiss.Host = host
	respMiss := serveReq(httpProxy, reqMiss)
	defer respMiss.Body.Close()
	if respMiss.StatusCode != http.StatusNotFound {
		t.Fatalf("/other: got %d (location=%q), want 404", respMiss.StatusCode, respMiss.Header.Get("Location"))
	}
}

// Priority 3: HTTPS-only hosts redirect HTTP -> HTTPS with 308 Permanent
// Redirect, preserving path+query, stripping :80 (or any port), and
// normalizing host case.
func TestHTTPToHTTPSRedirect_Priority3_HTTPSOnlyHostRedirects(t *testing.T) {
	_, httpProxy, httpsProxy := newRedirectTestManager(t)

	host := "iron.brahma-s.dev"
	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes[host] = []*Route{makeTestRoute(t, "https-iron", "")}
	httpsProxy.mu.Unlock()

	cases := []struct {
		name    string
		method  string
		reqHost string
		target  string
		wantLoc string
	}{
		{
			name:    "root",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/",
			wantLoc: "https://iron.brahma-s.dev/",
		},
		{
			name:    "path_and_query_preserved",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/test?a=1&b=hello%20world",
			wantLoc: "https://iron.brahma-s.dev/test?a=1&b=hello%20world",
		},
		{
			name:    "escaped_path_preserved",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/a%2Fb/c",
			wantLoc: "https://iron.brahma-s.dev/a%2Fb/c",
		},
		{
			name:    "force_empty_query_preserved",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/search?",
			wantLoc: "https://iron.brahma-s.dev/search?",
		},
		{
			name:    "default_port_80_stripped",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev:80",
			target:  "http://iron.brahma-s.dev:80/test?a=1",
			wantLoc: "https://iron.brahma-s.dev/test?a=1",
		},
		{
			name:    "non_default_host_port_stripped",
			method:  http.MethodGet,
			reqHost: "iron.brahma-s.dev:8080",
			target:  "http://iron.brahma-s.dev:8080/test?a=1",
			wantLoc: "https://iron.brahma-s.dev/test?a=1",
		},
		{
			name:    "host_case_insensitive_preserves_path_case",
			method:  http.MethodGet,
			reqHost: "IRON.BRAHMA-S.DEV:80",
			target:  "http://IRON.BRAHMA-S.DEV:80/MixedCase/Path?Key=Val",
			wantLoc: "https://iron.brahma-s.dev/MixedCase/Path?Key=Val",
		},
		{
			name:    "head_request",
			method:  http.MethodHead,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/test?a=1",
			wantLoc: "https://iron.brahma-s.dev/test?a=1",
		},
		{
			name:    "post_preserves_method_via_308",
			method:  http.MethodPost,
			reqHost: "iron.brahma-s.dev",
			target:  "http://iron.brahma-s.dev/api/hook?src=gh",
			wantLoc: "https://iron.brahma-s.dev/api/hook?src=gh",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			req.Host = tc.reqHost
			resp := serveReq(httpProxy, req)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusPermanentRedirect {
				t.Fatalf("got status %d, want %d (308 Permanent Redirect)", resp.StatusCode, http.StatusPermanentRedirect)
			}
			if got := resp.Header.Get("Location"); got != tc.wantLoc {
				t.Fatalf("Location = %q, want %q", got, tc.wantLoc)
			}
		})
	}
}

// Priority 4: Unknown hosts (neither HTTP nor HTTPS) must return 404 Not Found
// and NEVER blindly redirect.
func TestHTTPToHTTPSRedirect_Priority4_UnknownHostReturns404(t *testing.T) {
	_, httpProxy, httpsProxy := newRedirectTestManager(t)

	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes["iron.brahma-s.dev"] = []*Route{makeTestRoute(t, "https-iron", "")}
	httpsProxy.mu.Unlock()

	unknownHosts := []string{
		"unknown-nonexistent.example.com",
		"unknown-nonexistent.example.com:80",
		"sub.iron.brahma-s.dev",
		"brahma-s.dev",
		"64.98.1.168",
		"",
	}

	for _, h := range unknownHosts {
		t.Run("host_"+h, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
			req.Host = h
			resp := serveReq(httpProxy, req)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("host %q: got status %d (location=%q), want 404", h, resp.StatusCode, resp.Header.Get("Location"))
			}
			if loc := resp.Header.Get("Location"); loc != "" {
				t.Fatalf("host %q: unexpected Location header %q on 404", h, loc)
			}
		})
	}
}

// Security: Crafted Host headers and paths must never cause open redirects or
// response header injection.
func TestHTTPToHTTPSRedirect_SecurityNoOpenRedirectOrHeaderInjection(t *testing.T) {
	_, httpProxy, httpsProxy := newRedirectTestManager(t)

	host := "iron.brahma-s.dev"
	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes[host] = []*Route{makeTestRoute(t, "https-iron", "")}
	httpsProxy.mu.Unlock()

	t.Run("crafted_host_headers_return_404", func(t *testing.T) {
		craftedHosts := []string{
			"evil.com",
			"iron.brahma-s.dev@evil.com",
			"evil.com@iron.brahma-s.dev",
			"iron.brahma-s.dev/evil.com",
			"iron.brahma-s.dev\\evil.com",
			"iron.brahma-s.dev\r\nX-Injected: yes",
			"iron.brahma-s.dev?evil=1",
			"iron.brahma-s.dev#evil",
			"iron.brahma-s.dev:80:80",
		}
		for _, ch := range craftedHosts {
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/login", nil)
			req.Host = ch
			resp := serveReq(httpProxy, req)
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("crafted Host %q: got %d (Location=%q), want 404", ch, resp.StatusCode, resp.Header.Get("Location"))
			}
			if resp.Header.Get("Location") != "" || resp.Header.Get("X-Injected") != "" {
				t.Fatalf("crafted Host %q leaked headers: %v", ch, resp.Header)
			}
		}
	})

	t.Run("crafted_paths_always_stay_on_registered_host", func(t *testing.T) {
		reqPaths := []struct {
			name string
			req  func() *http.Request
		}{
			{
				name: "double_slash_path",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodGet, "http://"+host+"//evil.com/phish", nil)
					r.Host = host
					return r
				},
			},
			{
				name: "backslash_path",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
					r.URL.Path = `/\evil.com/phish`
					r.Host = host
					return r
				},
			},
			{
				name: "no_leading_slash_at_evil",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
					r.URL.Path = "@evil.com/phish"
					r.URL.RawPath = ""
					r.Host = host
					return r
				},
			},
			{
				name: "no_leading_slash_dot_evil",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
					r.URL.Path = ".evil.com/phish"
					r.URL.RawPath = ""
					r.Host = host
					return r
				},
			},
			{
				name: "options_star",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodOptions, "http://"+host+"/", nil)
					r.URL.Path = "*"
					r.URL.RawPath = ""
					r.Host = host
					return r
				},
			},
			{
				name: "opaque_url",
				req: func() *http.Request {
					r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
					r.URL = &url.URL{Scheme: "http", Opaque: "evil.com/phish"}
					r.Host = host
					return r
				},
			},
		}

		for _, tc := range reqPaths {
			t.Run(tc.name, func(t *testing.T) {
				resp := serveReq(httpProxy, tc.req())
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusPermanentRedirect {
					t.Fatalf("got status %d, want 308", resp.StatusCode)
				}
				loc := resp.Header.Get("Location")
				u, err := url.Parse(loc)
				if err != nil {
					t.Fatalf("Location %q failed to parse: %v", loc, err)
				}
				if u.Scheme != "https" || u.Hostname() != host {
					t.Fatalf("open redirect detected! Location=%q parsed scheme=%q host=%q, want https://%s", loc, u.Scheme, u.Hostname(), host)
				}
			})
		}
	})

	t.Run("control_chars_in_query_refused", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/ok", nil)
		req.URL.RawQuery = "a=1\r\nSet-Cookie: pwn=1"
		req.Host = host
		resp := serveReq(httpProxy, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("got %d (Location=%q), want 404 when query has CRLF", resp.StatusCode, resp.Header.Get("Location"))
		}
		if resp.Header.Get("Location") != "" || resp.Header.Get("Set-Cookie") != "" {
			t.Fatalf("unexpected headers: %v", resp.Header)
		}
	})
}

// Only standard HTTP->HTTPS port pairs redirect; custom HTTP ports (e.g. :8080)
// and custom HTTPS ports (e.g. :8443) do not trigger false redirects.
func TestHTTPToHTTPSRedirect_PortScopingAndRouteTeardown(t *testing.T) {
	m, httpProxy, httpsProxy := newRedirectTestManager(t)

	// Custom HTTPS port 8443 should NOT cause :80 to redirect to :443.
	customHTTPS := m.Proxy("127.0.0.1", 8443)
	customHTTPS.mu.Lock()
	customHTTPS.tlsRoutes["alt.brahma-s.dev"] = []*Route{makeTestRoute(t, "alt-https", "")}
	customHTTPS.mu.Unlock()

	reqAlt := httptest.NewRequest(http.MethodGet, "http://alt.brahma-s.dev/", nil)
	reqAlt.Host = "alt.brahma-s.dev"
	respAlt := serveReq(httpProxy, reqAlt)
	respAlt.Body.Close()
	if respAlt.StatusCode != http.StatusNotFound {
		t.Fatalf("custom HTTPS port 8443 triggered redirect on :80: status=%d loc=%q", respAlt.StatusCode, respAlt.Header.Get("Location"))
	}

	// Custom HTTP port 8080 should NOT redirect even when host is on :443.
	route443 := makeTestRoute(t, "https-main", "")
	httpsProxy.mu.Lock()
	httpsProxy.tlsRoutes["main.brahma-s.dev"] = []*Route{route443}
	httpsProxy.mu.Unlock()

	customHTTP := m.Proxy("127.0.0.1", 8080)
	req8080 := httptest.NewRequest(http.MethodGet, "http://main.brahma-s.dev:8080/", nil)
	req8080.Host = "main.brahma-s.dev:8080"
	resp8080 := serveReq(customHTTP, req8080)
	resp8080.Body.Close()
	if resp8080.StatusCode != http.StatusNotFound {
		t.Fatalf("custom HTTP port 8080 triggered redirect: status=%d loc=%q", resp8080.StatusCode, resp8080.Header.Get("Location"))
	}

	// On :80, main.brahma-s.dev redirects while active...
	req80 := httptest.NewRequest(http.MethodGet, "http://main.brahma-s.dev/live", nil)
	req80.Host = "main.brahma-s.dev"
	resp80 := serveReq(httpProxy, req80)
	resp80.Body.Close()
	if resp80.StatusCode != http.StatusPermanentRedirect || resp80.Header.Get("Location") != "https://main.brahma-s.dev/live" {
		t.Fatalf("active HTTPS host did not redirect: status=%d loc=%q", resp80.StatusCode, resp80.Header.Get("Location"))
	}

	// ...and stops redirecting once the HTTPS route is closed.
	closer := VHostCloser{VHostProxy: httpsProxy, Host: "main.brahma-s.dev", Tls: true, Route: route443}
	if err := closer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	respAfter := serveReq(httpProxy, req80)
	respAfter.Body.Close()
	if respAfter.StatusCode != http.StatusNotFound {
		t.Fatalf("closed HTTPS host still redirected: status=%d loc=%q", respAfter.StatusCode, respAfter.Header.Get("Location"))
	}
}

// End-to-end TCP test: StartChallengeListener on an ephemeral HTTP port and
// AddHostWithTLS on an ephemeral HTTPS port; an HTTP client follows the 308
// redirect and receives 200 OK from the HTTPS backend.
func TestHTTPToHTTPSRedirect_EndToEndTCP(t *testing.T) {
	noPeers(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "https-e2e:%s?%s", r.URL.Path, r.URL.RawQuery)
	}))
	t.Cleanup(backend.Close)
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	httpPort := freePort(t)
	httpsPort := freePort(t)
	host := "iron.example.test"

	m := NewVHostProxyManager()
	m.SetCertsCachePath(t.TempDir())
	m.SetACMEPort(httpPort)
	m.SetHTTPSPort(httpsPort)

	if err := m.StartChallengeListener("127.0.0.1"); err != nil {
		t.Fatalf("StartChallengeListener: %v", err)
	}
	waitListening(t, httpPort, host)

	certPEM, keyPEM, err := crypto.GenerateCert(host, nil)
	if err != nil {
		t.Fatalf("GenerateCert: %v", err)
	}
	httpsProxy := m.Proxy("127.0.0.1", httpsPort)
	closer, _, err := httpsProxy.AddHostWithTLS(RouteConfig{
		Host:    host,
		Target:  backendURL,
		CertPEM: string(certPEM),
		KeyPEM:  string(keyPEM),
	})
	if err != nil {
		t.Fatalf("AddHostWithTLS: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })

	dialer := &net.Dialer{}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
	}
	t.Cleanup(tr.CloseIdleConnections)

	// 1. Verify raw 308 response without following redirects.
	noFollow := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollow.Get(fmt.Sprintf("http://%s:%d/test?a=1", host, httpPort))
	if err != nil {
		t.Fatalf("HTTP GET: %v", err)
	}
	resp.Body.Close()
	wantLoc := fmt.Sprintf("https://%s:%d/test?a=1", host, httpsPort)
	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != wantLoc {
		t.Fatalf("got status=%d Location=%q, want 308 Location=%q", resp.StatusCode, resp.Header.Get("Location"), wantLoc)
	}

	// 2. Verify following the redirect lands on the HTTPS backend and returns 200.
	follow := &http.Client{Transport: tr}
	resp2, err := follow.Get(fmt.Sprintf("http://%s:%d/test?a=1", host, httpPort))
	if err != nil {
		t.Fatalf("HTTP GET follow: %v", err)
	}
	defer resp2.Body.Close()
	body, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusOK || string(body) != "https-e2e:/test?a=1" {
		t.Fatalf("followed redirect got %d %q, want 200 https-e2e:/test?a=1", resp2.StatusCode, string(body))
	}
}

// Race test: concurrent mutations of HTTP (:80) and HTTPS (:443) routes alongside
// heavy ServeHTTP traffic on :80 must be completely race- and deadlock-free.
func TestHTTPToHTTPSRedirect_NoRace(t *testing.T) {
	m, httpProxy, httpsProxy := newRedirectTestManager(t)
	route := makeTestRoute(t, "ok", "")

	const workers = 6
	const iters = 150

	var wg sync.WaitGroup
	// HTTPS route mutators
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			h := fmt.Sprintf("svc-%d.brahma-s.dev", id)
			for j := 0; j < iters; j++ {
				httpsProxy.mu.Lock()
				httpsProxy.tlsRoutes[h] = []*Route{route}
				httpsProxy.mu.Unlock()

				httpsProxy.mu.Lock()
				delete(httpsProxy.tlsRoutes, h)
				httpsProxy.mu.Unlock()
			}
		}(i)
	}
	// HTTP route mutators
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			h := fmt.Sprintf("svc-%d.brahma-s.dev", id)
			for j := 0; j < iters; j++ {
				httpProxy.mu.Lock()
				httpProxy.routes[h] = []*Route{route}
				httpProxy.mu.Unlock()

				httpProxy.mu.Lock()
				delete(httpProxy.routes, h)
				httpProxy.mu.Unlock()
			}
		}(i)
	}
	// Concurrent ServeHTTP readers on :80
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			hosts := []string{
				fmt.Sprintf("svc-%d.brahma-s.dev", id),
				fmt.Sprintf("SVC-%d.BRAHMA-S.DEV:80", id),
				"unknown.example.com",
			}
			for j := 0; j < iters; j++ {
				h := hosts[j%len(hosts)]
				path := "/test?i=1"
				if j%5 == 0 {
					path = acme.ChallengePathPrefix + "tok"
				}
				req := httptest.NewRequest(http.MethodGet, "http://placeholder"+path, nil)
				req.Host = h
				resp := serveReq(httpProxy, req)
				resp.Body.Close()
			}
		}(i)
	}
	// Ensure manager accessors also stay race-free
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < iters; j++ {
			_ = m.ACMEPort()
			_ = m.HTTPSPort()
		}
	}()

	wg.Wait()
}
