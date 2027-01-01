package vhost

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// normalizeHost strips any optional :port suffix from a Host header (or
// host[:port] string) and lowercases the hostname per DNS / RFC 9110 rules.
func normalizeHost(raw string) string {
	host := raw
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isSafeRedirectHost checks that host is a safe authority host for an HTTPS
// Location header (no whitespace, control characters, path/query/userinfo
// delimiters, or stray ports).
func isSafeRedirectHost(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '@', '?', '#', '%':
			return false
		}
	}
	if strings.Contains(host, ":") {
		// Only allow bare IPv6 literals when a colon is present.
		if ip := net.ParseIP(host); ip == nil {
			return false
		}
	}
	return true
}

// buildHTTPSRedirectURL builds a safe absolute https:// redirect target for
// canonicalHost (a registered HTTPS route host, never raw untrusted r.Host),
// preserving path and query while preventing open redirects and header
// injection.
func buildHTTPSRedirectURL(canonicalHost string, httpsPort int, r *http.Request) (string, bool) {
	if !isSafeRedirectHost(canonicalHost) {
		return "", false
	}

	authority := canonicalHost
	if httpsPort != 443 && httpsPort > 0 {
		authority = net.JoinHostPort(canonicalHost, strconv.Itoa(httpsPort))
	} else if strings.Contains(canonicalHost, ":") {
		authority = "[" + canonicalHost + "]"
	}

	reqPath := "/"
	rawQuery := ""
	forceQuery := false
	if r != nil && r.URL != nil {
		if p := r.URL.EscapedPath(); p != "" {
			if strings.HasPrefix(p, "/") {
				reqPath = p
			} else {
				reqPath = "/" + p
			}
		}
		rawQuery = r.URL.RawQuery
		forceQuery = r.URL.ForceQuery
	}

	if hasControlChar(reqPath) || hasControlChar(rawQuery) {
		return "", false
	}

	target := "https://" + authority + reqPath
	if rawQuery != "" {
		target += "?" + rawQuery
	} else if forceQuery {
		target += "?"
	}

	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), canonicalHost) {
		return "", false
	}
	return target, true
}

// matchTLSHost reports whether host has at least one active TLS route
// registered on this proxy, returning the canonical lowercase hostname.
func (p *VHostProxy) matchTLSHost(host string) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.tlsRoutes[host]) > 0 {
		return host, true
	}
	for k, routes := range p.tlsRoutes {
		if len(routes) > 0 && strings.EqualFold(k, host) {
			return strings.ToLower(k), true
		}
	}
	return "", false
}

// lookupHTTPSHost returns the canonical hostname and HTTPS port when host has
// an active HTTPS route on the manager's HTTPS listener (default port 443).
// Locks are never nested: m.mu is released before acquiring httpsProxy.mu.
func (v *VHostProxyManager) lookupHTTPSHost(host string) (string, int, bool) {
	if host == "" {
		return "", 0, false
	}
	v.mu.Lock()
	httpsPort := v.httpsPort
	httpsProxy := v.proxies[httpsPort]
	v.mu.Unlock()
	if httpsProxy == nil {
		return "", 0, false
	}
	canonicalHost, ok := httpsProxy.matchTLSHost(host)
	if !ok {
		return "", 0, false
	}
	return canonicalHost, httpsPort, true
}
