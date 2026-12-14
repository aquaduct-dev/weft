package acme

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// LookupIPFresh resolves host at its zone's authoritative nameservers, so
// the answer is never a cached failure.
//
// A host is usually registered moments before its first tunnel asks for a
// certificate. If the reachability probe looked the name up through the
// system resolver even a second before the A record existed, that resolver
// cached NXDOMAIN for the zone's SOA minimum (1800 s for lab0.us), and every
// retry for the next half hour failed although the record was live. Asking
// the authoritative servers directly answers from the zone as it is now.
//
// The zone is found by walking up from the host's parent (the host itself
// may not exist yet, and an NS query for it would itself cache NXDOMAIN).
// When no authoritative server answers, it falls back to the system resolver.
//
// Every query here is a DNS query on the wire, never a name-service lookup:
// Go's resolver answers from /etc/hosts first, and a node whose /etc/hosts
// maps the host to an in-cluster address (a WeftLocalDNSReflector node
// agent does exactly that) would make the host look unreachable from the
// internet although its public record is fine.
func LookupIPFresh(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	host = strings.TrimSuffix(host, ".")
	if net.ParseIP(host) == nil {
		for _, server := range authoritativeServers(ctx, host) {
			ips, err := queryAt(ctx, server, host)
			if err == nil && len(ips) > 0 {
				return ips, nil
			}
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				// The zone's own server says it does not exist (yet).
				return nil, err
			}
		}
	}
	return systemLookupIP(host)
}

// maxCNAMEs bounds how many CNAMEs a lookup follows.
const maxCNAMEs = 5

// Test seams.
var (
	systemLookupIP = lookupIPSystemDNS
	lookupNS       = func(ctx context.Context, zone string) ([]*net.NS, error) {
		return net.DefaultResolver.LookupNS(ctx, zone)
	}
	queryAt = func(ctx context.Context, server, host string) ([]net.IP, error) {
		return queryIPs(ctx, server, host, 0)
	}
	resolvConf = "/etc/resolv.conf"
	dnsPort    = "53"
	// followCNAME resolves a CNAME target; set in init to LookupIPFresh
	// (a direct reference would be an initialization cycle).
	followCNAME func(string) ([]net.IP, error)
)

func init() { followCNAME = LookupIPFresh }

// lookupIPSystemDNS asks the system's configured nameservers, bypassing
// /etc/hosts; with none configured or none answering it uses net.LookupIP.
func lookupIPSystemDNS(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var lastErr error
	for _, server := range systemNameservers() {
		ips, err := queryIPs(ctx, server, host, 0)
		if err == nil {
			return ips, nil
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, err
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return net.LookupIP(host)
}

func systemNameservers() []string {
	b, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// queryIPs sends A and AAAA queries for host to server:53 and returns the
// addresses, following CNAMEs. A name error is a *net.DNSError with
// IsNotFound.
func queryIPs(ctx context.Context, server, host string, depth int) ([]net.IP, error) {
	var ips []net.IP
	var cname string
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		got, target, err := queryType(ctx, server, host, qt)
		if err != nil {
			return nil, err
		}
		ips = append(ips, got...)
		if target != "" {
			cname = target
		}
	}
	if len(ips) == 0 && cname != "" {
		if depth >= maxCNAMEs {
			return nil, fmt.Errorf("lookup %s: too many CNAMEs", host)
		}
		// The target may live in another zone: resolve it at its own
		// zone's servers, or at this server if that fails.
		if got, err := followCNAME(cname); err == nil {
			return got, nil
		}
		return queryIPs(ctx, server, cname, depth+1)
	}
	return ips, nil
}

func queryType(ctx context.Context, server, host string, qt dnsmessage.Type) ([]net.IP, string, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, "", err
	}
	id := uint16(rand.Uint32())
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qt, Class: dnsmessage.ClassINET}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, "", err
	}
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(server, dnsPort))
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)
	if _, err := conn.Write(packed); err != nil {
		return nil, "", err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, "", err
		}
		var resp dnsmessage.Message
		if err := resp.Unpack(buf[:n]); err != nil || resp.Header.ID != id || !resp.Header.Response {
			continue // not ours
		}
		switch resp.Header.RCode {
		case dnsmessage.RCodeSuccess:
		case dnsmessage.RCodeNameError:
			return nil, "", &net.DNSError{Err: "no such host", Name: host, Server: server, IsNotFound: true}
		default:
			return nil, "", &net.DNSError{Err: "server answered " + resp.Header.RCode.String(), Name: host, Server: server}
		}
		var ips []net.IP
		var cname string
		for _, a := range resp.Answers {
			switch b := a.Body.(type) {
			case *dnsmessage.AResource:
				ips = append(ips, net.IP(b.A[:]))
			case *dnsmessage.AAAAResource:
				ips = append(ips, net.IP(b.AAAA[:]))
			case *dnsmessage.CNAMEResource:
				cname = strings.TrimSuffix(b.CNAME.String(), ".")
			}
		}
		return ips, cname, nil
	}
}

// authoritativeServers returns the nameserver hosts of the closest enclosing
// zone of host, starting from its parent.
func authoritativeServers(ctx context.Context, host string) []string {
	labels := strings.Split(host, ".")
	first := 1
	if len(labels) == 2 {
		// A registered domain (example.com) is its own zone, and its
		// parent is a TLD whose servers only refer onwards.
		first = 0
	}
	for i := first; i < len(labels)-1; i++ {
		nss, err := lookupNS(ctx, strings.Join(labels[i:], "."))
		if err != nil || len(nss) == 0 {
			continue
		}
		out := make([]string, 0, len(nss))
		for _, ns := range nss {
			out = append(out, strings.TrimSuffix(ns.Host, "."))
		}
		return out
	}
	return nil
}
