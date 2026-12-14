package acme

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers A queries from records (name -> IPv4 or "cname:target"),
// NXDOMAIN for anything else, and empty AAAA answers.
func fakeDNS(t *testing.T, records map[string]string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			question := q.Questions[0]
			name := question.Name.String()
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, Authoritative: true},
				Questions: q.Questions,
			}
			rec, ok := records[name]
			switch {
			case !ok:
				resp.Header.RCode = dnsmessage.RCodeNameError
			case len(rec) > 6 && rec[:6] == "cname:":
				target, _ := dnsmessage.NewName(rec[6:])
				resp.Answers = append(resp.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.CNAMEResource{CNAME: target},
				})
			case question.Type == dnsmessage.TypeA:
				var a [4]byte
				copy(a[:], net.ParseIP(rec).To4())
				resp.Answers = append(resp.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: a},
				})
			}
			out, _ := resp.Pack()
			pc.WriteTo(out, addr)
		}
	}()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return port
}

// TestLookupIPFreshIgnoresHostsFile: a node's /etc/hosts may map a public
// name to an in-cluster address (a reflector node agent does). The lookup
// must report the public record, so every query goes on the wire, the apex
// of a registered domain is asked at its own nameservers, and the system
// fallback asks resolv.conf's nameservers rather than the name service.
func TestLookupIPFreshIgnoresHostsFile(t *testing.T) {
	prevNS, prevSystem, prevPort, prevConf, prevFollow := lookupNS, systemLookupIP, dnsPort, resolvConf, followCNAME
	t.Cleanup(func() {
		lookupNS, systemLookupIP, dnsPort, resolvConf, followCNAME = prevNS, prevSystem, prevPort, prevConf, prevFollow
	})
	dnsPort = fakeDNS(t, map[string]string{
		"example.com.":     "203.0.113.7",
		"www.example.com.": "cname:example.com.",
	})
	var nsAsked []string
	lookupNS = func(_ context.Context, zone string) ([]*net.NS, error) {
		nsAsked = append(nsAsked, zone)
		if zone == "example.com" {
			return []*net.NS{{Host: "127.0.0.1."}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	systemLookupIP = func(string) ([]net.IP, error) {
		t.Fatal("fell back to the system resolver although the zone answered")
		return nil, nil
	}

	ips, err := LookupIPFresh("example.com")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("apex: %v %v (NS asked %v)", ips, err, nsAsked)
	}
	ips, err = LookupIPFresh("www.example.com")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("CNAME: %v %v", ips, err)
	}
	_, err = LookupIPFresh("gone.example.com")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("NXDOMAIN: %v", err)
	}

	// The fallback reads nameservers from resolv.conf and queries them.
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(conf, []byte("search cluster.local\nnameserver 127.0.0.1\n"), 0o644)
	resolvConf = conf
	ips, err = lookupIPSystemDNS("example.com")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("system DNS: %v %v", ips, err)
	}
}
