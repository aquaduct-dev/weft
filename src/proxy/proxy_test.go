package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"github.com/aquaduct-dev/weft/src/proxy/pool"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var _ = Describe("Proxy Tests", func() {
	It("should proxy tcp>tcp traffic", func() {
		// Create a mock TCP server
		mockServer, err := net.Listen("tcp", "127.0.0.1:13030")
		Expect(err).ToNot(HaveOccurred())
		defer mockServer.Close()
		go func() {
			for {
				conn, err := mockServer.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					io.Copy(c, c)
				}(conn)
			}
		}()
		// Create a tunnel proxy
		localURL, err := url.Parse("tcp://127.0.0.1:13030")
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("tcp://127.0.0.1:13031")
		Expect(err).ToNot(HaveOccurred())
		proxyManager := NewProxyManager()
		_, err = proxyManager.StartProxy(localURL, remoteURL, "test-tunnel", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())
		defer proxyManager.Close("test-tunnel")
		// Connect to the tunnel proxy
		conn, err := net.Dial("tcp", remoteURL.Host)
		Expect(err).ToNot(HaveOccurred())
		defer conn.Close()
		// Send data to the tunnel proxy
		message := "hello"
		_, err = conn.Write([]byte(message))
		Expect(err).ToNot(HaveOccurred())
		// Assert that the mock TCP server received the data
		buf := make([]byte, len(message))
		_, err = conn.Read(buf)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(buf)).To(Equal(message))
	})

	It("should proxy udp>udp traffic", func() {
		// Create a mock UDP server
		mockAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:13040")
		Expect(err).ToNot(HaveOccurred())
		mockServer, err := net.ListenUDP("udp", mockAddr)
		Expect(err).ToNot(HaveOccurred())
		defer mockServer.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, err := mockServer.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, err = mockServer.WriteToUDP(buf[0:n], addr)
				Expect(err).ToNot(HaveOccurred())
			}
		}()

		// Create a tunnel proxy
		localURL, err := url.Parse("udp://127.0.0.1:13040")
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("udp://127.0.0.1:13041")
		Expect(err).ToNot(HaveOccurred())
		proxyManager := NewProxyManager()
		_, err = proxyManager.StartProxy(localURL, remoteURL, "test-tunnel-udp", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())
		defer proxyManager.Close("test-tunnel-udp")

		// Connect to the tunnel proxy
		conn, err := net.Dial("udp", remoteURL.Host)
		Expect(err).ToNot(HaveOccurred())
		defer conn.Close()

		// Send data to the tunnel proxy
		message := "hello udp"
		_, err = conn.Write([]byte(message))
		Expect(err).ToNot(HaveOccurred())

		// Assert that the mock UDP server received the data
		buf := make([]byte, len(message))
		Eventually(func() string {
			conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				return ""
			}
			return string(buf[:n])
		}).Should(Equal(message))
	})

	It("survives concurrent UDP traffic from many source ports without map-race panic (F-2)", func() {
		// Echo server.
		mockAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:13050")
		Expect(err).ToNot(HaveOccurred())
		mockServer, err := net.ListenUDP("udp", mockAddr)
		Expect(err).ToNot(HaveOccurred())
		defer mockServer.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, err := mockServer.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = mockServer.WriteToUDP(buf[:n], addr)
			}
		}()

		localURL, err := url.Parse("udp://127.0.0.1:13050")
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("udp://127.0.0.1:13051")
		Expect(err).ToNot(HaveOccurred())
		pm := NewProxyManager()
		_, err = pm.StartProxy(localURL, remoteURL, "udp-stress", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())
		defer pm.Close("udp-stress")

		// Fan out many concurrent clients from distinct ephemeral source
		// ports, each firing a few packets. The pre-fix code would panic
		// here under `-race` (and frequently even without it) due to
		// concurrent writes to the sessions map. Each client writes/reads
		// in its own goroutine, then closes — exercising both the
		// session-create path and the per-session goroutine teardown
		// (which deletes from the same map).
		const clients = 30
		const perClient = 3
		var wg sync.WaitGroup
		errs := make(chan error, clients*perClient)
		for i := 0; i < clients; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				conn, err := net.Dial("udp", remoteURL.Host)
				if err != nil {
					errs <- fmt.Errorf("client %d dial: %w", i, err)
					return
				}
				defer conn.Close()
				for j := 0; j < perClient; j++ {
					msg := fmt.Sprintf("c%d-p%d", i, j)
					if _, err := conn.Write([]byte(msg)); err != nil {
						errs <- fmt.Errorf("client %d write: %w", i, err)
						return
					}
					_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					buf := make([]byte, 64)
					n, err := conn.Read(buf)
					if err != nil {
						// Read errors are tolerated under load — the
						// purpose of this test is to ensure no panic.
						continue
					}
					_ = n
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		// We don't fail on transient read errors — only on dial failures
		// (which would indicate the proxy died).
		for e := range errs {
			if e != nil && strings.Contains(e.Error(), "dial") {
				Fail(e.Error())
			}
		}
	})

	It("should proxy http>http traffic", func() {
		// Create a mock HTTP server
		mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("hello"))
		}))
		defer mockServer.Close()

		// Create a tunnel proxy
		localURL, err := url.Parse(mockServer.URL)
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("http://testhost:12051")
		Expect(err).ToNot(HaveOccurred())
		_, err = NewProxyManager().StartProxy(localURL, remoteURL, "test-tunnel-http", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())

		// Wait for the proxy to be ready
		Eventually(func() error {
			conn, err := net.Dial("tcp", "127.0.0.1:12051")
			if err != nil {
				return err
			}
			conn.Close()
			return nil
		}).Should(Succeed())

		// Connect to the tunnel proxy
		req, err := http.NewRequest("GET", "http://testhost:12051", nil)
		Expect(err).ToNot(HaveOccurred())

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr == "testhost:12051" {
						addr = "127.0.0.1:12051"
					}
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
		resp, err := client.Do(req)
		Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()

		// Assert that the mock HTTP server received the data
		Expect(resp.StatusCode).To(Equal(http.StatusOK))
		body, err := io.ReadAll(resp.Body)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(body)).To(Equal("hello"))
	})

	It("should not allow duplicate tunnels by name", func() {
		// Create a tunnel proxy
		localURL, err := url.Parse("tcp://127.0.0.1:12032")
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("tcp://127.0.0.1:12033")
		Expect(err).ToNot(HaveOccurred())
		proxyManager := NewProxyManager()
		_, err = proxyManager.StartProxy(localURL, remoteURL, "duplicate-tunnel", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())
		// Attempt to create another tunnel with the same name
		_, err = proxyManager.StartProxy(localURL, remoteURL, "duplicate-tunnel", nil, nil, nil, "")
		Expect(err).To(HaveOccurred())
		Expect(errors.Is(err, ErrProxyAlreadyExists)).To(BeTrue())
		Expect(err.Error()).To(ContainSubstring("duplicate-tunnel"))
	})

	It("should not allow duplicate tunnels by host", func() {
		// Create a tunnel proxy
		localURL1, err := url.Parse("tcp://127.0.0.1:12034")
		Expect(err).ToNot(HaveOccurred())
		remoteURL1, err := url.Parse("tcp://127.0.0.1:12035")
		Expect(err).ToNot(HaveOccurred())
		proxyManager := NewProxyManager()
		_, err = proxyManager.StartProxy(localURL1, remoteURL1, "tunnel-host-1", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())

		// Attempt to create another tunnel with a different name but same host
		localURL2, err := url.Parse("tcp://127.0.0.1:12036")
		Expect(err).ToNot(HaveOccurred())
		remoteURL2, err := url.Parse("tcp://127.0.0.1:12035") // Same host as remoteURL1
		Expect(err).ToNot(HaveOccurred())
		_, err = proxyManager.StartProxy(localURL2, remoteURL2, "tunnel-host-2", nil, nil, nil, "")
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(SatisfyAny(
			ContainSubstring("conflicts with tunnel-host-1"),
		))
	})

	It("enforces bindIp strictness for tcp listeners", func() {
		// Start a real backend to be proxied
		backend, err := net.Listen("tcp", "127.0.0.1:12060")
		Expect(err).ToNot(HaveOccurred())
		defer backend.Close()
		go func() {
			for {
				c, err := backend.Accept()
				if err != nil {
					return
				}
				go func(cc net.Conn) {
					defer cc.Close()
					io.Copy(cc, cc)
				}(c)
			}
		}()

		// Request a proxy whose dst host is 127.0.0.1:12060 but ask StartProxy to bind to 0.0.0.0
		localURL, err := url.Parse("tcp://127.0.0.1:12060")
		Expect(err).ToNot(HaveOccurred())
		// dst originally different host; StartProxy should rewrite dst to bindIp
		remoteURL, err := url.Parse("tcp://127.0.0.1:12061")
		Expect(err).ToNot(HaveOccurred())

		pm := NewProxyManager()
		// bindIp empty: it will listen on dst host (127.0.0.1:12061)
		_, err = pm.StartProxy(localURL, remoteURL, "bindip-test-1", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())
		// connect should succeed to the configured host (127.0.0.1:12061)
		conn1, err := net.Dial("tcp", "127.0.0.1:12061")
		Expect(err).ToNot(HaveOccurred())
		conn1.Close()
		pm.Close("bindip-test-1")

		// Now request proxy but force bindIp of 0.0.0.0 and ensure StartProxy rewrites dst to that host.
		_, err = pm.StartProxy(localURL, remoteURL, "bindip-test-2", nil, nil, nil, "0.0.0.0")
		// When bindIp is 0.0.0.0 rewriteHost is a no-op (per implementation), so it should still succeed.
		Expect(err).ToNot(HaveOccurred())
		// connecting to 127.0.0.1:12061 should still work because listener on 0.0.0.0 accepts connections for loopback
		conn2, err := net.Dial("tcp", "127.0.0.1:12061")
		Expect(err).ToNot(HaveOccurred())
		conn2.Close()
		pm.Close("bindip-test-2")
	})

	It("enforces bindIp strictness for udp listeners", func() {
		// Setup UDP echo backend
		backendAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:12070")
		Expect(err).ToNot(HaveOccurred())
		backendConn, err := net.ListenUDP("udp", backendAddr)
		Expect(err).ToNot(HaveOccurred())
		defer backendConn.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, err := backendConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				backendConn.WriteToUDP(buf[:n], addr)
			}
		}()

		localURL, err := url.Parse("udp://127.0.0.1:12070")
		Expect(err).ToNot(HaveOccurred())
		remoteURL, err := url.Parse("udp://127.0.0.1:12071")
		Expect(err).ToNot(HaveOccurred())

		pm := NewProxyManager()
		// Start proxy without bindIp -> listens on remoteURL host (127.0.0.1:12071)
		_, err = pm.StartProxy(localURL, remoteURL, "bindip-udp-1", nil, nil, nil, "")
		Expect(err).ToNot(HaveOccurred())

		// Talk to proxy
		conn, err := net.Dial("udp", "127.0.0.1:12071")
		Expect(err).ToNot(HaveOccurred())
		defer conn.Close()
		msg := []byte("ping")
		_, err = conn.Write(msg)
		Expect(err).ToNot(HaveOccurred())

		buf := make([]byte, 10)
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(buf)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(buf[:n])).To(Equal("ping"))

		pm.Close("bindip-udp-1")

		// Now test with bindIp set to 0.0.0.0 (should still succeed - rewriteHost is noop for 0.0.0.0)
		_, err = pm.StartProxy(localURL, remoteURL, "bindip-udp-2", nil, nil, nil, "0.0.0.0")
		Expect(err).ToNot(HaveOccurred())
		conn2, err := net.Dial("udp", "127.0.0.1:12071")
		Expect(err).ToNot(HaveOccurred())
		defer conn2.Close()
		_, err = conn2.Write([]byte("ping2"))
		Expect(err).ToNot(HaveOccurred())
		buf2 := make([]byte, 10)
		conn2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n2, err := conn2.Read(buf2)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(buf2[:n2])).To(Equal("ping2"))
		pm.Close("bindip-udp-2")
	})
})

var _ = Describe("Proxy Conflicts", func() {
	It("should not allow two TCP proxies on the same address and port", func() {
		// Case 1: Conflicting proxies (same address and port)
		addr1, err := net.ResolveTCPAddr("tcp", "127.0.0.1:12072")
		Expect(err).ToNot(HaveOccurred())
		p1 := &TCPProxy{Addr: addr1}

		addr2, err := net.ResolveTCPAddr("tcp", "127.0.0.1:12072")
		Expect(err).ToNot(HaveOccurred())
		p2 := &TCPProxy{Addr: addr2}

		Expect(p1.Conflicts(p2)).To(BeTrue())
		Expect(p2.Conflicts(p1)).To(BeTrue())

	})

	It("should allow two TCP proxies on different ports", func() {
		// Case 2: Non-conflicting proxies (different ports)
		addr1, err := net.ResolveTCPAddr("tcp", "127.0.0.1:12073")
		Expect(err).ToNot(HaveOccurred())
		p1 := &TCPProxy{Addr: addr1}

		addr2, err := net.ResolveTCPAddr("tcp", "127.0.0.1:12074")
		Expect(err).ToNot(HaveOccurred())
		p2 := &TCPProxy{Addr: addr2}

		Expect(p1.Conflicts(p2)).To(BeFalse())
		Expect(p2.Conflicts(p1)).To(BeFalse())
	})

	It("should not allow two UDP proxies on the same address and port", func() {
		addr1, err := net.ResolveUDPAddr("udp", "127.0.0.1:12075")
		Expect(err).ToNot(HaveOccurred())
		p1 := &UDPProxy{Addr: addr1}

		addr2, err := net.ResolveUDPAddr("udp", "127.0.0.1:12075")
		Expect(err).ToNot(HaveOccurred())
		p2 := &UDPProxy{Addr: addr2}

		Expect(p1.Conflicts(p2)).To(BeTrue())
		Expect(p2.Conflicts(p1)).To(BeTrue())
	})

	It("should allow two UDP proxies on different ports", func() {
		addr1, err := net.ResolveUDPAddr("udp", "127.0.0.1:12076")
		Expect(err).ToNot(HaveOccurred())
		p1 := &UDPProxy{Addr: addr1}

		addr2, err := net.ResolveUDPAddr("udp", "127.0.0.1:12077")
		Expect(err).ToNot(HaveOccurred())
		p2 := &UDPProxy{Addr: addr2}

		Expect(p1.Conflicts(p2)).To(BeFalse())
		Expect(p2.Conflicts(p1)).To(BeFalse())
	})

	It("should not allow an HTTP and TCP proxy on the same local address and port", func() {
		addr1, err := net.ResolveTCPAddr("tcp", "127.0.0.1:12078")
		Expect(err).ToNot(HaveOccurred())
		tcpProxy := &TCPProxy{Addr: addr1}

		httpProxy := &VHostRouteProxy{Host: "", Port: 12078, BindIp: "127.0.0.1", IsHTTPS: false}
		Expect(tcpProxy.Conflicts(httpProxy)).To(BeTrue())
		Expect(httpProxy.Conflicts(tcpProxy)).To(BeTrue())
	})

	It("should allow an HTTP and UDP proxy on the same local address and port", func() {
		addr1, err := net.ResolveUDPAddr("udp", "127.0.0.1:12078")
		Expect(err).ToNot(HaveOccurred())
		udpProxy := &UDPProxy{Addr: addr1}

		httpProxy := &VHostRouteProxy{Host: "", Port: 12078, BindIp: "127.0.0.1", IsHTTPS: false}

		Expect(udpProxy.Conflicts(httpProxy)).To(BeFalse())
		Expect(httpProxy.Conflicts(udpProxy)).To(BeFalse())
	})

	It("should allow two HTTP VHost proxies to bind to the same host and port if they have different hostnames", func() {
		p1 := &VHostRouteProxy{Host: "example.com", Port: 80, BindIp: "0.0.0.0", IsHTTPS: false}
		p2 := &VHostRouteProxy{Host: "example.org", Port: 80, BindIp: "0.0.0.0", IsHTTPS: false}
		Expect(p1.Conflicts(p2)).To(BeFalse())
		Expect(p2.Conflicts(p1)).To(BeFalse())
	})

	It("should not allow two HTTP VHost proxies to bind to the same host and port if they have the same hostnames", func() {
		p1 := &VHostRouteProxy{Host: "example.com", Port: 80, BindIp: "0.0.0.0", IsHTTPS: false}
		p2 := &VHostRouteProxy{Host: "example.com", Port: 80, BindIp: "0.0.0.0", IsHTTPS: false}
		Expect(p1.Conflicts(p2)).To(BeTrue())
		Expect(p2.Conflicts(p1)).To(BeTrue())
	})

	It("should allow two HTTPS VHost proxies to bind to the same host and port if they have different hostnames", func() {
		p1 := &VHostRouteProxy{Host: "secure.example.com", Port: 443, BindIp: "0.0.0.0", IsHTTPS: true}
		p2 := &VHostRouteProxy{Host: "secure.example.org", Port: 443, BindIp: "0.0.0.0", IsHTTPS: true}
		Expect(p1.Conflicts(p2)).To(BeFalse())
		Expect(p2.Conflicts(p1)).To(BeFalse())
	})

	It("should not allow two HTTPS VHost proxies to bind to the same host and port if they have the same hostnames", func() {
		p1 := &VHostRouteProxy{Host: "secure.example.com", Port: 443, BindIp: "0.0.0.0", IsHTTPS: true}
		p2 := &VHostRouteProxy{Host: "secure.example.com", Port: 443, BindIp: "0.0.0.0", IsHTTPS: true}
		Expect(p1.Conflicts(p2)).To(BeTrue())
		Expect(p2.Conflicts(p1)).To(BeTrue())
	})

	It("should not allow an HTTP VHost proxy and an HTTPS VHost proxy to bind to the same IP and port, regardless of hostname", func() {
		// HTTP proxy on port 80
		p1 := &VHostRouteProxy{Host: "example.com", Port: 80, BindIp: "0.0.0.0", IsHTTPS: false}
		// HTTPS proxy on port 80
		p2 := &VHostRouteProxy{Host: "secure.example.com", Port: 80, BindIp: "0.0.0.0", IsHTTPS: true}
		Expect(p1.Conflicts(p2)).To(BeTrue())
		Expect(p2.Conflicts(p1)).To(BeTrue())

		// HTTP proxy on port 443
		p3 := &VHostRouteProxy{Host: "example.com", Port: 443, BindIp: "0.0.0.0", IsHTTPS: false}
		// HTTPS proxy on port 443
		p4 := &VHostRouteProxy{Host: "secure.example.com", Port: 443, BindIp: "0.0.0.0", IsHTTPS: true}
		Expect(p3.Conflicts(p4)).To(BeTrue())
		Expect(p4.Conflicts(p3)).To(BeTrue())
	})

})

var _ = Describe("parseModifiers", func() {
	parse := func(raw string) map[string]string {
		u, err := url.Parse(raw)
		Expect(err).NotTo(HaveOccurred())
		mods := parseModifiers(u)
		GinkgoWriter.Printf("parseModifiers(%q) = %v\n", raw, mods)
		return mods
	}

	It("returns an empty map when the URL has no fragment", func() {
		Expect(parse("http://localhost:8080/")).To(BeEmpty())
	})

	It("parses header modifiers, keeping everything after the first '='", func() {
		Expect(parse("http://localhost:8080/#Forwarded=true&X-Forwarded-For=!del&Authorization=+auth&X-Eq=a=b")).To(Equal(map[string]string{
			"Forwarded":       "true",
			"X-Forwarded-For": "!del",
			"Authorization":   "+auth",
			"X-Eq":            "a=b",
		}))
	})

	It("maps the bare redirect token to redirect=true", func() {
		Expect(parse("http://localhost:8080/#redirect")).To(Equal(map[string]string{"redirect": "true"}))
	})

	It("ignores bare tokens other than redirect and empty parts", func() {
		Expect(parse("http://localhost:8080/#bogus&&X-A=1")).To(Equal(map[string]string{"X-A": "1"}))
	})
})

var _ = Describe("WGAwareUDPConn", func() {
	It("returns the read error instead of panicking when the gvisor conn is closed (nil addr)", func() {
		_, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.1.0.2")}, nil, 1420)
		Expect(err).NotTo(HaveOccurred())
		gconn, err := tnet.ListenUDP(&net.UDPAddr{IP: net.ParseIP("10.1.0.2"), Port: 40000})
		Expect(err).NotTo(HaveOccurred())
		w := WGAwareUDPConn{goNetConn: gconn}
		Expect(w.Close()).To(Succeed())

		var (
			n    int
			addr *net.UDPAddr
			rerr error
		)
		Expect(func() { n, addr, rerr = w.ReadFromUDP(make([]byte, 16)) }).NotTo(Panic())
		GinkgoWriter.Printf("ReadFromUDP on closed gonet conn: n=%d addr=%v err=%v\n", n, addr, rerr)
		Expect(rerr).To(HaveOccurred())
		Expect(addr).To(BeNil())
		Expect(n).To(Equal(0))
	})
})

var _ = Describe("UDPProxy pool failover and idle timeout", func() {
	startUDPEcho := func(tag string) (*net.UDPConn, string) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		Expect(err).NotTo(HaveOccurred())
		go func() {
			buf := make([]byte, 2048)
			for {
				n, raddr, rerr := c.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				_, _ = c.WriteToUDP([]byte(tag+":"+string(buf[:n])), raddr)
			}
		}()
		return c, c.LocalAddr().String()
	}

	It("fails over a fixed-source-port UDP client immediately when its backend is removed or marked down", func() {
		b1, addr1 := startUDPEcho("b1")
		defer b1.Close()
		b2, addr2 := startUDPEcho("b2")
		defer b2.Close()

		pl := pool.New("iron-wg", addr1, addr2)
		u := &UDPProxy{
			name: "iron-wg",
			Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
			pool: pl,
		}
		srcU, _ := url.Parse("udp://" + addr1)
		dstU, _ := url.Parse("udp://127.0.0.1:0")
		Expect(u.StartProxy(srcU, dstU, nil, "127.0.0.1")).To(Succeed())
		defer u.Close()

		client, err := net.DialUDP("udp4", nil, u.ListenAddr().(*net.UDPAddr))
		Expect(err).NotTo(HaveOccurred())
		defer client.Close()

		sendRecv := func(msg string) string {
			_, err := client.Write([]byte(msg))
			Expect(err).NotTo(HaveOccurred())
			Expect(client.SetReadDeadline(time.Now().Add(2 * time.Second))).To(Succeed())
			buf := make([]byte, 256)
			n, err := client.Read(buf)
			Expect(err).NotTo(HaveOccurred())
			return string(buf[:n])
		}

		// First packet pins session to b1.
		Expect(sendRecv("ping1")).To(Equal("b1:ping1"))

		// Simulate replica OOMKill: mark b1 down (and stop b1). Same client source port
		// must fail over to b2 on the next packet instead of black-holing into b1 forever.
		b1.Close()
		pl.SetDown(addr1, true)
		Eventually(func() string {
			_, _ = client.Write([]byte("ping2"))
			_ = client.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			buf := make([]byte, 256)
			n, rerr := client.Read(buf)
			if rerr != nil {
				return ""
			}
			return string(buf[:n])
		}, 2*time.Second, 50*time.Millisecond).Should(Equal("b2:ping2"))

		// Now start b3, add it, and remove b2: same client source port fails over to b3.
		b3, addr3 := startUDPEcho("b3")
		defer b3.Close()
		pl.Add(addr3)
		b2.Close()
		pl.Remove(addr2)
		Eventually(func() string {
			_, _ = client.Write([]byte("ping3"))
			_ = client.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			buf := make([]byte, 256)
			n, rerr := client.Read(buf)
			if rerr != nil {
				return ""
			}
			return string(buf[:n])
		}, 2*time.Second, 50*time.Millisecond).Should(Equal("b3:ping3"))
	})

	It("evicts silent black-hole UDP sessions after UDPSessionIdleTimeout so clients fail over", func() {
		oldTimeout := UDPSessionIdleTimeout
		UDPSessionIdleTimeout = 150 * time.Millisecond
		defer func() { UDPSessionIdleTimeout = oldTimeout }()

		// blackhole reads packets and never replies, simulating a dead WireGuard peer.
		blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		Expect(err).NotTo(HaveOccurred())
		defer blackhole.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, rerr := blackhole.ReadFromUDP(buf); rerr != nil {
					return
				}
			}
		}()

		healthy, healthyAddr := startUDPEcho("ok")
		defer healthy.Close()

		pl := pool.New("iron-wg-bh", blackhole.LocalAddr().String(), healthyAddr)
		u := &UDPProxy{
			name: "iron-wg-bh",
			Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
			pool: pl,
		}
		srcU, _ := url.Parse("udp://" + blackhole.LocalAddr().String())
		dstU, _ := url.Parse("udp://127.0.0.1:0")
		Expect(u.StartProxy(srcU, dstU, nil, "127.0.0.1")).To(Succeed())
		defer u.Close()

		client, err := net.DialUDP("udp4", nil, u.ListenAddr().(*net.UDPAddr))
		Expect(err).NotTo(HaveOccurred())
		defer client.Close()

		// First packet hits blackhole; wait for idle timeout to evict the session, then
		// the next packet round-robins to healthy.
		_, err = client.Write([]byte("first"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() string {
			_, _ = client.Write([]byte("retry"))
			_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 256)
			n, rerr := client.Read(buf)
			if rerr != nil {
				return ""
			}
			return string(buf[:n])
		}, 2*time.Second, 50*time.Millisecond).Should(Equal("ok:retry"))
	})
})
