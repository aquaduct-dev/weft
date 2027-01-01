package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aquaduct-dev/weft/src/internal/util"
	"github.com/aquaduct-dev/weft/src/proxy/pool"
	"github.com/aquaduct-dev/weft/src/proxy/vhost"
	"github.com/aquaduct-dev/weft/wireguard"
	"github.com/rs/zerolog/log"
)

// Sentinel errors returned by StartProxy. Callers should use errors.Is to
// classify these (HTTP handlers map them to 409 Conflict).
var (
	ErrProxyAlreadyExists = errors.New("proxy already exists")
	ErrProxyConflict      = errors.New("proxy conflicts with existing proxy")
)

// ProxyManager orchestrates the lifecycle of all active proxies (TCP, UDP, and VHost).
type ProxyManager struct {
	// mu guards proxies and pools.
	mu sync.Mutex
	// proxies maps tunnel names to their active Proxy implementation.
	proxies map[string]Proxy
	// pools maps tunnel names to the endpoints that serve them. A tunnel
	// served by replicas has several; every other tunnel has one.
	pools map[string]*pool.Pool
	// bindIP constrains proxy listeners to a specific IP when set.
	bindIP string
	// VHostProxyManager manages shared HTTP/HTTPS listeners for virtual hosting.
	VHostProxyManager *vhost.VHostProxyManager
	// Cleanup is a callback invoked when a proxy is closed.
	Cleanup func(tunnelName string)
}

// NewProxyManager initializes a new ProxyManager with an empty proxy map.
func NewProxyManager() *ProxyManager {
	return &ProxyManager{
		proxies:           make(map[string]Proxy),
		pools:             make(map[string]*pool.Pool),
		VHostProxyManager: vhost.NewVHostProxyManager(),
	}
}

// SetBindIP updates the ProxyManager's bind IP in a safe, exported way.
// Server should call this instead of modifying the unexported field directly.
func (p *ProxyManager) SetBindIP(bindIP string) {
	p.bindIP = bindIP
}

/*
GetProxyCounters returns a snapshot of tx/rx counters for all active proxies.

Important: use exported methods only. Do not access internal mutexes or fields
directly. Each Proxy implementation exposes exported accessors for counters
(e.g., BytesTx(), BytesRx()) which provide a safe snapshot.
*/
func (p *ProxyManager) GetProxyCounters() map[string]struct {
	Tx         uint64
	Rx         uint64
	InstanceId string
} {
	result := make(map[string]struct {
		Tx         uint64
		Rx         uint64
		InstanceId string
	})

	p.mu.Lock()
	defer p.mu.Unlock()
	for name, pr := range p.proxies {
		result[name] = struct {
			Tx         uint64
			Rx         uint64
			InstanceId string
		}{Tx: pr.BytesTx(), Rx: pr.BytesRx(), InstanceId: pr.InstanceId()}
	}

	return result
}

// ProxyTCP forwards one public connection to a tunnel endpoint chosen by the
// proxy's pool. A failed dial tries the next endpoint; when every endpoint
// fails the public connection is closed. Dial failures never remove the
// tunnel: the server's janitor does that when the client stops healthchecking.
func (p *TCPProxy) ProxyTCP(publicConn net.Conn, device *wireguard.UserspaceDevice) {
	log.Debug().Str("proxy", p.name).Msg("ProxyTCP: accepted public connection")
	targetConn, _, err := p.pool.Dial(context.Background(), func(ctx context.Context, addr string) (net.Conn, error) {
		if isWGAddr(addr) && device != nil {
			return device.NetStack.DialContext(ctx, "tcp", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	if err != nil {
		log.Error().Err(err).Str("proxy", p.name).Msg("ProxyTCP: dial to tunnel failed")
		publicConn.Close()
		return
	}

	// copy target->public
	go func() {
		for {
			buf := make([]byte, 0xffff)
			n, err := targetConn.Read(buf)
			if err != nil {
				targetConn.Close()
				publicConn.Close()
				return
			}
			_, err = publicConn.Write(buf[:n])
			if err != nil {
				targetConn.Close()
				publicConn.Close()
				return
			}
			p.bytesRx.Add(uint64(n))
		}
	}()

	// copy public->target (will return when pub closed)
	go func() {
		for {
			buf := make([]byte, 0xffff)
			n, err := publicConn.Read(buf)
			if err != nil {
				targetConn.Close()
				publicConn.Close()
				return
			}
			_, err = targetConn.Write(buf[:n])
			if err != nil {
				log.Debug().Err(err).Msg("ProxyTCP: copy error")
				targetConn.Close()
				publicConn.Close()
				return
			}
			p.bytesTx.Add(uint64(n))
		}
	}()
	log.Debug().Str("target_addr", targetConn.RemoteAddr().String()).Str("public_addr", publicConn.RemoteAddr().String()).Msg("ProxyTCP: started bidirectional proxy")
}

// StartProxy starts the TCP proxy listener and begins forwarding connections.
func (p *TCPProxy) StartProxy(srcURL *url.URL, dstURL *url.URL, device *wireguard.UserspaceDevice, bindIp string) error {
	if p.Listener != nil {
		return errors.New("proxy already started")
	}

	ln, err := WGAwareTCPListen(p.Addr, device)
	if err != nil {
		log.Warn().Str("src", srcURL.String()).Str("dst", dstURL.String()).Err(err).Msg("TCPProxy: listen tcp failed")
		return fmt.Errorf("listen tcp %s: %w", dstURL.Host, err)
	}
	p.Listener = ln // Set the listener for the TCPProxy
	log.Info().Str("addr", ln.Addr().String()).Msg("TCPProxy: listening tcp")

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if p.closed.Load() {
					log.Debug().Str("dst", dstURL.Host).Msg("TCPProxy: listener closed; accept loop exiting")
					return
				}
				log.Error().Err(err).Str("dst", dstURL.Host).Msg("TCPProxy: accept error")
				time.Sleep(250 * time.Millisecond)
				continue
			}
			go p.ProxyTCP(conn, device)
		}
	}()
	return nil
}

// StartProxy starts the UDP proxy listener and begins forwarding connections.
func (p *UDPProxy) StartProxy(srcURL *url.URL, dstURL *url.URL, device *wireguard.UserspaceDevice, bindIp string) error {
	l, err := WGAwareUDPListen(p.Addr, device)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", dstURL.Host, err)
	}
	p.Conn = l // Set the connection for the UDPProxy

	log.Info().Str("src", srcURL.Host).Str("dst", dstURL.Host).Str("addr", l.LocalAddr().String()).Msg("UDPProxy: listening udp")
	go p.acceptUDP(l, srcURL, dstURL, device)
	return nil
}

// UDPSessionIdleTimeout bounds how long a UDPProxy session can stay open
// without receiving any response packet from its backend tunnel endpoint.
// Because a dead WireGuard/UDP backend black-holes writes without error,
// timing out on backend silence guarantees stale sessions are evicted and
// re-dialed to a healthy replica even before the control-plane janitor runs.
// A variable so tests can shorten it.
var UDPSessionIdleTimeout = 2 * time.Minute

// acceptUDP runs the UDPProxy accept loop. It maintains a session-per-source-addr
// map under p.smu (F-2: previously this map was mutated concurrently by the
// accept loop and per-session response goroutines, causing fatal "concurrent
// map writes" panics). A return-path goroutine is spawned exactly once per
// session, on the first packet from a new source address.
//
// Each session is pinned to the tunnel endpoint its first packet was sent to,
// picked from the proxy's pool, AND tracked in the pool so Pool.Remove or
// Pool.SetDown immediately closes the session and lets the next packet fail
// over to a live replica.
func (p *UDPProxy) acceptUDP(l WGAwareUDPConn, srcURL, dstURL *url.URL, device *wireguard.UserspaceDevice) {
	p.smu.Lock()
	if p.sessions == nil {
		p.sessions = make(map[string]*udpSession)
	}
	p.smu.Unlock()

	removeSession := func(key string, sess *udpSession) {
		p.smu.Lock()
		if p.sessions[key] == sess {
			delete(p.sessions, key)
		}
		p.smu.Unlock()
	}

	buf := make([]byte, 65535)
	for {
		n, publicAddr, err := l.ReadFromUDP(buf)
		if err != nil {
			log.Debug().Err(err).Str("dst", dstURL.Host).Msg("UDPProxy: udp read error; accept loop exiting")
			return
		}

		key := publicAddr.String()
		p.smu.Lock()
		sess, ok := p.sessions[key]
		if !ok {
			var dialed WGAwareUDPConn
			srcAddr, derr := p.pool.Try(context.Background(), func(_ context.Context, addr string) error {
				udpAddr, err := net.ResolveUDPAddr("udp", addr)
				if err != nil {
					return err
				}
				c, err := WGAwareUDPDial(udpAddr, device)
				if err != nil {
					return err
				}
				dialed = c
				return nil
			})
			if derr != nil {
				p.smu.Unlock()
				log.Error().Err(derr).Str("proxy", p.name).Msg("UDPProxy: dial to tunnel failed")
				continue
			}
			tracked := p.pool.Track(srcAddr, dialed)
			sess = &udpSession{conn: dialed, tracked: tracked}
			p.sessions[key] = sess
			p.smu.Unlock()

			// Spawn the response-path goroutine exactly once per session.
			// Use the parameter (sess), never the outer-scope variable, so
			// closing and deleting the right session is guaranteed.
			go func(pubAddr *net.UDPAddr, key string, sess *udpSession, srcAddr string) {
				defer func() {
					_ = sess.tracked.Close()
					removeSession(key, sess)
				}()
				respBuf := make([]byte, 65535)
				for {
					if UDPSessionIdleTimeout > 0 {
						_ = sess.conn.SetReadDeadline(time.Now().Add(UDPSessionIdleTimeout))
					}
					rn, _, rerr := sess.conn.ReadFromUDP(respBuf)
					if rerr != nil {
						log.Debug().Err(rerr).Str("src", pubAddr.String()).Msg("UDPProxy: target read error; closing session")
						return
					}
					if _, werr := l.WriteToUDP(respBuf[:rn], pubAddr); werr != nil {
						log.Debug().Err(werr).Str("target", srcAddr).Msg("UDPProxy: failed to write to public; closing session")
						return
					}
					p.bytesTx.Add(uint64(rn))
				}
			}(publicAddr, key, sess, srcAddr)
		} else {
			p.smu.Unlock()
		}

		if _, err := sess.conn.Write(buf[:n]); err != nil {
			log.Debug().Err(err).Str("proxy", p.name).Msg("UDPProxy: target write error; evicting session")
			_ = sess.tracked.Close()
			removeSession(key, sess)
			continue
		}
		p.bytesRx.Add(uint64(n))
	}
}

func (p *ProxyManager) Close(proxyName string) {
	p.mu.Lock()
	existingProxy, ok := p.proxies[proxyName]
	delete(p.proxies, proxyName)
	delete(p.pools, proxyName)
	p.mu.Unlock()
	if ok {
		existingProxy.Close()
	}
}

// Pool returns the endpoints serving the named proxy, or nil if there is no
// such proxy. Callers add and remove endpoints on it as replicas come and go.
func (p *ProxyManager) Pool(proxyName string) *pool.Pool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pools[proxyName]
}

// newPool creates the endpoint pool for a proxy, seeded with srcURL's host,
// and records it. Caller holds p.mu.
func (p *ProxyManager) newPool(proxyName string, srcURL *url.URL) *pool.Pool {
	pl := pool.New(proxyName, srcURL.Host)
	p.pools[proxyName] = pl
	return pl
}

func parseMatchers(u *url.URL) map[string]string {
	matchers := make(map[string]string)
	for k, v := range u.Query() {
		if len(v) > 0 {
			matchers["query:"+k] = v[0]
		}
	}
	if u.Fragment != "" {
		parts := strings.Split(u.Fragment, "&")
		for _, part := range parts {
			if strings.Contains(part, "=") {
				kv := strings.SplitN(part, "=", 2)
				matchers["header:"+kv[0]] = kv[1]
			} else {
				matchers["method"] = part
			}
		}
	}
	return matchers
}

func parseModifiers(u *url.URL) map[string]string {
	modifiers := make(map[string]string)
	if u.Fragment != "" {
		parts := strings.Split(u.Fragment, "&")
		for _, part := range parts {
			if strings.Contains(part, "=") {
				kv := strings.SplitN(part, "=", 2)
				modifiers[kv[0]] = kv[1]
			} else if part == "redirect" {
				modifiers["redirect"] = "true"
			}
		}
	}
	return modifiers
}

func generateInstanceId() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		// Should not happen, but if it does, fallback to something
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// StartProxy initializes and starts a new proxy based on the protocol schemes in srcURL and dstURL.
// It returns the newly created Proxy instance or an error if initialization fails.
func (p *ProxyManager) StartProxy(srcURL *url.URL, dstURL *url.URL, proxyName string, device *wireguard.UserspaceDevice, certPEM, keyPEM []byte, bindIp string) (Proxy, error) {
	log.Debug().Str("src", srcURL.String()).Str("src_fragment", srcURL.Fragment).Str("dst", dstURL.String()).Str("dst_fragment", dstURL.Fragment).Str("proxy", proxyName).Msg("Proxy: starting proxy")
	var err error
	// Ensure ports are set in the URLs.
	if err = util.EnsurePort(srcURL); err != nil {
		return nil, err
	}
	if err = util.EnsurePort(dstURL); err != nil {
		return nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	// A failed start must not leave a pool behind for a proxy that never ran.
	started := false
	defer func() {
		if !started {
			if _, ok := p.proxies[proxyName]; !ok {
				delete(p.pools, proxyName)
			}
		}
	}()

	// Check that no other proxies exist with this name
	if _, ok := p.proxies[proxyName]; ok {
		return nil, fmt.Errorf("proxy %s: %w", proxyName, ErrProxyAlreadyExists)
	}

	proxyType := fmt.Sprintf("%s>%s", srcURL.Scheme, dstURL.Scheme)

	switch proxyType {
	case "tcp>tcp", "http>tcp", "tls>tcp":
		util.RewriteHost(dstURL, bindIp)
		addr, err := net.ResolveTCPAddr("tcp", dstURL.Host)
		if err != nil {
			return nil, err
		}
		newProxy := &TCPProxy{
			Addr:       addr,
			name:       proxyName,
			instanceId: generateInstanceId(),
			pool:       p.newPool(proxyName, srcURL),
		}
		for name, existingProxy := range p.proxies {
			if newProxy.Conflicts(existingProxy) {
				return nil, fmt.Errorf("proxy %s conflicts with %s: %w", proxyName, name, ErrProxyConflict)
			}
		}

		if err := newProxy.StartProxy(srcURL, dstURL, device, bindIp); err != nil {
			return nil, err
		}
		p.proxies[proxyName] = newProxy
		started = true
		return newProxy, nil
	case "udp>udp":
		util.RewriteHost(dstURL, bindIp)
		addr, err := net.ResolveUDPAddr("udp", dstURL.Host)
		if err != nil {
			return nil, err
		}
		newProxy := &UDPProxy{Addr: addr, name: proxyName, instanceId: generateInstanceId(), pool: p.newPool(proxyName, srcURL)}
		for name, existingProxy := range p.proxies {
			if newProxy.Conflicts(existingProxy) {
				return nil, fmt.Errorf("proxy %s conflicts with %s: %w", proxyName, name, ErrProxyConflict)
			}
		}

		if err := newProxy.StartProxy(srcURL, dstURL, device, bindIp); err != nil {
			return nil, err
		}
		p.proxies[proxyName] = newProxy
		started = true
		return newProxy, nil
	case "tcp>http", "http>http", "https>http":
		dstPort, err := util.ParsePort(dstURL.Host, 80)
		if err != nil {
			return nil, err
		}

		matchers := parseMatchers(dstURL)
		modifiers := parseModifiers(srcURL)

		log.Debug().Interface("matchers", matchers).Interface("modifiers", modifiers).Msg("Proxy: parsed http routes")

		newProxy := &VHostRouteProxy{
			Host:       strings.Split(dstURL.Host, ":")[0],
			Port:       dstPort,
			BindIp:     bindIp,
			IsHTTPS:    false,
			name:       proxyName,
			instanceId: generateInstanceId(),
			Rewrite:    dstURL.Path,
			Matchers:   matchers,
			Modifiers:  modifiers,
		}
		for name, existingProxy := range p.proxies {
			if newProxy.Conflicts(existingProxy) {
				return nil, fmt.Errorf("proxy conflicts with %s: %w", name, ErrProxyConflict)
			}
		}

		vhostProxy := p.VHostProxyManager.Proxy(bindIp, dstPort)
		// forward the provided wireguard device so upstream dialing can use its NetStack for WG IPs.
		closer, handler, err := vhostProxy.AddHost(vhost.RouteConfig{
			Host:       strings.Split(dstURL.Host, ":")[0],
			PathPrefix: dstURL.Path,
			Matchers:   matchers,
			Modifiers:  modifiers,
			Target:     srcURL,
			Pool:       p.newPool(proxyName, srcURL),
			Device:     device,
		})
		if err != nil {
			return nil, err
		}
		newProxy.Closer = closer
		newProxy.handler = handler
		p.proxies[proxyName] = newProxy
		started = true
		return newProxy, nil
	case "tcp>https", "http>https", "https>https":
		port, err := util.ParsePort(dstURL.Host, 443)
		if err != nil {
			return nil, err
		}

		matchers := parseMatchers(dstURL)
		modifiers := parseModifiers(srcURL)

		log.Debug().Interface("matchers", matchers).Interface("modifiers", modifiers).Msg("Proxy: parsed https routes")

		host := strings.Split(dstURL.Host, ":")[0]
		newProxy := &VHostRouteProxy{
			Host:       host,
			Port:       port,
			BindIp:     bindIp,
			IsHTTPS:    true,
			name:       proxyName,
			instanceId: generateInstanceId(),
			Rewrite:    dstURL.Path,
			Matchers:   matchers,
			Modifiers:  modifiers,
		}
		for name, existingProxy := range p.proxies {
			if newProxy.Conflicts(existingProxy) {
				return nil, fmt.Errorf("proxy conflicts with %s: %w", name, ErrProxyConflict)
			}
		}

		vhostProxy := p.VHostProxyManager.Proxy(bindIp, port)
		cfg := vhost.RouteConfig{
			Host:       host,
			PathPrefix: dstURL.Path,
			Matchers:   matchers,
			Modifiers:  modifiers,
			Target:     srcURL,
			Pool:       p.newPool(proxyName, srcURL),
			Device:     device,
			BindIP:     bindIp,
			ProxyName:  proxyName,
		}

		// If certPEM/keyPEM not provided, configure automatic issuance via ACME HTTP-01.
		if len(certPEM) == 0 || len(keyPEM) == 0 {
			log.Debug().Str("proxy", proxyName).Msg("Proxy: calling AddHostWithACME")
			closer, handler, err := vhostProxy.AddHostWithACME(cfg)
			if err != nil {
				return nil, err
			}
			newProxy.Closer = closer
			newProxy.handler = handler
			p.proxies[proxyName] = newProxy
			started = true
			return newProxy, nil
		} else {
			log.Debug().Str("proxy", proxyName).Msg("Proxy: calling AddHostWithTLS")
			cfg.CertPEM = string(certPEM)
			cfg.KeyPEM = string(keyPEM)
			closer, handler, err := vhostProxy.AddHostWithTLS(cfg)
			if err != nil {
				return nil, err
			}
			newProxy.Closer = closer
			newProxy.handler = handler
			p.proxies[proxyName] = newProxy
			started = true
			return newProxy, nil
		}

	case "tcp>tls", "tls>tls":
		port, err := util.ParsePort(dstURL.Host, 443)
		if err != nil {
			return nil, err
		}

		host := strings.TrimSuffix(strings.ToLower(dstURL.Hostname()), ".")
		if host == "" {
			return nil, fmt.Errorf("tls passthrough requires a non-empty hostname: %s", dstURL.String())
		}

		newProxy := &VHostRouteProxy{
			Host:        host,
			Port:        port,
			BindIp:      bindIp,
			IsHTTPS:     true,
			Passthrough: true,
			name:        proxyName,
			instanceId:  generateInstanceId(),
		}
		for name, existingProxy := range p.proxies {
			if newProxy.Conflicts(existingProxy) {
				return nil, fmt.Errorf("proxy conflicts with %s: %w", name, ErrProxyConflict)
			}
		}

		vhostProxy := p.VHostProxyManager.Proxy(bindIp, port)
		closer, route, err := vhostProxy.AddHostWithTLSPassthrough(vhost.RouteConfig{
			Host:      host,
			Target:    srcURL,
			Pool:      p.newPool(proxyName, srcURL),
			Device:    device,
			BindIP:    bindIp,
			ProxyName: proxyName,
		})
		if err != nil {
			return nil, err
		}
		newProxy.Closer = closer
		newProxy.handler = route
		p.proxies[proxyName] = newProxy
		started = true
		return newProxy, nil

	default:
		err = fmt.Errorf("unsupported proxy type: %s", proxyType)
	}
	return nil, err
}
