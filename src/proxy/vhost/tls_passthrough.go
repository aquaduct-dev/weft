package vhost

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aquaduct-dev/weft/src/internal/constants"
	"github.com/aquaduct-dev/weft/src/proxy/pool"
	"github.com/aquaduct-dev/weft/wireguard"
	"github.com/rs/zerolog/log"
)

const (
	defaultSNIPeekTimeout   = 5 * time.Second
	maxClientHelloPeekBytes = 32 * 1024
	maxConcurrentSNIPeeks   = 512
	passthroughDialTimeout  = 15 * time.Second
)

var (
	errPeekDone          = errors.New("sni peek complete")
	errPeekWriteBlocked  = errors.New("sni peek write blocked")
	errPeekLimitExceeded = errors.New("sni peek buffer limit exceeded")
)

// PassthroughRoute describes an SNI-matched raw TLS passthrough route sharing
// a VHostProxy listener with TLS-terminating HTTPS routes.
type PassthroughRoute struct {
	Host      string
	Target    *url.URL
	Pool      *pool.Pool
	Device    *wireguard.UserspaceDevice
	ProxyName string

	bytesRx atomic.Uint64
	bytesTx atomic.Uint64
}

func (r *PassthroughRoute) BytesRx() uint64    { return r.bytesRx.Load() }
func (r *PassthroughRoute) BytesTx() uint64    { return r.bytesTx.Load() }
func (r *PassthroughRoute) BytesTotal() uint64 { return r.bytesRx.Load() + r.bytesTx.Load() }

// normalizeSNI canonicalizes an SNI hostname for case-insensitive matching,
// stripping any optional trailing dot or :port suffix.
func normalizeSNI(raw string) string {
	h := normalizeHost(raw)
	return strings.TrimSuffix(h, ".")
}

// sniMuxListener wraps a raw TCP net.Listener for a TLS-capable VHostProxy.
// When no passthrough routes are active, accepted connections pass straight
// through with zero peeking overhead. When at least one passthrough route is
// registered, each connection's TLS ClientHello SNI is peeked without writing
// anything to the client: matching SNIs are proxied raw to their upstream
// tunnel pool, while all other connections are handed (with ClientHello bytes
// replayed verbatim) to the normal TLS-terminating HTTPS listener.
type sniMuxListener struct {
	raw         net.Listener
	proxy       *VHostProxy
	peekTimeout time.Duration
	peekSem     chan struct{}
	acceptedCh  chan net.Conn
	closedCh    chan struct{}
	closeOnce   sync.Once
}

func newSNIMuxListener(raw net.Listener, proxy *VHostProxy) *sniMuxListener {
	m := &sniMuxListener{
		raw:         raw,
		proxy:       proxy,
		peekTimeout: defaultSNIPeekTimeout,
		peekSem:     make(chan struct{}, maxConcurrentSNIPeeks),
		acceptedCh:  make(chan net.Conn, 128),
		closedCh:    make(chan struct{}),
	}
	go m.acceptLoop()
	return m
}

func (m *sniMuxListener) acceptLoop() {
	for {
		conn, err := m.raw.Accept()
		if err != nil {
			select {
			case <-m.closedCh:
				return
			default:
			}
			// Transient errors vs permanent listener closure: if the underlying
			// listener is closed, stop accepting and unblock waiters.
			if errors.Is(err, net.ErrClosed) {
				m.closeSignal()
				return
			}
			log.Debug().Err(err).Int("port", m.proxy.port).Msg("VHost SNI mux: accept error")
			select {
			case <-m.closedCh:
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}

		// Fast path: when no passthrough routes are registered, hand the raw
		// connection directly to the HTTPS listener with zero peek overhead.
		if !m.proxy.hasPassthrough() {
			select {
			case m.acceptedCh <- conn:
			case <-m.closedCh:
				_ = conn.Close()
				return
			}
			continue
		}

		select {
		case m.peekSem <- struct{}{}:
			go m.handleConn(conn)
		default:
			log.Warn().Int("port", m.proxy.port).Msg("VHost SNI mux: peek concurrency limit reached; dropping connection")
			_ = conn.Close()
		}
	}
}

func (m *sniMuxListener) handleConn(rawConn net.Conn) {
	sni, replayed, err := peekClientHelloSNI(rawConn, m.peekTimeout, maxClientHelloPeekBytes)
	<-m.peekSem
	if err != nil {
		_ = rawConn.Close()
		return
	}

	if sni != "" {
		if route := m.proxy.getPassthroughRoute(sni); route != nil {
			servePassthrough(replayed, route)
			return
		}
	}

	select {
	case m.acceptedCh <- replayed:
	case <-m.closedCh:
		_ = replayed.Close()
	}
}

func (m *sniMuxListener) Accept() (net.Conn, error) {
	select {
	case conn := <-m.acceptedCh:
		return conn, nil
	case <-m.closedCh:
		return nil, net.ErrClosed
	}
}

func (m *sniMuxListener) closeSignal() {
	m.closeOnce.Do(func() {
		close(m.closedCh)
		_ = m.raw.Close()
	})
}

func (m *sniMuxListener) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.closedCh)
		err = m.raw.Close()
	})
	// Drain any buffered connections waiting in acceptedCh so they do not leak.
	for {
		select {
		case c := <-m.acceptedCh:
			_ = c.Close()
		default:
			return err
		}
	}
}

func (m *sniMuxListener) Addr() net.Addr {
	return m.raw.Addr()
}

// peekConn records every byte read from its underlying net.Conn into buf while
// blocking all writes so tls.Server can parse a ClientHello without ever
// sending bytes back to the peer.
type peekConn struct {
	net.Conn
	buf      bytes.Buffer
	maxBytes int
	limitHit bool
	readErr  error
}

func (c *peekConn) Read(p []byte) (int, error) {
	rem := c.maxBytes - c.buf.Len()
	if rem <= 0 {
		c.limitHit = true
		c.readErr = errPeekLimitExceeded
		return 0, errPeekLimitExceeded
	}
	if len(p) > rem {
		p = p[:rem]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	if err != nil {
		c.readErr = err
	}
	return n, err
}

func (c *peekConn) Write([]byte) (int, error) {
	return 0, errPeekWriteBlocked
}

// prefixConn replays already-buffered peek bytes before reading from Conn.
type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// peekClientHelloSNI inspects the initial TLS ClientHello on raw without
// writing any bytes back to the client. It returns the normalized SNI (empty if
// absent or non-TLS) and a net.Conn that replays every peeked byte verbatim.
// Returns an error only when the connection should be dropped immediately (EOF
// before data, timeout, or oversized ClientHello).
func peekClientHelloSNI(raw net.Conn, timeout time.Duration, maxBytes int) (string, net.Conn, error) {
	if timeout > 0 {
		_ = raw.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = raw.SetReadDeadline(time.Time{}) }()
	}

	pc := &peekConn{Conn: raw, maxBytes: maxBytes}
	var (
		sni      string
		gotHello bool
	)
	tlsSrv := tls.Server(pc, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hi.ServerName
			gotHello = true
			return nil, errPeekDone
		},
	})
	handshakeErr := tlsSrv.Handshake()

	if gotHello {
		replayed := &prefixConn{
			Conn:   raw,
			reader: io.MultiReader(bytes.NewReader(pc.buf.Bytes()), raw),
		}
		return normalizeSNI(sni), replayed, nil
	}

	if pc.limitHit {
		return "", nil, errPeekLimitExceeded
	}
	if pc.readErr != nil {
		if ne, ok := pc.readErr.(net.Error); ok && ne.Timeout() {
			return "", nil, pc.readErr
		}
		if pc.buf.Len() == 0 {
			return "", nil, pc.readErr
		}
	}
	if pc.buf.Len() == 0 {
		if handshakeErr != nil {
			return "", nil, handshakeErr
		}
		return "", nil, io.EOF
	}

	// Non-TLS bytes (e.g. plaintext HTTP on :443): replay them to the normal
	// HTTPS listener so it produces the standard error response.
	replayed := &prefixConn{
		Conn:   raw,
		reader: io.MultiReader(bytes.NewReader(pc.buf.Bytes()), raw),
	}
	return "", replayed, nil
}

type atomicCountingWriter struct {
	w       io.Writer
	counter *atomic.Uint64
}

func (c atomicCountingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.counter.Add(uint64(n))
	}
	return n, err
}

func isWGAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return constants.DefaultSubnet.Contains(ip)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func servePassthrough(clientConn net.Conn, route *PassthroughRoute) {
	defer clientConn.Close()

	dialCtx, cancel := context.WithTimeout(context.Background(), passthroughDialTimeout)
	defer cancel()

	dialFn := func(ctx context.Context, addr string) (net.Conn, error) {
		if isWGAddr(addr) && route.Device != nil {
			return route.Device.NetStack.DialContext(ctx, "tcp", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	var (
		targetConn net.Conn
		err        error
	)
	if route.Pool != nil {
		targetConn, _, err = route.Pool.Dial(dialCtx, dialFn)
	} else if route.Target != nil {
		targetConn, err = dialFn(dialCtx, route.Target.Host)
	} else {
		err = errors.New("no upstream target configured")
	}
	if err != nil {
		log.Error().Err(err).Str("host", route.Host).Str("proxy", route.ProxyName).Msg("TLSPassthrough: dial to upstream failed")
		return
	}
	defer targetConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	// client -> target (Tx)
	go func() {
		defer wg.Done()
		_, err := io.Copy(atomicCountingWriter{w: targetConn, counter: &route.bytesTx}, clientConn)
		if err != nil {
			_ = targetConn.Close()
			_ = clientConn.Close()
			return
		}
		closeWrite(targetConn)
	}()

	// target -> client (Rx)
	go func() {
		defer wg.Done()
		_, err := io.Copy(atomicCountingWriter{w: clientConn, counter: &route.bytesRx}, targetConn)
		if err != nil {
			_ = targetConn.Close()
			_ = clientConn.Close()
			return
		}
		closeWrite(clientConn)
	}()

	wg.Wait()
}
