/*
Package pool holds the set of tunnel endpoints that can serve one route.

A tunnel started with --replica may be served by several clients at once, each
with its own WireGuard address and proxy port. The server keeps one proxy per
tunnel name and hands it a Pool; every connection the proxy makes to the
tunnel side goes through Pool.Dial, which picks an endpoint round-robin, puts
endpoints that are down or recently failed to dial last, and tries the next
endpoint when a dial fails. A dial failure never removes an endpoint: only the
control plane (the janitor or /shutdown) does that. A tunnel served by a
single client is simply a Pool of one.

The pool also tracks the connections it dialed, per endpoint. When an
endpoint is removed, or marked down while another endpoint is up, its
connections are closed, so requests on kept-alive connections to a dead
replica fail over instead of hanging until TCP gives up.
*/
package pool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// FailureCooldown is how long an endpoint is passed over after a failed dial,
// as long as another endpoint is available. A variable so tests can shorten it.
var FailureCooldown = 10 * time.Second

// AttemptTimeout bounds one dial attempt. A replica whose node died does not
// refuse connections, it black-holes them, so without a bound a dial to it
// would hang instead of failing over.
var AttemptTimeout = 3 * time.Second

// ErrNoEndpoints is returned by Dial when the pool is empty.
var ErrNoEndpoints = errors.New("no tunnel endpoints available")

type endpoint struct {
	addr      string
	downUntil time.Time
	// down is set by the server while the endpoint's WireGuard peer is silent.
	down  bool
	conns map[*trackedCloser]struct{}
}

// Pool is a concurrency-safe set of endpoint addresses ("ip:port").
type Pool struct {
	name string

	mu        sync.Mutex
	endpoints []*endpoint
	next      int
}

// New returns a pool for the named tunnel holding the given addresses.
func New(name string, addrs ...string) *Pool {
	p := &Pool{name: name}
	for _, a := range addrs {
		p.Add(a)
	}
	return p
}

func (p *Pool) find(addr string) *endpoint {
	for _, e := range p.endpoints {
		if e.addr == addr {
			return e
		}
	}
	return nil
}

// Add registers an endpoint; adding an address already present is a no-op.
func (p *Pool) Add(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.find(addr) != nil {
		return
	}
	p.endpoints = append(p.endpoints, &endpoint{addr: addr, conns: make(map[*trackedCloser]struct{})})
	log.Info().Str("tunnel", p.name).Str("endpoint", addr).Int("endpoints", len(p.endpoints)).Msg("pool: endpoint added")
}

// Remove drops an endpoint and closes every connection dialed to it.
func (p *Pool) Remove(addr string) {
	p.mu.Lock()
	var removed *endpoint
	for i, e := range p.endpoints {
		if e.addr == addr {
			removed = e
			p.endpoints = append(p.endpoints[:i], p.endpoints[i+1:]...)
			break
		}
	}
	remaining := len(p.endpoints)
	var conns []*trackedCloser
	if removed != nil {
		conns = takeConns(removed)
	}
	p.mu.Unlock()
	if removed == nil {
		return
	}
	log.Info().Str("tunnel", p.name).Str("endpoint", addr).Int("endpoints", remaining).Int("closed_conns", len(conns)).Msg("pool: endpoint removed")
	closeAll(conns)
}

// SetDown marks an endpoint down (its client has gone silent) or up again. A
// down endpoint is dialed only when no other endpoint works. Marking an
// endpoint down closes its connections if another endpoint is up, so their
// requests move to a live replica; a lone endpoint keeps its connections,
// since there is nowhere better to send them.
func (p *Pool) SetDown(addr string, down bool) {
	p.mu.Lock()
	e := p.find(addr)
	if e == nil || e.down == down {
		p.mu.Unlock()
		return
	}
	e.down = down
	var conns []*trackedCloser
	if down {
		for _, o := range p.endpoints {
			if o != e && !o.down {
				conns = takeConns(e)
				break
			}
		}
	}
	p.mu.Unlock()
	log.Info().Str("tunnel", p.name).Str("endpoint", addr).Bool("down", down).Int("closed_conns", len(conns)).Msg("pool: endpoint liveness changed")
	closeAll(conns)
}

// takeConns empties an endpoint's connection set. Caller holds p.mu.
func takeConns(e *endpoint) []*trackedCloser {
	conns := make([]*trackedCloser, 0, len(e.conns))
	for c := range e.conns {
		conns = append(conns, c)
	}
	e.conns = make(map[*trackedCloser]struct{})
	return conns
}

func closeAll(conns []*trackedCloser) {
	for _, c := range conns {
		_ = c.closer.Close()
	}
}

// Len returns the number of endpoints.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.endpoints)
}

// Addrs returns a snapshot of the endpoint addresses.
func (p *Pool) Addrs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.endpoints))
	for _, e := range p.endpoints {
		out = append(out, e.addr)
	}
	return out
}

// order returns every endpoint address in the order Dial should try them:
// round-robin from the next start position, with endpoints that are down or
// cooling down after a failure moved to the back.
func (p *Pool) order(now time.Time) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.endpoints)
	if n == 0 {
		return nil
	}
	start := p.next % n
	p.next = (p.next + 1) % n
	healthy := make([]string, 0, n)
	last := make([]string, 0)
	for i := 0; i < n; i++ {
		e := p.endpoints[(start+i)%n]
		if e.down || now.Before(e.downUntil) {
			last = append(last, e.addr)
		} else {
			healthy = append(healthy, e.addr)
		}
	}
	return append(healthy, last...)
}

func (p *Pool) mark(addr string, failed bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.find(addr); e != nil {
		if failed {
			e.downUntil = now.Add(FailureCooldown)
		} else {
			e.downUntil = time.Time{}
		}
	}
}

// Try runs attempt against one endpoint after another until it succeeds,
// trying each endpoint at most once, and returns the address that succeeded.
// Endpoints whose attempt fails are passed over for FailureCooldown. Retrying
// is safe for connection setup because no bytes have been exchanged yet.
// Each attempt gets a context bounded by AttemptTimeout; attempt must use it
// only to establish the connection, not for the connection's lifetime.
func (p *Pool) Try(ctx context.Context, attempt func(ctx context.Context, addr string) error) (string, error) {
	addrs := p.order(time.Now())
	if len(addrs) == 0 {
		return "", fmt.Errorf("tunnel %s: %w", p.name, ErrNoEndpoints)
	}
	var errs []error
	for _, addr := range addrs {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		actx, cancel := context.WithTimeout(ctx, AttemptTimeout)
		err := attempt(actx, addr)
		cancel()
		if err == nil {
			p.mark(addr, false, time.Now())
			return addr, nil
		}
		p.mark(addr, true, time.Now())
		log.Warn().Str("tunnel", p.name).Str("endpoint", addr).Err(err).Int("endpoints", len(addrs)).Msg("pool: dial failed; trying next endpoint")
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))
	}
	return "", fmt.Errorf("tunnel %s: every endpoint failed: %w", p.name, errors.Join(errs...))
}

// Dial connects to one endpoint using dial (see Try) and returns the
// connection and the address it reached. The connection is tracked so it can
// be closed if its endpoint goes away.
func (p *Pool) Dial(ctx context.Context, dial func(ctx context.Context, addr string) (net.Conn, error)) (net.Conn, string, error) {
	var conn net.Conn
	addr, err := p.Try(ctx, func(ctx context.Context, addr string) error {
		c, err := dial(ctx, addr)
		if err != nil {
			return err
		}
		conn = c
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return p.track(addr, conn), addr, nil
}

// trackedCloser removes itself from its endpoint's set when closed.
type trackedCloser struct {
	closer io.Closer
	pool   *Pool
	addr   string
	once   sync.Once
}

func (c *trackedCloser) Close() error {
	c.once.Do(func() {
		c.pool.mu.Lock()
		if e := c.pool.find(c.addr); e != nil {
			delete(e.conns, c)
		}
		c.pool.mu.Unlock()
	})
	return c.closer.Close()
}

// Track registers an arbitrary io.Closer (such as a UDP session socket) against
// addr so Remove and SetDown close it when the endpoint goes away. Calling
// Close on the returned io.Closer unregisters and closes c. If addr is already
// absent from the pool, c is closed immediately.
func (p *Pool) Track(addr string, c io.Closer) io.Closer {
	tc := &trackedCloser{closer: c, pool: p, addr: addr}
	p.mu.Lock()
	e := p.find(addr)
	if e == nil {
		// Removed while we were dialing: don't hand out a connection to it.
		p.mu.Unlock()
		_ = c.Close()
		return c
	}
	e.conns[tc] = struct{}{}
	p.mu.Unlock()
	return tc
}

type trackedConn struct {
	net.Conn
	closer io.Closer
}

func (c *trackedConn) Close() error {
	return c.closer.Close()
}

func (p *Pool) track(addr string, conn net.Conn) net.Conn {
	return &trackedConn{Conn: conn, closer: p.Track(addr, conn)}
}
