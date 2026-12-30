/*
pool_test.go checks endpoint selection: round-robin across healthy endpoints,
failover to the next endpoint when a dial fails, cooldown after a failure, and
that removal runs the OnRemove hooks.
*/
package pool

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type fakeConn struct{ net.Conn }

func dialer(down map[string]bool, calls *[]string) func(context.Context, string) (net.Conn, error) {
	return func(_ context.Context, addr string) (net.Conn, error) {
		*calls = append(*calls, addr)
		if down[addr] {
			return nil, errors.New("connection refused")
		}
		return fakeConn{}, nil
	}
}

func TestDialRoundRobins(t *testing.T) {
	p := New("t", "a:1", "b:1")
	var calls []string
	got := map[string]int{}
	for i := 0; i < 4; i++ {
		_, addr, err := p.Dial(context.Background(), dialer(nil, &calls))
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		got[addr]++
	}
	if got["a:1"] != 2 || got["b:1"] != 2 {
		t.Fatalf("want 2 dials each, got %v", got)
	}
}

func TestDialFailsOverAndCoolsDown(t *testing.T) {
	p := New("t", "a:1", "b:1")
	down := map[string]bool{"a:1": true}
	for i := 0; i < 4; i++ {
		var calls []string
		_, addr, err := p.Dial(context.Background(), dialer(down, &calls))
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if addr != "b:1" {
			t.Fatalf("dial %d reached %s, want b:1", i, addr)
		}
		// After the first failure a:1 cools down, so later dials go to b:1
		// first and never touch a:1.
		if i > 0 && len(calls) != 1 {
			t.Fatalf("dial %d tried %v; a cooling endpoint should go last", i, calls)
		}
	}
}

func TestDialCoolingEndpointStillUsedWhenAloneAndRecovers(t *testing.T) {
	old := FailureCooldown
	FailureCooldown = time.Hour
	defer func() { FailureCooldown = old }()
	p := New("t", "a:1")
	down := map[string]bool{"a:1": true}
	var calls []string
	if _, _, err := p.Dial(context.Background(), dialer(down, &calls)); err == nil {
		t.Fatal("want error with the only endpoint down")
	}
	down["a:1"] = false
	if _, addr, err := p.Dial(context.Background(), dialer(down, &calls)); err != nil || addr != "a:1" {
		t.Fatalf("a cooling endpoint must still be tried when it is the only one: addr=%q err=%v", addr, err)
	}
}

func TestEmptyPool(t *testing.T) {
	p := New("t")
	var calls []string
	if _, _, err := p.Dial(context.Background(), dialer(nil, &calls)); !errors.Is(err, ErrNoEndpoints) {
		t.Fatalf("want ErrNoEndpoints, got %v", err)
	}
}

type closeConn struct {
	net.Conn
	closed *int
}

func (c closeConn) Close() error { *c.closed++; return nil }

func TestRemoveClosesConnsAndAddIsIdempotent(t *testing.T) {
	p := New("t", "a:1", "a:1", "b:1")
	if p.Len() != 2 {
		t.Fatalf("Len = %d, want 2", p.Len())
	}
	closed := 0
	dial := func(_ context.Context, addr string) (net.Conn, error) { return closeConn{closed: &closed}, nil }
	conns := map[string]net.Conn{}
	for len(conns) < 2 {
		c, addr, err := p.Dial(context.Background(), dial)
		if err != nil {
			t.Fatal(err)
		}
		conns[addr] = c
	}
	p.Remove("a:1")
	p.Remove("missing:1")
	if closed != 1 {
		t.Fatalf("closed %d conns on removal, want 1", closed)
	}
	if got := p.Addrs(); len(got) != 1 || got[0] != "b:1" {
		t.Fatalf("Addrs = %v", got)
	}
	// Closing a conn whose endpoint is gone is harmless.
	_ = conns["a:1"].Close()
}

func TestSetDownClosesConnsOnlyWhenAnotherEndpointIsUp(t *testing.T) {
	closed := 0
	dial := func(_ context.Context, addr string) (net.Conn, error) { return closeConn{closed: &closed}, nil }

	solo := New("solo", "a:1")
	if _, _, err := solo.Dial(context.Background(), dial); err != nil {
		t.Fatal(err)
	}
	solo.SetDown("a:1", true)
	if closed != 0 {
		t.Fatalf("a lone endpoint marked down must keep its conns; closed %d", closed)
	}

	p := New("t", "a:1", "b:1")
	for i := 0; i < 2; i++ {
		if _, _, err := p.Dial(context.Background(), dial); err != nil {
			t.Fatal(err)
		}
	}
	p.SetDown("a:1", true)
	if closed != 1 {
		t.Fatalf("closed %d conns, want the down endpoint's 1", closed)
	}
	for i := 0; i < 3; i++ {
		_, addr, _ := p.Dial(context.Background(), dial)
		if addr != "b:1" {
			t.Fatalf("dial %d went to %s; a down endpoint goes last", i, addr)
		}
	}
	p.SetDown("a:1", false)
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		_, addr, _ := p.Dial(context.Background(), dial)
		seen[addr] = true
	}
	if !seen["a:1"] {
		t.Fatal("an endpoint marked up again must be dialed")
	}
}

func TestTrackClosesOnRemoveSetDownAndUnknownEndpoint(t *testing.T) {
	p := New("udp", "a:1", "b:1")
	closedA := 0
	closedB := 0
	cA := p.Track("a:1", closeConn{closed: &closedA})
	cB := p.Track("b:1", closeConn{closed: &closedB})

	// SetDown closes tracked closers when another endpoint is up.
	p.SetDown("a:1", true)
	if closedA != 1 || closedB != 0 {
		t.Fatalf("after SetDown(a:1, true): closedA=%d closedB=%d, want 1, 0", closedA, closedB)
	}
	// Unregistering after SetDown is safe.
	_ = cA.Close()

	// Remove closes tracked closers even when it is the last endpoint.
	p.Remove("b:1")
	if closedB != 1 {
		t.Fatalf("after Remove(b:1): closedB=%d, want 1", closedB)
	}
	_ = cB.Close()

	// Tracking against a missing endpoint closes immediately.
	closedMissing := 0
	p.Track("missing:1", closeConn{closed: &closedMissing})
	if closedMissing != 1 {
		t.Fatalf("Track on missing endpoint: closed=%d, want 1", closedMissing)
	}
}
