/*
liveness.go watches each tunnel client's WireGuard traffic so the server stops
routing to a replica as soon as it goes silent.

Clients send a WireGuard keepalive every second. Once a peer's received-byte
counter has not moved for PeerSilence, its endpoint is marked down in the
tunnel's pool: new connections go to the other replicas and, when another
replica is up, the silent one's connections are closed so their requests are
retried there rather than hanging. When traffic resumes the endpoint is marked
up. Removing endpoints stays the janitor's job (healthchecks); this only steers
traffic in the seconds before that.
*/
package server

import (
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PeerSilence is how long a peer may send nothing before its endpoint is
// treated as down. Clients send a keepalive every second.
var PeerSilence = 4 * time.Second

// livenessWatcher tracks when each peer was last heard from.
type livenessWatcher struct {
	interval time.Duration
	stopCh   chan struct{}
	wg       sync.WaitGroup

	lastRx   map[wgtypes.Key]int64
	lastSeen map[wgtypes.Key]time.Time
	down     map[string]bool // endpoint key -> marked down
}

func (s *Server) startLivenessWatcher(interval time.Duration) *livenessWatcher {
	w := &livenessWatcher{
		interval: interval,
		stopCh:   make(chan struct{}),
		lastRx:   make(map[wgtypes.Key]int64),
		lastSeen: make(map[wgtypes.Key]time.Time),
		down:     make(map[string]bool),
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-w.stopCh:
				return
			case <-t.C:
				if s.isShuttingDown() {
					return
				}
				s.checkLiveness(w, time.Now())
			}
		}
	}()
	return w
}

// checkLiveness runs one pass: refresh each peer's last-heard time and mark
// endpoints down or up.
func (s *Server) checkLiveness(w *livenessWatcher, now time.Time) {
	rx, err := s.Dataplane.PeerRxBytes()
	if err != nil {
		log.Debug().Err(err).Msg("liveness: cannot read peer counters")
		return
	}

	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	peers := s.Store.GetAllPeers()
	live := make(map[wgtypes.Key]bool, len(peers))
	for key, p := range peers {
		live[p.PublicKey] = true
		n, ok := rx[p.PublicKey]
		if !ok {
			continue
		}
		if prev, seen := w.lastRx[p.PublicKey]; !seen || n != prev {
			w.lastRx[p.PublicKey] = n
			w.lastSeen[p.PublicKey] = now
		}
		if p.TunnelProxyPort == 0 {
			continue
		}
		silent := now.Sub(w.lastSeen[p.PublicKey]) > PeerSilence
		if silent != w.down[key] {
			w.down[key] = silent
			log.Info().Str("tunnel", tunnelOf(key, p)).Str("instance", p.InstanceID).Bool("silent", silent).Msg("liveness: endpoint changed")
			s.Dataplane.SetBackendDown(tunnelOf(key, p), endpointAddr(p), silent)
		}
	}
	for k := range w.lastRx {
		if !live[k] {
			delete(w.lastRx, k)
			delete(w.lastSeen, k)
		}
	}
	for key := range w.down {
		if _, ok := peers[key]; !ok {
			delete(w.down, key)
		}
	}
}
