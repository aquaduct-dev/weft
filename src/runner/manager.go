/*
manager.go runs every tunnel listed in a config file and follows the file as
it changes, so one process (or one Kubernetes pod) can carry many tunnels and
pick up added, removed or changed tunnels without restarting.

The file is JSON (YAML's JSON subset works too):

	{"tunnels": [
	  {"name": "web", "server": "weft://secret@203.0.113.1:9092",
	   "local": "http://web.default.svc:80", "remote": "https://example.com",
	   "replica": true}
	]}

The file is polled, not watched: Kubernetes updates mounted Secrets and
ConfigMaps by swapping a symlink, which file-watch APIs report unreliably.
A file that cannot be read or parsed leaves the running tunnels alone.
*/
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// Config is the parsed config file.
type Config struct {
	Tunnels []Spec `json:"tunnels"`
}

// ParseConfig parses and validates a config file's contents.
func ParseConfig(b []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("parse tunnel config: %w", err)
	}
	seen := make(map[string]bool)
	for i, t := range c.Tunnels {
		if t.Name == "" || t.Server == "" || t.Local == "" || t.Remote == "" {
			return Config{}, fmt.Errorf("tunnel %d (%q): name, server, local and remote are required", i, t.Name)
		}
		if _, _, err := t.serverAddr(); err != nil {
			return Config{}, fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		key := t.Name + "\x00" + t.Server
		if seen[key] {
			return Config{}, fmt.Errorf("tunnel %q is listed twice for the same server", t.Name)
		}
		seen[key] = true
	}
	return c, nil
}

// specID identifies a spec by all of its fields, so any change to a tunnel
// replaces its runner.
func specID(s Spec) string {
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Manager runs one Runner per tunnel in the config.
type Manager struct {
	path       string
	instanceID string
	interval   time.Duration

	// newRunner is New, replaceable in tests.
	newRunner func(Spec, string) runnerHandle

	mu       sync.Mutex
	runners  map[string]runnerHandle
	loaded   bool
	lastHash string
	lastErr  string
}

// runnerHandle is the part of Runner the Manager uses.
type runnerHandle interface {
	Start(failFast bool) error
	Stop()
	Status() Status
}

// NewManager returns a Manager for the config file at path. All replica
// tunnels in this process share instanceID.
func NewManager(path, instanceID string, interval time.Duration) *Manager {
	return &Manager{
		path:       path,
		instanceID: instanceID,
		interval:   interval,
		newRunner:  func(s Spec, id string) runnerHandle { return New(s, id) },
		runners:    make(map[string]runnerHandle),
	}
}

// Run applies the config file now and on every interval until ctx ends, then
// stops every tunnel.
func (m *Manager) Run(ctx context.Context) {
	m.Reload()
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.stopAll()
			return
		case <-t.C:
			m.Reload()
		}
	}
}

// Reload reads the config file and starts, stops or replaces runners to match.
func (m *Manager) Reload() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		m.recordErr(fmt.Errorf("read tunnel config: %w", err))
		return
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	m.mu.Lock()
	unchanged := m.loaded && hash == m.lastHash
	m.mu.Unlock()
	if unchanged {
		return
	}
	cfg, err := ParseConfig(b)
	if err != nil {
		m.recordErr(err)
		return
	}
	m.Apply(cfg)
	m.mu.Lock()
	m.lastHash = hash
	m.lastErr = ""
	m.mu.Unlock()
}

func (m *Manager) recordErr(err error) {
	log.Error().Err(err).Str("path", m.path).Msg("Tunnel config not applied; keeping the running tunnels")
	m.mu.Lock()
	m.lastErr = err.Error()
	m.mu.Unlock()
}

// Apply makes the running tunnels match cfg. New tunnels start before removed
// ones stop, so a renamed route is never left without a tunnel.
func (m *Manager) Apply(cfg Config) {
	want := make(map[string]Spec, len(cfg.Tunnels))
	for _, s := range cfg.Tunnels {
		want[specID(s)] = s
	}

	m.mu.Lock()
	var toStop []runnerHandle
	added := 0
	for id, s := range want {
		if _, ok := m.runners[id]; ok {
			continue
		}
		r := m.newRunner(s, m.instanceID)
		_ = r.Start(false)
		m.runners[id] = r
		added++
		log.Info().Str("tunnel", s.Name).Bool("replica", s.Replica).Msg("Tunnel added from config")
	}
	for id, r := range m.runners {
		if _, ok := want[id]; !ok {
			toStop = append(toStop, r)
			delete(m.runners, id)
		}
	}
	m.loaded = true
	total := len(m.runners)
	m.mu.Unlock()

	for _, r := range toStop {
		log.Info().Str("tunnel", r.Status().Name).Msg("Tunnel removed from config")
		r.Stop()
	}
	log.Info().Int("tunnels", total).Int("added", added).Int("removed", len(toStop)).Msg("Tunnel config applied")
}

func (m *Manager) stopAll() {
	m.mu.Lock()
	runners := make([]runnerHandle, 0, len(m.runners))
	for id, r := range m.runners {
		runners = append(runners, r)
		delete(m.runners, id)
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, r := range runners {
		wg.Add(1)
		go func(r runnerHandle) {
			defer wg.Done()
			r.Stop()
		}(r)
	}
	wg.Wait()
}

// ManagerStatus is the body of /status.
type ManagerStatus struct {
	Loaded      bool     `json:"loaded"`
	ConfigError string   `json:"config_error,omitempty"`
	Instance    string   `json:"instance"`
	Tunnels     []Status `json:"tunnels"`
}

// Status returns every tunnel's state, sorted by name.
func (m *Manager) Status() ManagerStatus {
	m.mu.Lock()
	st := ManagerStatus{Loaded: m.loaded, ConfigError: m.lastErr, Instance: m.instanceID}
	runners := make([]runnerHandle, 0, len(m.runners))
	for _, r := range m.runners {
		runners = append(runners, r)
	}
	m.mu.Unlock()
	for _, r := range runners {
		st.Tunnels = append(st.Tunnels, r.Status())
	}
	sort.Slice(st.Tunnels, func(i, j int) bool { return st.Tunnels[i].Name < st.Tunnels[j].Name })
	return st
}

// Ready reports whether the config has been loaded and every tunnel has
// finished its first registration attempt. A tunnel that fails to register
// does not hold readiness back for ever: one broken route must not stall a
// rolling update of every other route in the process.
func (m *Manager) Ready() (bool, string) {
	st := m.Status()
	if !st.Loaded {
		if st.ConfigError != "" {
			return false, st.ConfigError
		}
		return false, "config not loaded yet"
	}
	for _, t := range st.Tunnels {
		if !t.Attempted {
			return false, fmt.Sprintf("tunnel %s has not tried to register yet", t.Name)
		}
	}
	return true, ""
}
