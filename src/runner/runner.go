/*
runner.go keeps one tunnel registered for as long as it runs.

When the server forgets the tunnel (healthcheck 404, e.g. after its janitor
pruned it during a stall or the server restarted) or healthchecks keep failing,
the Runner tears its WireGuard device down and registers again, backing off up
to MaxBackoff. It used to be that a 404 killed the process, so one bastion
hiccup took every client down at once and they only came back through their
supervisor's restart loop.
*/
package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// Backoff bounds for re-registration. Variables so tests can shorten them.
var (
	InitialBackoff = time.Second
	MaxBackoff     = 30 * time.Second
)

// Status is a snapshot of one Runner, for /status.
type Status struct {
	Name       string    `json:"name"`
	Instance   string    `json:"instance,omitempty"`
	Replica    bool      `json:"replica,omitempty"`
	Registered bool      `json:"registered"`
	Attempted  bool      `json:"attempted"`
	LastError  string    `json:"last_error,omitempty"`
	Since      time.Time `json:"since"`
}

// Runner keeps one tunnel registered.
type Runner struct {
	spec       Spec
	instanceID string

	// registerFn is register, replaceable in tests.
	registerFn func(Spec, string, func(string)) (*registration, error)

	mu     sync.Mutex
	status Status
	cancel context.CancelFunc
	done   chan struct{}
}

// NewInstanceID returns an ID for one replica process: the host name (the pod
// name under Kubernetes) and a random suffix, so a restarted process is a new
// replica rather than a duplicate of the old one.
func NewInstanceID() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "weft"
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return host + "-" + hex.EncodeToString(b)
}

// New returns a Runner for spec. instanceID is sent only for replica tunnels.
func New(spec Spec, instanceID string) *Runner {
	if !spec.Replica {
		instanceID = ""
	}
	return &Runner{
		spec:       spec,
		instanceID: instanceID,
		registerFn: register,
		status:     Status{Name: spec.Name, Instance: instanceID, Replica: spec.Replica, Since: time.Now()},
	}
}

// Status returns a snapshot of the runner's state.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Runner) setStatus(registered bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.Attempted = true
	if r.status.Registered != registered {
		r.status.Since = time.Now()
	}
	r.status.Registered = registered
	if err != nil {
		r.status.LastError = err.Error()
	} else if registered {
		r.status.LastError = ""
	}
}

// registerOnce performs one registration and records the outcome.
func (r *Runner) registerOnce() (*registration, <-chan string, error) {
	failed := make(chan string, 1)
	reg, err := r.registerFn(r.spec, r.instanceID, func(reason string) {
		select {
		case failed <- reason:
		default:
		}
	})
	r.setStatus(err == nil, err)
	return reg, failed, err
}

// Start keeps the tunnel registered in the background until Stop. With
// failFast the first registration happens before Start returns and its error
// is returned (nothing keeps running then), so a command line with a bad URL
// or secret fails at once; otherwise a failing first registration is retried
// like any other.
func (r *Runner) Start(failFast bool) error {
	var (
		reg    *registration
		failed <-chan string
	)
	if failFast {
		var err error
		reg, failed, err = r.registerOnce()
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	r.cancel = cancel
	r.done = make(chan struct{})
	done := r.done
	r.mu.Unlock()
	go func() {
		defer close(done)
		r.loop(ctx, reg, failed)
	}()
	return nil
}

func (r *Runner) loop(ctx context.Context, reg *registration, failed <-chan string) {
	backoff := InitialBackoff
	for {
		if reg == nil {
			var err error
			reg, failed, err = r.registerOnce()
			if err != nil {
				log.Warn().Err(err).Str("tunnel", r.spec.Name).Dur("retry_in", backoff).Msg("Tunnel registration failed; retrying")
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff *= 2; backoff > MaxBackoff {
					backoff = MaxBackoff
				}
				continue
			}
			log.Info().Str("tunnel", r.spec.Name).Str("instance", r.instanceID).Msg("Tunnel registered")
		}
		backoff = InitialBackoff

		select {
		case <-ctx.Done():
			reg.close(true)
			r.setStatus(false, nil)
			return
		case reason := <-failed:
			log.Warn().Str("tunnel", r.spec.Name).Str("reason", reason).Msg("Tunnel lost its registration; registering again")
			// The server has (or will soon have) forgotten this endpoint;
			// a shutdown would only race the new registration.
			reg.close(false)
			reg = nil
			r.setStatus(false, nil)
			select {
			case <-ctx.Done():
				return
			case <-time.After(InitialBackoff):
			}
		}
	}
}

// Stop deregisters the tunnel and waits for the runner to finish.
func (r *Runner) Stop() {
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}
