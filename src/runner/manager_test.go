/*
manager_test.go checks that a Manager follows its config file: tunnels are
started, stopped and replaced as entries are added, removed and changed; a file
that fails to parse leaves the running tunnels alone; and readiness waits for
every tunnel's first registration attempt without requiring it to succeed.
It also checks that a Runner registers again after its registration fails.
*/
package runner

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	spec    Spec
	mu      sync.Mutex
	running bool
	tried   bool
}

func (f *fakeRunner) Start(bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	return nil
}
func (f *fakeRunner) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
}
func (f *fakeRunner) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return Status{Name: f.spec.Name, Attempted: f.tried, Registered: f.tried}
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestManagerFollowsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnels.json")
	m := NewManager(path, "pod-1", time.Hour)
	var made []*fakeRunner
	m.newRunner = func(s Spec, id string) runnerHandle {
		if id != "pod-1" {
			t.Errorf("instance id = %q", id)
		}
		r := &fakeRunner{spec: s}
		made = append(made, r)
		return r
	}

	if ok, _ := m.Ready(); ok {
		t.Fatal("ready before any config was read")
	}
	writeConfig(t, path, `{"tunnels":[
		{"name":"a","server":"weft://s@1.2.3.4","local":"http://a:80","remote":"https://a.example","replica":true},
		{"name":"b","server":"weft://s@1.2.3.4","local":"http://b:80","remote":"https://b.example","replica":true}]}`)
	m.Reload()
	if len(made) != 2 || !made[0].running || !made[1].running {
		t.Fatalf("want 2 running tunnels, got %+v", made)
	}
	if ok, why := m.Ready(); ok {
		t.Fatal("ready before tunnels tried to register")
	} else if why == "" {
		t.Fatal("not-ready reason is empty")
	}
	for _, r := range made {
		r.tried = true
	}
	if ok, why := m.Ready(); !ok {
		t.Fatalf("not ready: %s", why)
	}

	// Unchanged file: nothing restarts.
	m.Reload()
	if len(made) != 2 {
		t.Fatalf("an unchanged config restarted tunnels: %d runners", len(made))
	}

	// Change b, drop a, add c.
	writeConfig(t, path, `{"tunnels":[
		{"name":"b","server":"weft://s@1.2.3.4","local":"http://b:8080","remote":"https://b.example","replica":true},
		{"name":"c","server":"weft://s@1.2.3.4","local":"http://c:80","remote":"https://c.example","replica":true}]}`)
	m.Reload()
	if made[0].running || made[1].running {
		t.Fatal("removed and changed tunnels must stop")
	}
	if len(made) != 4 || !made[2].running || !made[3].running {
		t.Fatalf("want 2 new running tunnels, got %d runners", len(made))
	}

	// A broken file keeps what runs and is reported.
	writeConfig(t, path, `{"tunnels":[{"name":"x"}]}`)
	m.Reload()
	if !made[2].running || !made[3].running || len(made) != 4 {
		t.Fatal("a bad config must leave running tunnels alone")
	}
	if st := m.Status(); st.ConfigError == "" || len(st.Tunnels) != 2 {
		t.Fatalf("status = %+v", st)
	}
}

func TestParseConfigRejectsDuplicates(t *testing.T) {
	_, err := ParseConfig([]byte(`{"tunnels":[
		{"name":"a","server":"weft://s@h","local":"http://a","remote":"https://a"},
		{"name":"a","server":"weft://s@h","local":"http://b","remote":"https://b"}]}`))
	if err == nil {
		t.Fatal("want an error for a tunnel listed twice")
	}
}

func TestRunnerReRegistersAfterFailure(t *testing.T) {
	oldI, oldM := InitialBackoff, MaxBackoff
	InitialBackoff, MaxBackoff = 10*time.Millisecond, 20*time.Millisecond
	defer func() { InitialBackoff, MaxBackoff = oldI, oldM }()

	var mu sync.Mutex
	calls := 0
	var fail func(string)
	r := New(Spec{Name: "t", Replica: true}, "pod-1")
	r.registerFn = func(s Spec, id string, onFailure func(string)) (*registration, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if id != "pod-1" {
			t.Errorf("instance = %q", id)
		}
		if calls == 2 {
			return nil, errors.New("server busy")
		}
		fail = onFailure
		return &registration{close: func(bool) {}}, nil
	}
	if err := r.Start(true); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()

	mu.Lock()
	f := fail
	mu.Unlock()
	f("server returned 404")

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 3 && r.Status().Registered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("runner did not register again: %d calls, status %+v", n, r.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNonReplicaRunnerSendsNoInstance(t *testing.T) {
	r := New(Spec{Name: "t"}, "pod-1")
	if r.instanceID != "" {
		t.Fatalf("instance = %q, want empty without --replica", r.instanceID)
	}
}
