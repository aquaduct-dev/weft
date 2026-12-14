/*
server_replica_test.go

Integration tests for tunnels served by several --replica clients: an
in-process server, real WireGuard netstack clients, and HTTP backends that say
which replica answered. They check that the first client fixes the replica flag
and route for a name, that traffic reaches every replica, that a replica going
away (shutdown, death, janitor) leaves the route served by the rest, that a
replica can re-register under its own instance, and that a backend dial failure
no longer evicts a tunnel.
*/
package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/aquaduct-dev/weft/src/auth"
	"github.com/aquaduct-dev/weft/src/proxy"
	"github.com/aquaduct-dev/weft/src/proxy/pool"
	"github.com/aquaduct-dev/weft/src/runner"
	"github.com/aquaduct-dev/weft/src/server"
	"github.com/aquaduct-dev/weft/src/tunnel"
	"github.com/aquaduct-dev/weft/types"
	"github.com/aquaduct-dev/weft/wireguard"
)

// replicaUpstream is the proxied_upstream every replica in these tests
// declares; each replica's tunnel actually forwards to its own backend so
// responses show which replica served them.
const replicaUpstream = "http://backend.svc:80"

var _ = Describe("Tunnels served by replicas", func() {
	const name = "replicated"

	var (
		srv         *server.Server
		controlPort int
		remotePort  int
		token       string
		backends    map[string]int // replica label -> backend port
		closers     []func()
	)

	connect := func(req types.ConnectRequest) (int, types.ConnectResponse, string) {
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, encodeRequest(req, token))
		var resp types.ConnectResponse
		if w.Code == http.StatusOK {
			Expect(json.Unmarshal(w.Body.Bytes(), &resp)).To(Succeed())
		}
		return w.Code, resp, w.Body.String()
	}

	replicaReq := func(key wgtypes.Key, instance string) types.ConnectRequest {
		return types.ConnectRequest{
			ClientPublicKey: key.PublicKey().String(),
			RemotePort:      remotePort,
			Protocol:        "http",
			Hostname:        "replica.test",
			TunnelName:      name,
			ProxiedUpstream: replicaUpstream,
			Replica:         true,
			InstanceID:      instance,
		}
	}

	// startReplica registers a replica and brings up its client side,
	// forwarding to the backend labelled label. It returns a func that kills
	// the client without telling the server.
	startReplica := func(instance, label string) func() {
		key, err := wireguard.GeneratePrivateKey()
		Expect(err).NotTo(HaveOccurred())
		code, resp, body := connect(replicaReq(key, instance))
		Expect(code).To(Equal(http.StatusOK), body)
		dev, err := tunnel.Tunnel("127.0.0.1", &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", backends[label])}, "replica.test", &resp, key, proxy.NewProxyManager(), name, nil, nil)
		Expect(err).NotTo(HaveOccurred())
		var once bool
		kill := func() {
			if !once {
				once = true
				dev.Device.Close()
			}
		}
		closers = append(closers, kill)
		return kill
	}

	// get fetches the public route and returns the replica label that answered.
	get := func() (string, error) {
		transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", remotePort))
		}, DisableKeepAlives: true}
		c := http.Client{Transport: transport, Timeout: 10 * time.Second}
		resp, err := c.Get(fmt.Sprintf("http://replica.test:%d/", remotePort))
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("status %d: %s", resp.StatusCode, b)
		}
		return string(b), nil
	}

	list := func() map[string]struct {
		Replica   bool `json:"replica"`
		Endpoints int  `json:"endpoints"`
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/list", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		srv.Handler.ServeHTTP(w, r)
		Expect(w.Code).To(Equal(http.StatusOK))
		out := map[string]struct {
			Replica   bool `json:"replica"`
			Endpoints int  `json:"endpoints"`
		}{}
		Expect(json.Unmarshal(w.Body.Bytes(), &out)).To(Succeed())
		return out
	}

	healthcheck := func(instance string) int {
		b, _ := json.Marshal(types.HealthcheckRequest{InstanceID: instance})
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/healthcheck", strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+token)
		srv.Handler.ServeHTTP(w, r)
		return w.Code
	}

	shutdown := func(instance string) {
		b, _ := json.Marshal(types.ShutdownRequest{InstanceID: instance})
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/shutdown", strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+token)
		srv.Handler.ServeHTTP(w, r)
		Expect(w.Code).To(Equal(http.StatusOK))
	}

	BeforeEach(func() {
		closers = nil
		backends = map[string]int{}
		for _, label := range []string{"a", "b"} {
			ln, port := openPort()
			backends[label] = port
			label := label
			hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(label))
			})}
			go func() { _ = hs.Serve(ln) }()
			closers = append(closers, func() { _ = hs.Close() })
		}
		var ln net.Listener
		ln, remotePort = openPort()
		ln.Close()
		ln, controlPort = openPort()
		ln.Close()
		srv = server.NewServer(controlPort, "127.0.0.1", "", "", "")
		go srv.ListenAndServeTLS("", "")
		Eventually(func() error {
			var e error
			token, _, e = auth.GetToken(fmt.Sprintf("127.0.0.1:%d", controlPort), srv.ConnectionSecret, name)
			return e
		}).Should(Succeed())
	})

	AfterEach(func() {
		for _, c := range closers {
			c()
		}
		_ = srv.Close()
	})

	It("spreads traffic across replicas and keeps serving when one goes away", func() {
		startReplica("pod-a", "a")
		startReplica("pod-b", "b")
		Expect(list()[name].Endpoints).To(Equal(2))
		Expect(list()[name].Replica).To(BeTrue())

		By("reaching both replicas")
		// Sequential requests reuse one kept-alive upstream connection, so
		// send a burst in parallel: each new connection goes round-robin.
		seen := map[string]bool{}
		Eventually(func() map[string]bool {
			var mu sync.Mutex
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if who, err := get(); err == nil {
						mu.Lock()
						seen[who] = true
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			return seen
		}, 20*time.Second, 50*time.Millisecond).Should(HaveLen(2))

		By("shutting one replica down: the other keeps serving")
		shutdown("pod-a")
		Expect(list()[name].Endpoints).To(Equal(1))
		for i := 0; i < 5; i++ {
			Expect(get()).To(Equal("b"))
		}
		Expect(healthcheck("pod-a")).To(Equal(http.StatusNotFound))
		Expect(healthcheck("pod-b")).To(Equal(http.StatusOK))

		By("shutting the last replica down: the route goes away")
		shutdown("pod-b")
		Expect(list()).NotTo(HaveKey(name))
	})

	It("fails over when a replica dies without telling the server", func() {
		old := pool.AttemptTimeout
		pool.AttemptTimeout = 500 * time.Millisecond
		defer func() { pool.AttemptTimeout = old }()

		killA := startReplica("pod-a", "a")
		startReplica("pod-b", "b")
		Eventually(get, 20*time.Second).Should(Or(Equal("a"), Equal("b")))

		killA()
		// Within PeerSilence the server notices pod-a's keepalives stopped,
		// marks it down and closes its kept-alive connections.
		time.Sleep(server.PeerSilence + 2*time.Second)
		for i := 0; i < 6; i++ {
			who, err := get()
			Expect(err).NotTo(HaveOccurred(), "request %d must fail over to the live replica", i)
			Expect(who).To(Equal("b"))
		}
		// A dial failure never evicts: the dead replica stays registered
		// until the janitor sees its healthchecks stop.
		Expect(list()[name].Endpoints).To(Equal(2))
	})

	It("lets a replica re-register under its own instance", func() {
		startReplica("pod-a", "a")
		startReplica("pod-b", "b")
		startReplica("pod-a", "a")
		Expect(list()[name].Endpoints).To(Equal(2))
		Eventually(get, 20*time.Second).Should(Or(Equal("a"), Equal("b")))
	})

	It("lets the first client fix the replica flag and route", func() {
		key, _ := wireguard.GeneratePrivateKey()
		startReplica("pod-a", "a")

		plain := replicaReq(key, "")
		plain.Replica = false
		code, _, body := connect(plain)
		Expect(code).To(Equal(http.StatusConflict), body)
		Expect(body).To(ContainSubstring("--replica"))

		other := replicaReq(key, "pod-c")
		other.ProxiedUpstream = "http://elsewhere:80"
		code, _, body = connect(other)
		Expect(code).To(Equal(http.StatusConflict), body)

		other = replicaReq(key, "pod-c")
		other.RemotePath = "/api"
		code, _, _ = connect(other)
		Expect(code).To(Equal(http.StatusConflict))

		code, _, _ = connect(replicaReq(key, ""))
		Expect(code).To(Equal(http.StatusBadRequest))
		Expect(list()[name].Endpoints).To(Equal(1))
	})

	It("refuses replicas on a tunnel registered without --replica, and keeps the old one-client rule", func() {
		key, _ := wireguard.GeneratePrivateKey()
		plain := replicaReq(key, "")
		plain.Replica = false
		code, _, body := connect(plain)
		Expect(code).To(Equal(http.StatusOK), body)

		key2, _ := wireguard.GeneratePrivateKey()
		code, _, body = connect(replicaReq(key2, "pod-a"))
		Expect(code).To(Equal(http.StatusConflict), body)

		second := replicaReq(key2, "")
		second.Replica = false
		code, _, _ = connect(second)
		Expect(code).To(Equal(http.StatusConflict))
		Expect(healthcheck("")).To(Equal(http.StatusOK))
	})

	It("does not evict a tunnel whose backend refuses connections", func() {
		key, _ := wireguard.GeneratePrivateKey()
		req := replicaReq(key, "")
		req.Replica = false
		code, _, body := connect(req)
		Expect(code).To(Equal(http.StatusOK), body)
		// No client device: every dial to the endpoint fails.
		for i := 0; i < 5; i++ {
			_, err := get()
			Expect(err).To(HaveOccurred())
		}
		Expect(healthcheck("")).To(Equal(http.StatusOK))
		Expect(list()).To(HaveKey(name))
	})

	It("re-registers a runner's tunnel after the server forgets it", func() {
		old := runner.InitialBackoff
		runner.InitialBackoff = 100 * time.Millisecond
		defer func() { runner.InitialBackoff = old }()

		r := runner.New(runner.Spec{
			Name:    name,
			Server:  fmt.Sprintf("weft://%s@127.0.0.1:%d", srv.ConnectionSecret, controlPort),
			Local:   fmt.Sprintf("http://127.0.0.1:%d", backends["a"]),
			Remote:  fmt.Sprintf("http://replica.test:%d", remotePort),
			Replica: true,
		}, "runner-1")
		Expect(r.Start(true)).To(Succeed())
		defer r.Stop()
		Eventually(get, 20*time.Second).Should(Equal("a"))

		srv.RemoveTunnel(name)
		Expect(list()).NotTo(HaveKey(name))
		// The runner's next healthcheck gets 404 and it registers again.
		Eventually(func() error {
			who, err := get()
			if err != nil {
				return err
			}
			if who != "a" {
				return errors.New("unexpected replica " + who)
			}
			return nil
		}, 30*time.Second, 200*time.Millisecond).Should(Succeed())
		Expect(r.Status().Registered).To(BeTrue())
	})
})
