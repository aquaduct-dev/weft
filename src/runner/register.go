/*
Package runner keeps weft tunnels registered with their servers.

register.go performs one registration of one tunnel: log in, POST /connect,
bring up the client's userspace WireGuard device and local proxy, and start a
health monitor. Runner (runner.go) builds the retry loop on top of it, and
Manager (manager.go) runs many tunnels from a config file.
*/
package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aquaduct-dev/weft/src/auth"
	"github.com/aquaduct-dev/weft/src/client"
	"github.com/aquaduct-dev/weft/src/proxy"
	"github.com/aquaduct-dev/weft/src/tunnel"
	"github.com/aquaduct-dev/weft/types"
	"github.com/aquaduct-dev/weft/wireguard"
	"github.com/rs/zerolog/log"
)

// Spec describes one tunnel: which server to register with and which local
// URL to expose at which remote URL.
type Spec struct {
	// Name is the tunnel name the server knows it by.
	Name string `json:"name"`
	// Server is the weft:// connection URL (weft://<secret>@host[:port]).
	Server string `json:"server"`
	// Local is the URL traffic is forwarded to on this side.
	Local string `json:"local"`
	// Remote is the public URL the server serves.
	Remote string `json:"remote"`
	// Replica lets several clients serve this route at once; every client of
	// the tunnel must set it the same way.
	Replica bool `json:"replica,omitempty"`
	// Retries is the healthcheck failure budget before re-registering.
	Retries int `json:"retries,omitempty"`

	// TLS certificate and key to present on an https remote (tests only).
	TLSCertPEM []byte `json:"-"`
	TLSKeyPEM  []byte `json:"-"`
}

// serverAddr returns host:port and the connection secret from Spec.Server.
func (s Spec) serverAddr() (string, string, error) {
	u, err := url.Parse(s.Server)
	if err != nil {
		return "", "", fmt.Errorf("invalid weft URL: %w", err)
	}
	if u.Host == "" {
		return "", "", fmt.Errorf("invalid weft URL: no host")
	}
	if u.Port() == "" {
		u.Host = u.Host + ":9092"
	}
	return u.Host, u.User.Username(), nil
}

// registration is one live registration; close tears it down.
type registration struct {
	monitor *client.HealthMonitor
	close   func(notifyServer bool)
}

// register performs one registration. onFailure is called (once, from the
// health monitor's goroutine) when the server forgets the tunnel or
// healthchecks fail past the budget.
func register(spec Spec, instanceID string, onFailure func(reason string)) (*registration, error) {
	serverIP, connectionSecret, err := spec.serverAddr()
	if err != nil {
		return nil, err
	}
	localURL, err := url.Parse(spec.Local)
	if err != nil {
		return nil, fmt.Errorf("invalid local URL: %w", err)
	}
	remoteURL, err := url.Parse(spec.Remote)
	if err != nil {
		return nil, fmt.Errorf("invalid remote URL: %w", err)
	}

	remotePort := 0
	switch strings.ToLower(remoteURL.Scheme) {
	case "http":
		remotePort = 80
	case "https", "tls":
		remotePort = 443
	}
	if remoteURL.Port() != "" {
		remotePort, err = strconv.Atoi(remoteURL.Port())
		if err != nil {
			return nil, fmt.Errorf("invalid remote port: %w", err)
		}
	}

	httpClient, err := auth.Login(serverIP, connectionSecret, spec.Name)
	if err != nil {
		return nil, fmt.Errorf("login failed: %w", err)
	}

	hostname := remoteURL.Hostname()
	if hostname == "" {
		log.Warn().Str("url", remoteURL.String()).Msg("URL missing hostname, using default")
	}

	privateKey, err := wireguard.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	connectReq := types.ConnectRequest{
		ClientPublicKey: privateKey.PublicKey().String(),
		RemotePort:      remotePort,
		Protocol:        strings.ToLower(remoteURL.Scheme),
		Hostname:        hostname,
		RemotePath:      remoteURL.Path,
		RemoteQuery:     remoteURL.RawQuery,
		RemoteFragment:  remoteURL.Fragment,
		RemoteModifiers: localURL.Fragment,
		TunnelName:      spec.Name,
		ProxiedUpstream: localURL.String(),
		Replica:         spec.Replica,
		InstanceID:      instanceID,
	}
	if len(spec.TLSCertPEM) > 0 && len(spec.TLSKeyPEM) > 0 {
		connectReq.CertificatePEM = string(spec.TLSCertPEM)
		connectReq.PrivateKeyPEM = string(spec.TLSKeyPEM)
	}
	reqBody, err := json.Marshal(connectReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal connect request: %w", err)
	}

	connectURL := fmt.Sprintf("https://%s/connect", serverIP)
	log.Debug().Str("url", connectURL).Str("tunnel", spec.Name).Bool("replica", spec.Replica).Msg("Posting connect request")
	httpReq, err := http.NewRequest(http.MethodPost, connectURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create connect request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		msg := string(bytes.TrimSpace(body))
		if msg == "" {
			return nil, fmt.Errorf("server returned empty error with status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("server error (status %d): %s", resp.StatusCode, msg)
	}
	var connectResp types.ConnectResponse
	if err := json.NewDecoder(resp.Body).Decode(&connectResp); err != nil {
		return nil, fmt.Errorf("failed to decode connect response: %w", err)
	}
	log.Info().Str("tunnel", spec.Name).Str("instance", instanceID).Str("ip", connectResp.ClientAddress).Int("port", connectResp.TunnelProxyPort).Msg("Assigned IP and proxy port")

	pm := proxy.NewProxyManager()
	device, err := tunnel.Tunnel(serverIP, localURL, hostname, &connectResp, privateKey, pm, spec.Name, spec.TLSCertPEM, spec.TLSKeyPEM)
	if err != nil {
		notifyShutdown(httpClient, serverIP, spec.Name, instanceID)
		return nil, fmt.Errorf("failed to create tunnel: %w", err)
	}

	monitor := client.NewHealthMonitor(client.HealthMonitorConfig{
		Client:     httpClient,
		HealthURL:  fmt.Sprintf("https://%s/healthcheck", serverIP),
		TunnelName: spec.Name,
		InstanceID: instanceID,
		MaxRetries: spec.Retries,
		OnFatal:    onFailure,
	})
	go monitor.Start()

	return &registration{
		monitor: monitor,
		close: func(notifyServer bool) {
			log.Info().Str("tunnel", spec.Name).Str("instance", instanceID).Bool("notify_server", notifyServer).Msg("Stopping tunnel registration")
			monitor.Stop()
			if notifyServer {
				notifyShutdown(httpClient, serverIP, spec.Name, instanceID)
			}
			pm.Close(spec.Name)
			if device != nil && device.Device != nil {
				device.Device.Close()
			}
		},
	}, nil
}

// notifyShutdown tells the server this client is leaving. For a replica it
// names the instance so the other replicas keep serving. Best effort: the
// server's janitor reaps the endpoint anyway once healthchecks stop.
func notifyShutdown(httpClient *http.Client, serverIP, tunnelName, instanceID string) {
	shutdownURL := fmt.Sprintf("https://%s/shutdown", serverIP)
	if _, _, err := net.SplitHostPort(serverIP); err != nil {
		shutdownURL = fmt.Sprintf("https://%s/shutdown", net.JoinHostPort(serverIP, "9092"))
	}
	var body io.Reader
	if instanceID != "" {
		b, _ := json.Marshal(types.ShutdownRequest{InstanceID: instanceID})
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(http.MethodPost, shutdownURL, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		log.Warn().Err(err).Str("tunnel", tunnelName).Str("url", shutdownURL).Msg("Failed to notify server of tunnel shutdown")
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		log.Warn().Int("status", resp.StatusCode).Str("tunnel", tunnelName).Msg("Server rejected tunnel shutdown notification")
		return
	}
	log.Debug().Int("status", resp.StatusCode).Str("tunnel", tunnelName).Msg("Server acknowledged tunnel shutdown")
}
