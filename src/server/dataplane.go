package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/aquaduct-dev/weft/src/internal/constants"
	proxy "github.com/aquaduct-dev/weft/src/proxy"
	"github.com/aquaduct-dev/weft/types"
	"github.com/aquaduct-dev/weft/wireguard"
	"github.com/rs/zerolog/log"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type TunnelDataplane struct {
	mu           sync.Mutex
	device       *wireguard.UserspaceDevice
	privateKey   wgtypes.Key
	wgListenPort int
	proxyManager *proxy.ProxyManager
	bindIP       string
	isClosing    func() bool
}

func NewTunnelDataplane(wgPort int, bindIP string, cleanup func(string), isClosing func() bool) (*TunnelDataplane, error) {
	device, privateKey, actualPort, err := CreateDevice(wgPort, bindIP)
	if err != nil {
		return nil, err
	}

	pm := proxy.NewProxyManager()
	if bindIP != "" {
		pm.SetBindIP(bindIP)
	}
	pm.Cleanup = cleanup
	pm.VHostProxyManager.Cleanup = cleanup

	return &TunnelDataplane{
		device:       device,
		privateKey:   privateKey,
		wgListenPort: actualPort,
		proxyManager: pm,
		bindIP:       bindIP,
		isClosing:    isClosing,
	}, nil
}

func (d *TunnelDataplane) GetWgListenPort() int {
	return d.wgListenPort
}

func (d *TunnelDataplane) GetDevice() *wireguard.UserspaceDevice {
	return d.device
}

func (d *TunnelDataplane) GetPrivateKey() wgtypes.Key {
	return d.privateKey
}

func (d *TunnelDataplane) UpdateWireGuardConfig(peers map[string]Peer) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.device == nil || d.device.Device == nil {
		return fmt.Errorf("device closed")
	}

	if d.isClosing() {
		return fmt.Errorf("server shutting down")
	}

	// Reconcile the device's peers incrementally rather than with a full
	// ReplacePeers rebuild. ReplacePeers runs RemoveAllPeers() and re-adds the
	// survivors from config that carries no endpoint — which discards the
	// endpoints WireGuard learned by roaming from each client's keepalives. The
	// effect is that adding or removing one tunnel wipes the return path of
	// *every other* tunnel on this device, forcing them all to re-learn and
	// breaking any that take traffic in the meantime. Instead we add only new
	// peers and remove only departed ones, leaving live peers — and their
	// learned endpoints — untouched.
	current, err := d.device.Device.IpcGet()
	if err != nil {
		return fmt.Errorf("read current wireguard config: %w", err)
	}

	currentKeys := make(map[string]struct{})
	for _, line := range strings.Split(current, "\n") {
		if portStr, ok := strings.CutPrefix(line, "listen_port="); ok {
			if p, parseErr := strconv.Atoi(strings.TrimSpace(portStr)); parseErr == nil && p != 0 {
				d.wgListenPort = p
			}
			continue
		}
		if key, ok := strings.CutPrefix(line, "public_key="); ok {
			currentKeys[strings.TrimSpace(key)] = struct{}{}
		}
	}

	var cfg wgtypes.Config // no ReplacePeers: incremental add/remove only.

	desiredKeys := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		hexKey := hex.EncodeToString(p.PublicKey[:])
		desiredKeys[hexKey] = struct{}{}
		if _, present := currentKeys[hexKey]; present {
			continue // already configured; leave its learned endpoint intact.
		}
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{
			PublicKey:  p.PublicKey,
			AllowedIPs: []net.IPNet{{IP: net.IP(p.IP.AsSlice()), Mask: net.CIDRMask(32, 32)}, {IP: net.IP(constants.DefaultServerIP.AsSlice()), Mask: net.CIDRMask(32, 32)}},
		})
	}

	for hexKey := range currentKeys {
		if _, want := desiredKeys[hexKey]; want {
			continue
		}
		raw, decErr := hex.DecodeString(hexKey)
		if decErr != nil || len(raw) != len(wgtypes.Key{}) {
			log.Warn().Str("public_key", hexKey).Msg("UpdateWireGuardConfig: skipping unparseable peer key during removal")
			continue
		}
		var pk wgtypes.Key
		copy(pk[:], raw)
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: pk, Remove: true})
	}

	if len(cfg.Peers) == 0 {
		return nil // device already in sync with the desired peer set.
	}

	newConfig, err := wireguard.ConfigToString(cfg)
	if err != nil {
		return err
	}

	if err := d.device.Device.IpcSet(newConfig); err != nil {
		return fmt.Errorf("apply wireguard config: %w", err)
	}

	return nil
}

// randomTunnelProxyPort picks the port a client listens on inside its
// WireGuard netstack (10000-19999).
func randomTunnelProxyPort() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return 0, err
	}
	return int(n.Uint64()) + 10000, nil
}

// AddBackend adds a replica endpoint to the tunnel's running proxy.
func (d *TunnelDataplane) AddBackend(name string, peerIP netip.Addr) (int, error) {
	pl := d.proxyManager.Pool(name)
	if pl == nil {
		return 0, fmt.Errorf("tunnel %s has no running proxy", name)
	}
	port, err := randomTunnelProxyPort()
	if err != nil {
		return 0, err
	}
	pl.Add(net.JoinHostPort(peerIP.String(), strconv.Itoa(port)))
	return port, nil
}

// RemoveBackend drops one endpoint from the tunnel's proxy.
func (d *TunnelDataplane) RemoveBackend(name string, addr string) {
	if pl := d.proxyManager.Pool(name); pl != nil {
		pl.Remove(addr)
	}
}

// SetBackendDown marks one endpoint of a tunnel's proxy down or up.
func (d *TunnelDataplane) SetBackendDown(name string, addr string, down bool) {
	if pl := d.proxyManager.Pool(name); pl != nil {
		pl.SetDown(addr, down)
	}
}

// PeerRxBytes reads every peer's received-byte counter from the device.
func (d *TunnelDataplane) PeerRxBytes() (map[wgtypes.Key]int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.device == nil || d.device.Device == nil {
		return nil, fmt.Errorf("device closed")
	}
	cfg, err := d.device.Device.IpcGet()
	if err != nil {
		return nil, err
	}
	out := make(map[wgtypes.Key]int64)
	var cur *wgtypes.Key
	for _, line := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "public_key="); ok {
			raw, err := hex.DecodeString(strings.TrimSpace(v))
			if err != nil || len(raw) != len(wgtypes.Key{}) {
				cur = nil
				continue
			}
			var k wgtypes.Key
			copy(k[:], raw)
			cur = &k
			out[k] = 0
			continue
		}
		if v, ok := strings.CutPrefix(line, "rx_bytes="); ok && cur != nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			out[*cur] = n
		}
	}
	return out, nil
}

func (d *TunnelDataplane) StartProxy(req *types.ConnectRequest, peerIP netip.Addr) (int, error) {
	tunnelProxyPort, err := randomTunnelProxyPort()
	if err != nil {
		return 0, err
	}

	var tunnelSource url.URL
	if strings.Contains(req.RemoteModifiers, "redirect") {
		u, err := url.Parse(req.ProxiedUpstream)
		if err == nil {
			tunnelSource = *u
		} else {
			tunnelSource = url.URL{
				Host:   fmt.Sprintf("%s:%d", peerIP.String(), tunnelProxyPort),
				Scheme: "http",
			}
		}
	} else {
		tunnelSource = url.URL{
			Host:   fmt.Sprintf("%s:%d", peerIP.String(), tunnelProxyPort),
			Scheme: "http",
		}
	}
	tunnelSource.Fragment = req.RemoteModifiers

	tunnelEnd := url.URL{
		Host:     fmt.Sprintf("%s:%d", req.Hostname, req.RemotePort),
		Scheme:   "http",
		Path:     req.RemotePath,
		RawQuery: req.RemoteQuery,
		Fragment: req.RemoteFragment,
	}

	switch req.Protocol {
	case "tcp":
		tunnelSource.Scheme = "tcp"
		tunnelEnd.Scheme = "tcp"
	case "udp":
		tunnelSource.Scheme = "udp"
		tunnelEnd.Scheme = "udp"
	case "http":
		tunnelSource.Scheme = "http"
		tunnelEnd.Scheme = "http"
	case "https":
		tunnelSource.Scheme = "http"
		tunnelEnd.Scheme = "https"
	case "tls":
		tunnelSource.Scheme = "tcp"
		tunnelEnd.Scheme = "tls"
	default:
		return 0, fmt.Errorf("unknown protocol: %s", req.Protocol)
	}

	var certBytes, keyBytes []byte
	if req.Protocol == "https" {
		if req.CertificatePEM != "" || req.PrivateKeyPEM != "" {
			if req.CertificatePEM == "" || req.PrivateKeyPEM == "" {
				return 0, fmt.Errorf("missing certificate or private key for https protocol")
			}
			certBytes = []byte(req.CertificatePEM)
			keyBytes = []byte(req.PrivateKeyPEM)
		}
	}

	_, err = d.proxyManager.StartProxy(&tunnelSource, &tunnelEnd, req.TunnelName, d.device, certBytes, keyBytes, d.bindIP)
	return tunnelProxyPort, err
}

func (d *TunnelDataplane) CloseProxy(name string) {
	d.proxyManager.Close(name)
}

func (d *TunnelDataplane) GetProxyCounters() map[string]ProxyCounters {
	proxies := d.proxyManager.GetProxyCounters()
	res := make(map[string]ProxyCounters, len(proxies))
	for k, v := range proxies {
		res[k] = ProxyCounters{
			Tx:         v.Tx,
			Rx:         v.Rx,
			InstanceId: v.InstanceId,
		}
	}
	return res
}

func (d *TunnelDataplane) SetACMEEmail(email string) {
	d.proxyManager.VHostProxyManager.SetACMEEmail(email)
}

// StartChallengeListener keeps the ACME challenge port open for the life of
// the server, so sibling bastions sharing a hostname can always reach it.
func (d *TunnelDataplane) StartChallengeListener() error {
	return d.proxyManager.VHostProxyManager.StartChallengeListener(d.bindIP)
}

func (d *TunnelDataplane) SetCertsCachePath(path string) {
	d.proxyManager.VHostProxyManager.SetCertsCachePath(path)
}

// ListCertificates returns a summary of the TLS certificates the bastion has
// cached, for the /certificates endpoint.
func (d *TunnelDataplane) ListCertificates() ([]types.CertInfo, error) {
	return d.proxyManager.VHostProxyManager.ListCertificates()
}

// ListACMEFailures returns the per-host last error from background ACME
// issuance (empty when every host's latest attempt succeeded).
func (d *TunnelDataplane) ListACMEFailures() []types.ACMEFailure {
	return d.proxyManager.VHostProxyManager.ACMEFailures()
}
