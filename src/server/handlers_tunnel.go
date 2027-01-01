/*
handlers_tunnel.go implements tunnel registration (/connect) and removal
(/shutdown, janitor and dataplane cleanup).

A tunnel is a route (hostname/port/path on this server) plus one or more
endpoints: WireGuard peers that serve it. A client started without --replica
owns its tunnel alone, exactly as before replicas existed. A client started
with --replica sends replica=true and an instance_id; the first client to
register a name fixes whether it is a replica route, and every later client for
the name must send the same flag and the same route, or it is refused with 409.
Each replica gets its own peer, address and proxy port; the tunnel's single
proxy spreads connections across them (see proxy/pool). Removing one replica
leaves the route serving from the rest; the proxy, and with it the usage
counter that billing reads, lives until the last endpoint goes.
*/
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"

	"github.com/aquaduct-dev/weft/src/proxy"
	"github.com/aquaduct-dev/weft/types"
	"github.com/rs/zerolog/log"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Errors returned by Serve. The handler maps ErrReplicaMismatch to 409 and
// ErrInvalidRequest to 400.
var (
	ErrReplicaMismatch = errors.New("replica mismatch")
	ErrInvalidRequest  = errors.New("invalid request")
)

// endpointKey is the store key of one endpoint of a tunnel.
func endpointKey(tunnelName, instanceID string) string {
	if instanceID == "" {
		return tunnelName
	}
	return tunnelName + "@" + instanceID
}

// specFingerprint hashes everything that defines a route, so two replicas can
// be checked to serve the same thing.
func specFingerprint(req *types.ConnectRequest) string {
	b, _ := json.Marshal([]any{
		req.Protocol, req.Hostname, req.RemotePort, req.RemotePath, req.RemoteQuery,
		req.RemoteFragment, req.RemoteModifiers, req.ProxiedUpstream,
		req.CertificatePEM, req.PrivateKeyPEM,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// endpointAddr is the "ip:port" the tunnel's proxy dials for an endpoint.
func endpointAddr(p Peer) string {
	return net.JoinHostPort(p.IP.String(), strconv.Itoa(p.TunnelProxyPort))
}

// tunnelOf returns the tunnel an endpoint serves. Peers stored without a
// TunnelName (written before replicas existed) are keyed by the tunnel name.
func tunnelOf(key string, p Peer) string {
	if p.TunnelName == "" {
		return key
	}
	return p.TunnelName
}

// endpointsOf returns the store keys of every endpoint of a tunnel, sorted.
func (s *Server) endpointsOf(tunnelName string) []string {
	var keys []string
	for key, p := range s.Store.GetAllPeers() {
		if tunnelOf(key, p) == tunnelName {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// TunnelPeers returns one peer per tunnel name (the endpoint with the lowest
// key), for views that describe routes rather than endpoints: /list,
// /metrics and usage reports.
func (s *Server) TunnelPeers() map[string]Peer {
	all := s.Store.GetAllPeers()
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]Peer)
	for _, k := range keys {
		p := all[k]
		if _, ok := out[tunnelOf(k, p)]; !ok {
			out[tunnelOf(k, p)] = p
		}
	}
	return out
}

// tunnelNamesOf maps endpoint keys to their distinct tunnel names.
func tunnelNamesOf(keys []string) []string {
	seen := make(map[string]bool)
	var names []string
	for _, k := range keys {
		name := k
		for i := len(k) - 1; i >= 0; i-- {
			if k[i] == '@' {
				name = k[:i]
				break
			}
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

// ConnectHandler processes requests from clients to establish a new tunnel connection.
func (s *Server) ConnectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req types.ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid request body: %v", err), http.StatusBadRequest)
		return
	}

	// Enforce that the JWT subject (set at /login from the client-supplied
	// proxy_name) matches the tunnel_name being acted on (F-3). Otherwise any
	// holder of any JWT could create or mutate any tunnel by name.
	sub := s.getJWTSubjectFromRequest(r)
	if sub == "" {
		http.Error(w, "Missing subject in token", http.StatusUnauthorized)
		return
	}
	if req.TunnelName == "" {
		req.TunnelName = sub
	} else if req.TunnelName != sub {
		http.Error(w, "tunnel_name does not match token subject", http.StatusForbidden)
		return
	}

	resp, err := s.Serve(&req)
	if err != nil {
		switch {
		case errors.Is(err, proxy.ErrProxyAlreadyExists), errors.Is(err, proxy.ErrProxyConflict), errors.Is(err, ErrReplicaMismatch):
			http.Error(w, fmt.Sprintf("Conflict: %v", err), http.StatusConflict)
		case errors.Is(err, ErrInvalidRequest):
			http.Error(w, err.Error(), http.StatusBadRequest)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}

	log.Debug().Any("response", resp).Msg("ConnectHandler: sending response")
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

// Serve processes a connection request, allocates resources, and returns the tunnel configuration.
func (s *Server) Serve(req *types.ConnectRequest) (*types.ConnectResponse, error) {
	clientPublicKey, err := wgtypes.ParseKey(req.ClientPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid client public key: %w", ErrInvalidRequest)
	}
	if !req.Replica {
		// instance_id only means something for replicas.
		req.InstanceID = ""
	} else if req.InstanceID == "" {
		return nil, fmt.Errorf("replica tunnels need an instance_id: %w", ErrInvalidRequest)
	}

	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()

	spec := specFingerprint(req)
	key := endpointKey(req.TunnelName, req.InstanceID)
	existing := s.endpointsOf(req.TunnelName)
	if len(existing) > 0 {
		ref, _ := s.Store.GetPeer(existing[0])
		if ref.Replica != req.Replica {
			if ref.Replica {
				return nil, fmt.Errorf("tunnel %s is served by --replica clients; start this client with --replica too: %w", req.TunnelName, ErrReplicaMismatch)
			}
			return nil, fmt.Errorf("tunnel %s is served by a client without --replica; replicas cannot join it: %w", req.TunnelName, ErrReplicaMismatch)
		}
		if req.Replica && ref.Spec != spec {
			return nil, fmt.Errorf("tunnel %s: replicas must serve the same route and upstream as the replicas already connected: %w", req.TunnelName, ErrReplicaMismatch)
		}
	}

	if !req.Replica {
		return s.serveSingle(req, clientPublicKey, spec)
	}

	// A replica reconnecting under its own instance ID (after the server
	// forgot it, or with a fresh WireGuard key) replaces its old endpoint.
	// The proxy is kept so the other replicas, and the usage counter, carry on.
	_, reconnect := s.Store.GetPeer(key)
	if reconnect {
		log.Info().Str("tunnel", req.TunnelName).Str("instance", req.InstanceID).Msg("Serve: replica re-registering; replacing its old endpoint")
		s.removeEndpointLocked(key, false)
	}
	proxyRunning := reconnect || len(existing) > 0

	p, _, err := s.Store.CreatePeer(key, func(ip netip.Addr) Peer {
		return Peer{
			TunnelName:      req.TunnelName,
			InstanceID:      req.InstanceID,
			Replica:         true,
			Spec:            spec,
			IP:              ip,
			PublicKey:       clientPublicKey,
			ProxiedUpstream: req.ProxiedUpstream,
			DstURL:          fmt.Sprintf("%s://%s:%d", req.Protocol, req.Hostname, req.RemotePort),
		}
	})
	if err != nil {
		return nil, err
	}
	if err := s.Dataplane.UpdateWireGuardConfig(s.Store.GetAllPeers()); err != nil {
		s.removeEndpointLocked(key, true)
		return nil, err
	}
	var port int
	if proxyRunning {
		port, err = s.Dataplane.AddBackend(req.TunnelName, p.IP)
	} else {
		port, err = s.Dataplane.StartProxy(req, p.IP)
	}
	if err != nil {
		s.removeEndpointLocked(key, true)
		return nil, err
	}
	p.TunnelProxyPort = port
	s.Store.SetPeer(key, p)
	if !proxyRunning {
		s.updateDNS(req)
	}
	log.Info().Str("tunnel", req.TunnelName).Str("instance", req.InstanceID).Str("ip", p.IP.String()).Int("endpoints", len(s.endpointsOf(req.TunnelName))).Msg("Serve: replica endpoint registered")
	return s.connectResponse(p), nil
}

// serveSingle registers a tunnel served by one client (no --replica). Its
// behaviour is unchanged from before replicas: a second client for a live
// name gets 409 until the first one is gone.
func (s *Server) serveSingle(req *types.ConnectRequest, clientPublicKey wgtypes.Key, spec string) (*types.ConnectResponse, error) {
	p, created, err := s.Store.CreatePeer(req.TunnelName, func(ip netip.Addr) Peer {
		return Peer{
			TunnelName:      req.TunnelName,
			Spec:            spec,
			IP:              ip,
			PublicKey:       clientPublicKey,
			ProxiedUpstream: req.ProxiedUpstream,
			DstURL:          fmt.Sprintf("%s://%s:%d", req.Protocol, req.Hostname, req.RemotePort),
		}
	})
	if err != nil {
		return nil, err
	}
	if created {
		s.updateDNS(req)
	}

	if err := s.Dataplane.UpdateWireGuardConfig(s.Store.GetAllPeers()); err != nil {
		if created {
			s.removeTunnelLocked(req.TunnelName)
		}
		return nil, err
	}

	tunnelProxyPort, err := s.Dataplane.StartProxy(req, p.IP)
	if err != nil {
		if created {
			s.removeTunnelLocked(req.TunnelName)
		}
		return nil, err
	}

	p.TunnelProxyPort = tunnelProxyPort
	s.Store.SetPeer(req.TunnelName, p)
	return s.connectResponse(p), nil
}

func (s *Server) connectResponse(p Peer) *types.ConnectResponse {
	return &types.ConnectResponse{
		ServerPublicKey: s.Dataplane.GetPrivateKey().PublicKey().String(),
		ClientAddress:   p.IP.String(),
		ServerWGPort:    s.Dataplane.GetWgListenPort(),
		TunnelProxyPort: p.TunnelProxyPort,
	}
}

// updateDNS points the tunnel's hostname at this server in Cloudflare, when
// configured. Called once, when a tunnel's first endpoint registers.
func (s *Server) updateDNS(req *types.ConnectRequest) {
	if s.CloudflareToken == "" || req.Hostname == "" || (req.Protocol != "http" && req.Protocol != "https" && req.Protocol != "tls") {
		return
	}
	if s.bindIP == "" || s.bindIP == "0.0.0.0" {
		log.Warn().Str("hostname", req.Hostname).Msg("Cloudflare token set but bindIP is invalid/empty, skipping DNS update")
		return
	}
	updater := s.DNSUpdater
	go func(hostname, ip string) {
		if err := updater(s.CloudflareToken, hostname, ip); err != nil {
			log.Error().Err(err).Str("hostname", hostname).Msg("Failed to update Cloudflare DNS")
		}
	}(req.Hostname, s.bindIP)
}

// ShutdownHandler removes the caller's tunnel. With a body naming an
// instance_id only that replica is removed; otherwise the whole tunnel is.
func (s *Server) ShutdownHandler(w http.ResponseWriter, r *http.Request) {
	tunnelName := s.getJWTSubjectFromRequest(r)
	var req types.ShutdownRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		http.Error(w, fmt.Sprintf("Invalid request body: %v", err), http.StatusBadRequest)
		return
	}
	if req.InstanceID == "" {
		s.reportUsage(r.Context(), []string{tunnelName})
		s.RemoveTunnel(tunnelName)
	} else {
		// Report before the last endpoint takes the proxy's counter with it.
		if len(s.endpointsOf(tunnelName)) <= 1 {
			s.reportUsage(r.Context(), []string{tunnelName})
		}
		s.RemoveEndpoint(endpointKey(tunnelName, req.InstanceID))
	}
	w.WriteHeader(http.StatusOK)
}

// RemoveTunnel cleans up all resources associated with a tunnel name: every
// endpoint, and the proxy.
func (s *Server) RemoveTunnel(tunnelName string) {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	s.removeTunnelLocked(tunnelName)
}

func (s *Server) removeTunnelLocked(tunnelName string) {
	keys := s.endpointsOf(tunnelName)
	if len(keys) == 0 {
		return
	}
	s.Dataplane.CloseProxy(tunnelName)
	for _, key := range keys {
		s.forgetPeerLocked(key)
	}
	s.syncWireGuard(tunnelName)
}

// RemoveEndpoint removes one endpoint, by store key. The tunnel's proxy is
// closed only when this was its last endpoint.
func (s *Server) RemoveEndpoint(key string) {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	s.removeEndpointLocked(key, true)
}

// removeEndpointLocked removes one endpoint. With closeIfLast false the proxy
// stays up even when no endpoint is left, for a replica that re-registers
// straight away. Caller holds tunnelMu.
func (s *Server) removeEndpointLocked(key string, closeIfLast bool) {
	p, ok := s.Store.GetPeer(key)
	if !ok {
		return
	}
	p.TunnelName = tunnelOf(key, p)
	others := 0
	for _, k := range s.endpointsOf(p.TunnelName) {
		if k != key {
			others++
		}
	}
	if others == 0 && closeIfLast {
		s.Dataplane.CloseProxy(p.TunnelName)
	} else if p.TunnelProxyPort != 0 {
		s.Dataplane.RemoveBackend(p.TunnelName, endpointAddr(p))
	}
	s.forgetPeerLocked(key)
	s.syncWireGuard(key)
	log.Info().Str("tunnel", p.TunnelName).Str("instance", p.InstanceID).Int("remaining_endpoints", others).Msg("Endpoint removed")
}

// forgetPeerLocked drops a peer's store records and address.
func (s *Server) forgetPeerLocked(key string) {
	if p, ok := s.Store.GetPeer(key); ok {
		s.Store.ReleaseIP(p.IP)
		s.Store.DeletePeer(key)
		s.Store.DeleteLastSeen(key)
	}
}

// syncWireGuard removes departed peers from the WireGuard device.
func (s *Server) syncWireGuard(what string) {
	if err := s.Dataplane.UpdateWireGuardConfig(s.Store.GetAllPeers()); err != nil {
		log.Warn().Err(err).Str("tunnel", what).Msg("Failed to update WireGuard config after tunnel removal")
	}
}
