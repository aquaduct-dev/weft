package server

import (
	"net/netip"
	"time"

	"github.com/aquaduct-dev/weft/types"
	"github.com/aquaduct-dev/weft/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Peer represents one connected tunnel client (one endpoint of a tunnel),
// storing its WireGuard public key, assigned internal IP, and routing
// information. The store keys peers by endpoint key (see endpointKey): the
// tunnel name for a client without --replica, "<name>@<instance>" for a
// replica.
type Peer struct {
	// TunnelName is the tunnel this endpoint serves.
	TunnelName string
	// InstanceID identifies the replica; empty without --replica.
	InstanceID string
	// Replica records whether the tunnel accepts several endpoints.
	Replica bool
	// Spec fingerprints the route, so replicas can be checked to match.
	Spec string
	// PublicKey is the WireGuard public key of the client.
	PublicKey wgtypes.Key
	// IP is the internal IP address assigned to this client within the tunnel network.
	IP netip.Addr
	// ProxiedUpstream is the original source URL/address provided by the client.
	ProxiedUpstream string
	// DstURL is the destination URL where the traffic is being forwarded.
	DstURL string
	// TunnelProxyPort is the port on the client's WireGuard interface that the server proxies to.
	TunnelProxyPort int
}

// TunnelStore defines the interface for managing the state of tunnel peers and IP address allocation.
// Implementations must be thread-safe.
type TunnelStore interface {
	// GetPeer retrieves a peer by its unique tunnel name.
	GetPeer(name string) (Peer, bool)
	// SetPeer stores or updates a peer's information.
	SetPeer(name string, p Peer)
	// DeletePeer removes a peer from the store.
	DeletePeer(name string)
	// GetAllPeers returns a map of all currently registered peers.
	GetAllPeers() map[string]Peer

	// GetLastSeen retrieves the last time a tunnel was active.
	GetLastSeen(name string) (time.Time, bool)
	// SetLastSeen updates the last seen timestamp for a tunnel.
	SetLastSeen(name string, t time.Time)
	// DeleteLastSeen removes the last seen timestamp for a tunnel.
	DeleteLastSeen(name string)
	// GetAllLastSeen returns a map of all tunnel names to their last seen timestamps.
	GetAllLastSeen() map[string]time.Time

	// GetFreeIP returns an available IP address from the internal pool.
	GetFreeIP() (netip.Addr, error)
	// ReleaseIP returns an IP address to the pool.
	ReleaseIP(ip netip.Addr)

	// CreatePeer atomically returns an existing peer or, if none exists under
	// the given name, allocates a fresh IP, builds the peer via factory, and
	// stores it. created=true only on first insert. This exists so concurrent
	// /connect calls with the same tunnel_name can't leak IPs.
	CreatePeer(name string, factory func(ip netip.Addr) Peer) (Peer, bool, error)
}

// Dataplane defines the interface for managing the underlying networking components,
// including WireGuard configurations and proxy listeners.
type Dataplane interface {
	// UpdateWireGuardConfig synchronizes the WireGuard device state with the provided peers.
	UpdateWireGuardConfig(peers map[string]Peer) error
	// StartProxy initializes a new proxy listener for the given connection request.
	StartProxy(req *types.ConnectRequest, peerIP netip.Addr) (int, error)
	// CloseProxy terminates the proxy listener associated with the tunnel name.
	CloseProxy(name string)
	// AddBackend adds a replica endpoint at peerIP to the running proxy for
	// the tunnel and returns the port the replica must listen on.
	AddBackend(name string, peerIP netip.Addr) (int, error)
	// RemoveBackend drops the endpoint addr ("ip:port") from the tunnel's
	// proxy, leaving the proxy and its other endpoints running.
	RemoveBackend(name string, addr string)
	// SetBackendDown marks one endpoint of the tunnel's proxy down (its client
	// has gone silent) or up again; see pool.SetDown.
	SetBackendDown(name string, addr string, down bool)
	// PeerRxBytes returns the bytes received so far from each WireGuard peer,
	// keyed by public key. Clients send a keepalive every second, so a peer
	// whose count stops growing has gone away.
	PeerRxBytes() (map[wgtypes.Key]int64, error)
	// GetProxyCounters returns current traffic statistics for all active proxies.
	GetProxyCounters() map[string]ProxyCounters
	// GetWgListenPort returns the port where the WireGuard device is listening.
	GetWgListenPort() int
	// GetDevice returns the underlying userspace WireGuard device.
	GetDevice() *wireguard.UserspaceDevice
	// GetPrivateKey returns the WireGuard private key used by the server.
	GetPrivateKey() wgtypes.Key
	// SetACMEEmail sets the email address used for ACME certificate registration.
	SetACMEEmail(email string)
	// StartChallengeListener binds the ACME challenge port (80) for the
	// life of the server.
	StartChallengeListener() error
	// SetCertsCachePath sets the directory path where SSL certificates are cached.
	SetCertsCachePath(path string)
	// ListCertificates returns a summary of the cached TLS certificates.
	ListCertificates() ([]types.CertInfo, error)
	// ListACMEFailures returns hosts whose latest background ACME issuance
	// failed, with the error text, so GET /certificates can report them.
	ListACMEFailures() []types.ACMEFailure
}

// ProxyCounters holds the cumulative transmission and reception statistics for a proxy.
type ProxyCounters struct {
	// Tx is the total bytes transmitted (sent to the upstream).
	Tx uint64
	// Rx is the total bytes received (from the upstream).
	Rx uint64
	// InstanceId is a unique identifier for the specific proxy instance.
	InstanceId string
}
