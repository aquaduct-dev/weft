package server

import (
	"encoding/json"
	"net/http"

	"github.com/aquaduct-dev/weft/src/version"
)

// Features lists protocol capabilities this server supports, so clients and
// operators can tell before relying on them. "replica": tunnels registered
// with --replica may be served by several clients at once.
var Features = []string{"replica"}

// VersionHandler reports the build-stamped commit hash and commit date so
// clients can detect version mismatches when the login handshake fails, and
// the protocol features the server supports.
// Intentionally unauthenticated: the response carries no secrets.
func (s *Server) VersionHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"commit":   version.Commit,
		"date":     version.CommitDate,
		"features": Features,
	})
}
