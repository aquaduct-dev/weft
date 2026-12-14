/*
health.go serves a Manager's state over HTTP for Kubernetes probes and
operators: /healthz (the process is up), /readyz (config loaded and every
tunnel has tried to register) and /status (JSON, one entry per tunnel).
*/
package runner

import (
	"encoding/json"
	"net/http"
)

// HealthHandler returns the probe and status endpoints for m.
func HealthHandler(m *Manager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if ok, why := m.Ready(); !ok {
			http.Error(w, why, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.Status())
	})
	return mux
}
