package api

import (
	"crypto/subtle"
	"encoding/hex"
	"net/http"
)

func (s *Server) Router(secret [32]byte) http.Handler {
	expected := []byte("Bearer " + hex.EncodeToString(secret[:]))
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/status", s.HandleStatus)
	mux.HandleFunc("/v1/start", s.HandleStart)
	mux.HandleFunc("/v1/stop", s.HandleStop)
	mux.HandleFunc("/v1/shutdown", s.HandleShutdown)
	mux.HandleFunc("/v1/config", s.HandleConfig)
	mux.HandleFunc("/v1/dns/resolve", s.HandleResolveDNS)

	// Reject browser requests independently of session authentication.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) > 0 || len(r.Header.Values("Sec-Fetch-Site")) > 0 {
			http.Error(w, "Browser requests are not accepted", http.StatusForbidden)
			return
		}
		values := r.Header.Values("Authorization")
		if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), expected) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
