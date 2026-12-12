package api

import (
	"net/http"
)

func (s *Server) Router() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/status", s.HandleStatus)
	mux.HandleFunc("/v1/start", s.HandleStart)
	mux.HandleFunc("/v1/stop", s.HandleStop)
	mux.HandleFunc("/v1/shutdown", s.HandleShutdown)
	mux.HandleFunc("/v1/config", s.HandleConfig)
	mux.HandleFunc("/v1/dns/resolve", s.HandleResolveDNS)

	// Only native clients such as the Electron main process may call the API.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
			http.Error(w, "Browser requests are not accepted", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
