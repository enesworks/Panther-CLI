package api

import (
	"encoding/hex"
	"net/http/httptest"
	"testing"
)

func TestSessionGuard(t *testing.T) {
	key := [32]byte{42}
	handler := new(Server).Router(key)
	token := "Bearer " + hex.EncodeToString(key[:])
	for _, path := range []string{"/v1/status", "/v1/start", "/v1/stop", "/v1/shutdown", "/v1/config", "/v1/dns/resolve"} {
		for _, tc := range []struct {
			auth    []string
			browser string
			want    int
		}{
			{nil, "", 401},
			{[]string{"Bearer invalid"}, "", 401},
			{[]string{token + "0"}, "", 401},
			{[]string{token, token}, "", 401},
			{[]string{token}, "Origin", 403},
			{[]string{token}, "Sec-Fetch-Site", 403},
			{[]string{token}, "", 405}, // authenticated request reaches method validation
		} {
			req := httptest.NewRequest("PUT", path, nil)
			for _, a := range tc.auth {
				req.Header.Add("Authorization", a)
			}
			if tc.browser != "" {
				req.Header.Set(tc.browser, "test")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Errorf("%s got %d want %d", path, w.Code, tc.want)
			}
		}
	}
}
