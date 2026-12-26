package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagementBoundary(t *testing.T) {
	writes := 0
	pn := New(Config{AdminKey: "admin", LoadConfig: func() (any, error) { return map[string]any{}, nil }, SaveConfig: func([]byte) ([]string, error) { writes++; return nil, nil }})
	for _, tc := range []struct {
		key, site, origin string
		status            int
	}{
		{"", "", "", 401}, {"inference", "", "", 401}, {"admin", "cross-site", "https://example.invalid", 403},
		{"admin", "", "https://other.invalid", 403}, {"admin", "", "null", 403}, {"admin", "same-origin", "http://example.com", 200}, {"admin", "", "", 200},
	} {
		req := httptest.NewRequest("POST", "/panel/api/config", strings.NewReader("{}"))
		if tc.key != "" {
			req.Header.Set("Authorization", "Bearer "+tc.key)
		}
		if tc.site != "" {
			req.Header.Set("Sec-Fetch-Site", tc.site)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		pn.ServeHTTP(w, req)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("site %q origin %q: %d", tc.site, tc.origin, w.Code)
		}
	}
	if writes != 2 {
		t.Fatalf("writes=%d", writes)
	}
	for _, path := range []string{"overview", "accounts", "config", "credit_history", "logs", "request_metrics", "request_logs", "models", "packages", "usage", "diagnostics"} {
		req := httptest.NewRequest("GET", "/panel/api/"+path, nil)
		req.Header.Set("Authorization", "Bearer inference")
		w := httptest.NewRecorder()
		pn.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusNotFound {
			t.Errorf("inference key accepted %q", path)
		}
	}
}
