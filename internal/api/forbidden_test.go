package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A 403 says what to do, not «Access denied» (cve-tools/app, item 13290).
func TestForbiddenSaysWhatToDo(t *testing.T) {
	for _, tc := range []struct {
		name, scopes, want string
		call               func(*Client) error
	}{
		{"read key writes", `["read"]`, msgNeedWrite, func(c *Client) error { return c.DeleteStackEntry("x") }},
		{"keys by a key", `["read","write"]`, msgKeysOnSite, func(c *Client) error { return c.RevokeAPIKey("x") }},
		{"write key, another reason", `["read","write"]`, "Access denied", func(c *Client) error { return c.DeleteStackEntry("x") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/cli/auth" {
					_, _ = io.WriteString(w, `{"token":"t","expires_in":86400,"scopes":`+tc.scopes+`}`)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"success":false,"error":"Access denied","details":"no"}`)
			}))
			defer srv.Close()
			err := tc.call(NewClient(srv.URL, "cve_live_x"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
