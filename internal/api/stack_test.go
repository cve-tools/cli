package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// newTestClient points a Client at a mock server with a RAW token (not a
// cve_live_ key), so bearerToken() returns it as-is and no /cli/auth exchange
// is attempted — the tests exercise only the stack methods.
func newTestClient(url string) *Client {
	return NewClient(url, "raw-session-token")
}

func TestGetStack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/stack" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer raw-session-token" {
			t.Errorf("auth header = %q", got)
		}
		_, _ = io.WriteString(w, `{"entries":[{"id":"a1","vendor":"nginx","product":"nginx","source":"manual"}],"count":1,"revision":3}`)
	}))
	defer srv.Close()

	res, err := newTestClient(srv.URL).GetStack()
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Revision != 3 || len(res.Entries) != 1 {
		t.Fatalf("unexpected response: %+v", res)
	}
	if res.Entries[0].Vendor != "nginx" || res.Entries[0].ID != "a1" {
		t.Errorf("unexpected entry: %+v", res.Entries[0])
	}
}

func TestBulkUpsertStack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/stack/bulk" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Entries []StackEntryInput `json:"entries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Entries) != 2 || body.Entries[0].Vendor != "nginx" || body.Entries[0].Source != "sbom" {
			t.Errorf("unexpected request body: %+v", body.Entries)
		}
		_, _ = io.WriteString(w, `{"upserted":2,"rejected":[],"revision":5}`)
	}))
	defer srv.Close()

	res, err := newTestClient(srv.URL).BulkUpsertStack([]StackEntryInput{
		{Vendor: "nginx", Version: "1.24.0", Source: "sbom"},
		{Vendor: "openssl", Version: "3.0.11", Source: "sbom"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Upserted != 2 || res.Revision != 5 {
		t.Fatalf("unexpected response: %+v", res)
	}
}

func TestStackVulns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/stack/vulns" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("kev") != "true" || r.URL.Query().Get("limit") != "5" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, `{"results":[{"cve":"CVE-2024-23897","in_kev":true,"epss":0.9999,"has_exploit":true,"priority":"critical","title":"Jenkins"}],"count":1,"summary":{"total":8,"kev":8,"exploit":7}}`)
	}))
	defer srv.Close()

	params := url.Values{}
	params.Set("kev", "true")
	params.Set("limit", "5")
	res, err := newTestClient(srv.URL).StackVulns(params)
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Summary.Total != 8 || res.Summary.Kev != 8 {
		t.Fatalf("unexpected response: %+v", res)
	}
	v := res.Results[0]
	if v.CVE != "CVE-2024-23897" || !v.InKEV || v.EPSS == nil || *v.EPSS < 0.99 {
		t.Errorf("unexpected vuln: %+v", v)
	}
}

func TestAddDeleteClearStack(t *testing.T) {
	var got struct {
		method, path, query string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path, got.query = r.Method, r.URL.Path, r.URL.RawQuery
		if r.Method == "POST" {
			w.WriteHeader(201)
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL)

	if err := c.AddStackEntry(StackEntryInput{Vendor: "cisco"}); err != nil {
		t.Fatal(err)
	}
	if got.method != "POST" || got.path != "/api/v1/stack" {
		t.Errorf("add: %+v", got)
	}

	if err := c.DeleteStackEntry("id-1"); err != nil {
		t.Fatal(err)
	}
	if got.method != "DELETE" || got.path != "/api/v1/stack/id-1" {
		t.Errorf("delete: %+v", got)
	}

	params := url.Values{}
	params.Set("source", "sbom")
	if err := c.ClearStack(params); err != nil {
		t.Fatal(err)
	}
	if got.method != "DELETE" || got.path != "/api/v1/stack" || got.query != "source=sbom" {
		t.Errorf("clear: %+v", got)
	}
}

func TestStackErrorResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"no valid entries"}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).BulkUpsertStack([]StackEntryInput{{Vendor: "x"}})
	if err == nil {
		t.Fatal("expected error")
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Code != 400 || apiErr.Msg != "no valid entries" {
		t.Errorf("unexpected error: %v", err)
	}
}
