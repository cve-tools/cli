package api

import (
	"encoding/json"
	"fmt"
	"net/url"
)

// ── Types ───────────────────────────────────────────────────

// StackEntry is one watched (vendor, product, version) row from GET /api/v1/stack.
type StackEntry struct {
	ID        string `json:"id"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Source    string `json:"source"`
	Host      string `json:"host"`
	RawName   string `json:"raw_name,omitempty"` // package name as the host reported it
	Resolved  bool   `json:"resolved"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
}

// StackListResponse is the whole stack. Entries are matched to a known product;
// Unmatched are packages the server could not match. Count is of Entries only.
type StackListResponse struct {
	Entries   []StackEntry `json:"entries"`
	Count     int          `json:"count"`
	Unmatched []StackEntry `json:"unmatched"`
	Revision  int          `json:"revision"`
}

// StackEntryInput is the payload for POST /api/v1/stack and the /bulk endpoint.
type StackEntryInput struct {
	Vendor    string `json:"vendor"`
	Product   string `json:"product,omitempty"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Source    string `json:"source,omitempty"`
	Host      string `json:"host,omitempty"`
}

type RejectedEntry struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

type BulkUpsertResponse struct {
	Upserted     int             `json:"upserted"`
	Rejected     []RejectedEntry `json:"rejected"`
	Revision     int             `json:"revision"`
	LimitSkipped int             `json:"limit_skipped"`
	Limit        *int            `json:"limit"`
}

// StackVuln is one ranked CVE affecting the stack (GET /api/v1/stack/vulns).
type StackVuln struct {
	CVE            string   `json:"cve"`
	Title          string   `json:"title"`
	Priority       string   `json:"priority"`
	CVSSScore      *float64 `json:"cvss_score"`
	EPSS           *float64 `json:"epss"`
	InKEV          bool     `json:"in_kev"`
	KEVDateAdded   string   `json:"kev_date_added"`
	HasExploit     bool     `json:"has_exploit"`
	ExploitSources []string `json:"exploit_sources"`
	HasNuclei      bool     `json:"has_nuclei"`
	Matched        []string `json:"matched"`
}

type StackVulnsSummary struct {
	Total   int `json:"total"`
	Kev     int `json:"kev"`
	Exploit int `json:"exploit"`
}

type StackVulnsResponse struct {
	Results         []StackVuln       `json:"results"`
	Count           int               `json:"count"`
	Summary         StackVulnsSummary `json:"summary"`
	EmptyStack      bool              `json:"empty_stack"`
	VersionMatching string            `json:"version_matching"`
}

// ── Client methods ──────────────────────────────────────────

// GetStack returns the caller's stack entries.
func (c *Client) GetStack() (*StackListResponse, error) {
	data, code, err := c.do("GET", "/api/v1/stack", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result StackListResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// AddStackEntry upserts a single entry.
func (c *Client) AddStackEntry(e StackEntryInput) error {
	data, code, err := c.do("POST", "/api/v1/stack", e)
	if err != nil {
		return err
	}
	if code != 201 && code != 200 {
		return c.parseError(data, code)
	}
	return nil
}

// BulkUpsertStack upserts many entries in one call (import / scan / CLI push).
func (c *Client) BulkUpsertStack(entries []StackEntryInput) (*BulkUpsertResponse, error) {
	body := map[string]any{"entries": entries}
	data, code, err := c.do("POST", "/api/v1/stack/bulk", body)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result BulkUpsertResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// DeleteStackEntry removes one entry by id.
func (c *Client) DeleteStackEntry(id string) error {
	data, code, err := c.do("DELETE", "/api/v1/stack/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return c.parseError(data, code)
	}
	return nil
}

// ClearStack removes all entries (optionally scoped by source/host).
func (c *Client) ClearStack(params url.Values) error {
	path := "/api/v1/stack"
	if len(params) > 0 {
		path += "?" + params.Encode()
	}
	data, code, err := c.do("DELETE", path, nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return c.parseError(data, code)
	}
	return nil
}

// StackVulns returns the CVEs affecting the stack, ranked by exploitability.
func (c *Client) StackVulns(params url.Values) (*StackVulnsResponse, error) {
	path := "/api/v1/stack/vulns"
	if len(params) > 0 {
		path += "?" + params.Encode()
	}
	data, code, err := c.do("GET", path, nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result StackVulnsResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}
