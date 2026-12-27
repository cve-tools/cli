package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const apiKeyPrefix = "cve_live_"

type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client

	mu             sync.Mutex
	sessionToken   string
	sessionExpiry  time.Time
	scopes         []string // of the key, as the exchange answered
	exchanged      bool
	exchangeFailed bool

	// Rate-limit retry (cve-tools/app#1201): on 429 wait Retry-After (+ jitter)
	// and try again, at most RetryMax more times. Only 429 is retried — never 5xx.
	RetryMax     int
	RetryWaitMax time.Duration // a Retry-After above this is not waited for
	sleep        func(time.Duration)
	jitter       func() time.Duration
}

const (
	defaultRetryMax     = 3
	defaultRetryWaitMax = 2 * time.Minute
	defaultRetryWait    = 5 * time.Second // 429 without a usable Retry-After
)

func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: baseURL,
		APIKey:  apiKey,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		RetryMax:     defaultRetryMax,
		RetryWaitMax: defaultRetryWaitMax,
		sleep:        time.Sleep,
		jitter:       func() time.Duration { return time.Duration(rand.Int63n(int64(time.Second))) },
	}
}

// bearerToken returns the token to use in Authorization for the next request.
// For cve_live_* API keys, it lazily exchanges them for a short-lived session
// token via POST /api/v1/cli/auth and caches the result. Other keys (e.g. a
// raw session token passed in for debugging) are used as-is.
func (c *Client) bearerToken() (string, error) {
	if !strings.HasPrefix(c.APIKey, apiKeyPrefix) {
		return c.APIKey, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Refresh 60s before expiry to avoid races with server-side TTL.
	if c.sessionToken != "" && time.Now().Add(60*time.Second).Before(c.sessionExpiry) {
		return c.sessionToken, nil
	}

	tok, expiresIn, err := c.exchangeLocked()
	if err != nil {
		return "", err
	}
	c.sessionToken = tok
	c.exchanged = true
	c.sessionExpiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
	return c.sessionToken, nil
}

// exchangeLocked POSTs to /api/v1/cli/auth with the cve_live_* key and returns
// the session token + TTL. Caller must hold c.mu.
func (c *Client) exchangeLocked() (string, int, error) {
	req, err := http.NewRequest("POST", c.BaseURL+"/api/v1/cli/auth", nil)
	if err != nil {
		return "", 0, fmt.Errorf("create exchange request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("exchange request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", 0, fmt.Errorf("read exchange response: %w", err)
	}

	if resp.StatusCode != 200 {
		return "", 0, c.parseError(data, resp.StatusCode)
	}

	var result TokenExchangeResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return "", 0, fmt.Errorf("decode exchange response: %w", err)
	}
	c.scopes = result.Scopes
	if result.Token == "" {
		return "", 0, fmt.Errorf("server returned empty session token")
	}
	expiresIn := result.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 86400
	}
	return result.Token, expiresIn, nil
}

// invalidateSession clears the cached session token so the next call exchanges
// fresh. Used after a 401 to recover from server-side expiry / revocation.
func (c *Client) invalidateSession() {
	c.mu.Lock()
	c.sessionToken = ""
	c.sessionExpiry = time.Time{}
	c.mu.Unlock()
}

// What to do about a 403 the server gives to a session made from an API key.
const (
	msgKeysOnSite = "an API key cannot manage keys — create, rename and revoke them in your profile: https://cve.tools/profile#keys"
	msgNeedWrite  = "this key is read-only — make a key with write rights (“Read and write”) in your profile: https://cve.tools/profile#keys"
)

// explainForbidden replaces the server's general «Access denied» with the step
// that helps, when the key itself is the reason. Otherwise data is unchanged.
func (c *Client) explainForbidden(method, path string, data []byte) []byte {
	c.mu.Lock()
	exchanged, scopes := c.exchanged, c.scopes
	c.mu.Unlock()
	if !exchanged || method == http.MethodGet {
		return data
	}
	msg := ""
	if strings.HasPrefix(path, "/api/v1/api-keys") {
		msg = msgKeysOnSite
	} else if !slices.Contains(scopes, "write") && !slices.Contains(scopes, "admin") {
		msg = msgNeedWrite
	}
	if msg == "" {
		return data
	}
	out, err := json.Marshal(ErrorResponse{Error: msg})
	if err != nil {
		return data
	}
	return out
}

// RateLimitError is returned when the server still answers 429 after the
// retries, or asks for a wait longer than RetryWaitMax.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("rate limited by the server — try again in %d s", int(e.RetryAfter.Round(time.Second)/time.Second))
}

// retryAfter reads a Retry-After header: delay-seconds or an HTTP date.
// ok=false when it is missing or unreadable.
func retryAfter(h string, now time.Time) (time.Duration, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(h); err == nil {
		if n < 0 {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// do sends one API request. On 429 it waits Retry-After plus a small jitter
// (so a fleet of hosts pushing at once does not retry in lockstep) and tries
// again, at most RetryMax more times; other statuses — 5xx included — are
// returned as they are. A 429 that is still there, or one asking to wait
// longer than RetryWaitMax, becomes a *RateLimitError.
func (c *Client) do(method, path string, body any) ([]byte, int, error) {
	sleep, jitter := c.sleep, c.jitter
	if sleep == nil {
		sleep = time.Sleep
	}
	if jitter == nil {
		jitter = func() time.Duration { return 0 }
	}
	for attempt := 0; ; attempt++ {
		data, code, hdr, err := c.doOnce(method, path, body)
		if err == nil && code == http.StatusForbidden {
			return c.explainForbidden(method, path, data), code, nil
		}
		if err != nil || code != http.StatusTooManyRequests {
			return data, code, err
		}
		wait, ok := retryAfter(hdr.Get("Retry-After"), time.Now())
		if !ok {
			wait = defaultRetryWait
		}
		if attempt >= c.RetryMax || (c.RetryWaitMax > 0 && wait > c.RetryWaitMax) {
			return data, code, &RateLimitError{RetryAfter: wait}
		}
		sleep(wait + jitter())
	}
}

func (c *Client) doOnce(method, path string, body any) ([]byte, int, http.Header, error) {
	var bodyReader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("marshal body: %w", err)
		}
		bodyReader = bytes.NewReader(buf)
	}

	send := func() (*http.Response, error) {
		token, err := c.bearerToken()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(method, c.BaseURL+path, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return c.HTTPClient.Do(req)
	}

	resp, err := send()
	if err != nil {
		return nil, 0, nil, err
	}
	// On 401 with an exchanged session, invalidate and retry once.
	if resp.StatusCode == 401 && strings.HasPrefix(c.APIKey, apiKeyPrefix) && !c.exchangeFailed {
		resp.Body.Close()
		c.invalidateSession()
		// Rewind body for retry.
		if body != nil {
			buf, _ := json.Marshal(body)
			bodyReader = bytes.NewReader(buf)
		}
		c.exchangeFailed = true
		defer func() { c.exchangeFailed = false }()
		resp, err = send()
		if err != nil {
			return nil, 0, nil, err
		}
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("read response: %w", err)
	}
	return data, resp.StatusCode, resp.Header, nil
}

func (c *Client) parseError(data []byte, statusCode int) error {
	var errResp ErrorResponse
	if json.Unmarshal(data, &errResp) == nil && errResp.Error != "" {
		msg := errResp.Error
		if errResp.Message != "" {
			msg = errResp.Message
		}
		return &APIError{Code: statusCode, Msg: msg}
	}
	return &APIError{Code: statusCode, Msg: fmt.Sprintf("HTTP %d", statusCode)}
}

type APIError struct {
	Code int
	Msg  string
}

func (e *APIError) Error() string { return e.Msg }

// WhoAmI returns the authenticated user's profile.
func (c *Client) WhoAmI() (*Profile, error) {
	data, code, err := c.do("GET", "/api/v1/profile", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result Profile
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// ListCVEs returns a paginated list of CVEs.
func (c *Client) ListCVEs(params url.Values) (*CVEListResponse, error) {
	path := "/api/v1/cve/list"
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
	var result CVEListResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// GetCVE returns detailed information about a specific CVE.
func (c *Client) GetCVE(id string) (*CVEDetail, error) {
	data, code, err := c.do("GET", "/api/v1/cve/detail/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result CVEDetail
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// SearchCVEs performs a full-text search.
func (c *Client) SearchCVEs(params url.Values) (*CVEListResponse, error) {
	path := "/api/v1/cve/search"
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
	var result CVEListResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// StatsOverview returns aggregate CVE statistics.
func (c *Client) StatsOverview() (*StatsOverview, error) {
	data, code, err := c.do("GET", "/api/v1/cve/stats/overview", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result StatsOverview
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// ── API Key Management ──────────────────────────────────────

func (c *Client) ListAPIKeys() ([]APIKey, error) {
	data, code, err := c.do("GET", "/api/v1/api-keys", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, c.parseError(data, code)
	}
	var result struct {
		APIKeys []APIKey `json:"api_keys"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return result.APIKeys, nil
}

func (c *Client) CreateAPIKey(name string, scopes []string, expiresAt string) (*CreateAPIKeyResponse, error) {
	body := map[string]any{"name": name}
	if len(scopes) > 0 {
		body["scopes"] = scopes
	}
	if expiresAt != "" {
		body["expires_at"] = expiresAt
	}
	data, code, err := c.do("POST", "/api/v1/api-keys", body)
	if err != nil {
		return nil, err
	}
	if code != 201 && code != 200 {
		return nil, c.parseError(data, code)
	}
	var result CreateAPIKeyResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

func (c *Client) RevokeAPIKey(id string) error {
	data, code, err := c.do("DELETE", "/api/v1/api-keys/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return c.parseError(data, code)
	}
	return nil
}

func (c *Client) RenameAPIKey(id, name string) error {
	data, code, err := c.do("PATCH", "/api/v1/api-keys/"+url.PathEscape(id), map[string]any{"name": name})
	if err != nil {
		return err
	}
	if code != 200 {
		return c.parseError(data, code)
	}
	return nil
}
