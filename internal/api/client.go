package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: baseURL,
		APIKey:  apiKey,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) do(method, path string) ([]byte, int, error) {
	req, err := http.NewRequest(method, c.BaseURL+path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}

	return data, resp.StatusCode, nil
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
	data, code, err := c.do("GET", "/api/v1/profile")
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
	data, code, err := c.do("GET", path)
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
	data, code, err := c.do("GET", "/api/v1/cve/detail/"+url.PathEscape(id))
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
	data, code, err := c.do("GET", path)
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
	data, code, err := c.do("GET", "/api/v1/cve/stats/overview")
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
