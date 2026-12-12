package api

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// retryClient is a test client whose sleeps are recorded, not slept.
func retryClient(url string, slept *[]time.Duration) *Client {
	c := newTestClient(url)
	c.sleep = func(d time.Duration) { *slept = append(*slept, d) }
	c.jitter = func() time.Duration { return 250 * time.Millisecond }
	return c
}

// A bulk push that hits the rate limit waits Retry-After (+ jitter) and
// succeeds on the next try (cve-tools/app#1201).
func TestBulkRetriesOn429WithRetryAfter(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n <= 2 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate limited","limit":"bulk","retry_after":7}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Errorf("retry sent an empty body")
		}
		_, _ = io.WriteString(w, `{"upserted":1,"rejected":[],"revision":2}`)
	}))
	defer srv.Close()

	var slept []time.Duration
	res, err := retryClient(srv.URL, &slept).BulkUpsertStack([]StackEntryInput{{Vendor: "nginx"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Upserted != 1 {
		t.Errorf("upserted = %d", res.Upserted)
	}
	if calls != 3 {
		t.Errorf("calls = %d, want 3", calls)
	}
	want := 7*time.Second + 250*time.Millisecond
	if len(slept) != 2 || slept[0] != want || slept[1] != want {
		t.Errorf("slept = %v, want 2 × %v", slept, want)
	}
}

// Attempts are capped: after RetryMax retries the 429 becomes a RateLimitError.
func TestRetryGivesUpAfterRetryMax(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var slept []time.Duration
	err := retryClient(srv.URL, &slept).AddStackEntry(StackEntryInput{Vendor: "cisco"})
	var rl *RateLimitError
	if !errors.As(err, &rl) {
		t.Fatalf("err = %v, want *RateLimitError", err)
	}
	if rl.RetryAfter != 3*time.Second {
		t.Errorf("RetryAfter = %v", rl.RetryAfter)
	}
	if calls != int32(defaultRetryMax+1) {
		t.Errorf("calls = %d, want %d", calls, defaultRetryMax+1)
	}
	if len(slept) != defaultRetryMax {
		t.Errorf("slept %d times, want %d", len(slept), defaultRetryMax)
	}
}

// 5xx is never retried.
func TestNoRetryOn5xx(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"busy"}`)
	}))
	defer srv.Close()

	var slept []time.Duration
	_, err := retryClient(srv.URL, &slept).BulkUpsertStack([]StackEntryInput{{Vendor: "x"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if calls != 1 || len(slept) != 0 {
		t.Errorf("calls = %d, slept = %v; want one call, no sleep", calls, slept)
	}
}

// A wait longer than RetryWaitMax is not slept: the caller gets the error at once.
func TestRetryAfterAboveCapIsNotWaited(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var slept []time.Duration
	_, err := retryClient(srv.URL, &slept).BulkUpsertStack([]StackEntryInput{{Vendor: "x"}})
	var rl *RateLimitError
	if !errors.As(err, &rl) || rl.RetryAfter != 600*time.Second {
		t.Fatalf("err = %v, want RateLimitError(600s)", err)
	}
	if calls != 1 || len(slept) != 0 {
		t.Errorf("calls = %d, slept = %v", calls, slept)
	}
	if rl.Error() != "rate limited by the server — try again in 600 s" {
		t.Errorf("message = %q", rl.Error())
	}
}

func TestRetryAfterParsing(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"7", 7 * time.Second, true},
		{" 0 ", 0, true},
		{"", 0, false},
		{"-1", 0, false},
		{"soon", 0, false},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
	}
	for _, tc := range cases {
		got, ok := retryAfter(tc.in, now)
		if got != tc.want || ok != tc.ok {
			t.Errorf("retryAfter(%q) = %v,%v; want %v,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// A 429 without a usable Retry-After still waits (the default), then retries.
func TestRetryWithoutRetryAfterUsesDefault(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"upserted":0,"rejected":[],"revision":1}`)
	}))
	defer srv.Close()

	var slept []time.Duration
	if _, err := retryClient(srv.URL, &slept).BulkUpsertStack([]StackEntryInput{{Vendor: "x"}}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(slept) != 1 || slept[0] != defaultRetryWait+250*time.Millisecond {
		t.Errorf("slept = %v", slept)
	}
}
