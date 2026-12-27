package njalla

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeHTTP returns queued responses in order, recording each request.
type fakeHTTP struct {
	responses []*http.Response
	errs      []error
	requests  []*http.Request
	bodies    []string
}

func (f *fakeHTTP) Do(req *http.Request) (*http.Response, error) {
	body := ""
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		body = string(raw)
	}
	f.requests = append(f.requests, req)
	f.bodies = append(f.bodies, body)

	i := len(f.requests) - 1
	if i < len(f.errs) && f.errs[i] != nil {
		return nil, f.errs[i]
	}
	if i < len(f.responses) {
		return f.responses[i], nil
	}
	return nil, fmt.Errorf("fakeHTTP: no response queued for request %d", i+1)
}

func response(status int, body string, header http.Header) *http.Response {
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     header,
	}
}

// fastRetries keeps the retry tests quick.
func fastRetries(c *client) *client {
	c.retryConfig = RetryConfig{
		MaxRetries:   3,
		BaseDelay:    time.Millisecond,
		MaxDelay:     2 * time.Millisecond,
		RandomFactor: 0,
	}
	return c
}

func TestCallDecodesResult(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(200, `{"jsonrpc":"2.0","result":{"records":[{"id":"1","name":"www","type":"A","content":"192.0.2.1","ttl":3600}]},"id":"1"}`, nil),
	}}
	c := newClient("secret", fake)

	var resp listRecordsResponse
	if err := c.call(context.Background(), "list-records", listRecordsRequest{Domain: "example.com"}, &resp); err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(resp.Records) != 1 || resp.Records[0].ID != "1" {
		t.Fatalf("decoded %+v", resp.Records)
	}

	req := fake.requests[0]
	if got := req.Header.Get("Authorization"); got != "Njalla secret" {
		t.Errorf("Authorization = %q", got)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if req.Method != http.MethodPost {
		t.Errorf("method = %q", req.Method)
	}
	if !strings.Contains(fake.bodies[0], `"jsonrpc":"2.0"`) {
		t.Errorf("request body = %s", fake.bodies[0])
	}
}

func TestCallReturnsAPIError(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(200, `{"jsonrpc":"2.0","error":{"code":400,"message":"Invalid DNS record"},"id":"1"}`, nil),
	}}

	err := newClient("t", fake).call(context.Background(), "add-record", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error %v is not an *APIError", err)
	}
	if apiErr.Code != 400 || apiErr.Message != "Invalid DNS record" {
		t.Errorf("APIError = %+v", apiErr)
	}
	if !strings.Contains(err.Error(), "Invalid DNS record") {
		t.Errorf("message should carry the API text: %v", err)
	}
	if len(fake.requests) != 1 {
		t.Errorf("API errors are deterministic and must not be retried, got %d attempts", len(fake.requests))
	}
}

func TestIsNotFound(t *testing.T) {
	if !IsNotFound(&APIError{Code: 404, Message: "not found"}) {
		t.Error("a 404 APIError should be recognised")
	}
	if !IsNotFound(fmt.Errorf("wrapped: %w", &APIError{Code: 404})) {
		t.Error("a wrapped 404 should be recognised")
	}
	if IsNotFound(&APIError{Code: 400}) {
		t.Error("a 400 is not a not-found")
	}
	if IsNotFound(errors.New("plain")) {
		t.Error("a plain error is not a not-found")
	}
	if IsNotFound(nil) {
		t.Error("nil is not a not-found")
	}
}

func TestCallRetriesServerErrors(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(503, "unavailable", nil),
		response(500, "boom", nil),
		response(200, `{"jsonrpc":"2.0","result":{},"id":"1"}`, nil),
	}}

	if err := fastRetries(newClient("t", fake)).call(context.Background(), "list-domains", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(fake.requests) != 3 {
		t.Errorf("expected 3 attempts, got %d", len(fake.requests))
	}
}

func TestCallRetriesNetworkErrors(t *testing.T) {
	fake := &fakeHTTP{
		errs: []error{errors.New("connection reset"), nil},
		responses: []*http.Response{
			nil,
			response(200, `{"jsonrpc":"2.0","result":{},"id":"1"}`, nil),
		},
	}

	if err := fastRetries(newClient("t", fake)).call(context.Background(), "list-domains", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(fake.requests) != 2 {
		t.Errorf("expected 2 attempts, got %d", len(fake.requests))
	}
}

func TestCallDoesNotRetryClientErrors(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(403, `{"detail":"forbidden"}`, nil),
	}}

	err := fastRetries(newClient("t", fake)).call(context.Background(), "list-domains", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(fake.requests) != 1 {
		t.Errorf("expected 1 attempt, got %d", len(fake.requests))
	}
	// The body explains the rejection, so it belongs in the message.
	if !strings.Contains(err.Error(), "forbidden") {
		t.Errorf("error should include the response body: %v", err)
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("error should include the status: %v", err)
	}
}

func TestCallHonoursRetryAfter(t *testing.T) {
	header := make(http.Header)
	header.Set("Retry-After", "0")
	fake := &fakeHTTP{responses: []*http.Response{
		response(429, "slow down", header),
		response(200, `{"jsonrpc":"2.0","result":{},"id":"1"}`, nil),
	}}

	start := time.Now()
	c := newClient("t", fake)
	c.retryConfig = RetryConfig{MaxRetries: 2, BaseDelay: 30 * time.Second, MaxDelay: time.Minute}
	if err := c.call(context.Background(), "list-domains", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	// The server asked for no delay, which must win over the long backoff.
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waited %v; Retry-After was not honoured", elapsed)
	}
	if len(fake.requests) != 2 {
		t.Errorf("expected 2 attempts, got %d", len(fake.requests))
	}
}

func TestRetryAfterParsing(t *testing.T) {
	cases := []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 0, false},
		{"5", 5 * time.Second, true},
		{"0", 0, true},
		{"not-a-number", 0, false},
	}

	for _, tc := range cases {
		header := make(http.Header)
		if tc.value != "" {
			header.Set("Retry-After", tc.value)
		}
		got, ok := retryAfter(&http.Response{Header: header})
		if ok != tc.ok || got != tc.want {
			t.Errorf("retryAfter(%q) = (%v, %v), want (%v, %v)", tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCallGivesUpAfterMaxRetries(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(500, "a", nil), response(500, "b", nil),
		response(500, "c", nil), response(500, "d", nil),
	}}

	err := fastRetries(newClient("t", fake)).call(context.Background(), "list-domains", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(fake.requests) != 4 {
		t.Errorf("expected 4 attempts (1 + 3 retries), got %d", len(fake.requests))
	}
	if !strings.Contains(err.Error(), "giving up") {
		t.Errorf("error = %v", err)
	}
}

func TestCallHonoursContextCancellation(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(500, "boom", nil),
		response(200, `{"jsonrpc":"2.0","result":{},"id":"1"}`, nil),
	}}

	ctx, cancel := context.WithCancel(context.Background())
	c := newClient("t", fake)
	c.retryConfig = RetryConfig{MaxRetries: 2, BaseDelay: 10 * time.Second, MaxDelay: time.Minute}

	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	err := c.call(ctx, "list-domains", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want it to wrap context.Canceled", err)
	}
}

func TestCallRejectsMalformedJSON(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(200, `not json`, nil), response(200, `not json`, nil),
		response(200, `not json`, nil), response(200, `not json`, nil),
	}}

	err := fastRetries(newClient("t", fake)).call(context.Background(), "list-domains", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "not json") {
		t.Errorf("error should quote the body: %v", err)
	}
}

func TestNewClientUsesDefaultHTTPClient(t *testing.T) {
	c := newClient("t", nil)
	if c.httpClient == nil {
		t.Fatal("expected a default HTTP client")
	}
	if _, ok := c.httpClient.(*http.Client); !ok {
		t.Errorf("default client is %T, want *http.Client", c.httpClient)
	}
}

func TestProviderUsesInjectedHTTPClient(t *testing.T) {
	fake := &fakeHTTP{responses: []*http.Response{
		response(200, `{"jsonrpc":"2.0","result":{"records":[]},"id":"1"}`, nil),
	}}
	p := &Provider{APIToken: "t", HTTPClient: fake}

	if _, err := p.GetRecords(context.Background(), "example.com"); err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(fake.requests) != 1 {
		t.Errorf("expected the injected client to be used, got %d requests", len(fake.requests))
	}
}

func TestCalculateBackoffGrowsAndIsCapped(t *testing.T) {
	cfg := RetryConfig{BaseDelay: 100 * time.Millisecond, MaxDelay: time.Second, RandomFactor: 0}
	first := calculateBackoff(cfg, 0)
	second := calculateBackoff(cfg, 1)
	if second <= first {
		t.Errorf("backoff should grow: %v then %v", first, second)
	}
	if capped := calculateBackoff(cfg, 10); capped != cfg.MaxDelay {
		t.Errorf("backoff = %v, want it capped at %v", capped, cfg.MaxDelay)
	}
}

func TestDefaultRetryConfig(t *testing.T) {
	cfg := DefaultRetryConfig()
	if cfg.MaxRetries < 1 {
		t.Errorf("MaxRetries = %d", cfg.MaxRetries)
	}
	if cfg.MaxDelay < cfg.BaseDelay {
		t.Errorf("MaxDelay %v is below BaseDelay %v", cfg.MaxDelay, cfg.BaseDelay)
	}
}
