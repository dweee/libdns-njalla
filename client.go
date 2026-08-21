package njalla

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"strconv"
	"time"
)

const apiEndpoint = "https://njal.la/api/1/"

// HTTPClient is the subset of [http.Client] used by this package. Providing a
// custom implementation is useful for tests and for callers that need control
// over transports, proxies, or timeouts.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// clientInterface is the internal seam between [Provider] and the Njalla API,
// so provider logic can be tested without HTTP.
type clientInterface interface {
	call(ctx context.Context, method string, params, result any) error
}

// APIError is returned when Njalla reports a JSON-RPC error. Callers can use
// [errors.As] to inspect the code, and [IsNotFound] to detect the specific
// "not found" response that remove-record returns when nothing matched.
type APIError struct {
	Code    int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("njalla API error %d: %s", e.Code, e.Message)
}

// IsNotFound reports whether err is a Njalla 404. The remove-record method
// returns this when no record matched the supplied fields, which the libdns
// RecordDeleter contract requires us to treat as "nothing to do" rather than
// as a failure.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == 404
}

// RetryConfig controls how transient failures are retried.
type RetryConfig struct {
	MaxRetries   int
	BaseDelay    time.Duration
	MaxDelay     time.Duration
	RandomFactor float64
}

// DefaultRetryConfig returns the retry policy used when none is configured.
// libdns asks implementations to recover from connection errors, 5xx, and 429
// without adding substantial latency, so the ceiling is deliberately low.
func DefaultRetryConfig() RetryConfig {
	return RetryConfig{
		MaxRetries:   3,
		BaseDelay:    100 * time.Millisecond,
		MaxDelay:     2 * time.Second,
		RandomFactor: 0.5,
	}
}

type client struct {
	token       string
	httpClient  HTTPClient
	retryConfig RetryConfig
}

func newClient(token string, httpClient HTTPClient) *client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &client{
		token:       token,
		httpClient:  httpClient,
		retryConfig: DefaultRetryConfig(),
	}
}

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
	ID      string `json:"id,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
	ID      string          `json:"id,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// retryableStatus reports whether an HTTP status is worth retrying.
func retryableStatus(statusCode int) bool {
	return statusCode >= 500 || statusCode == http.StatusTooManyRequests
}

// calculateBackoff returns the delay before the given retry attempt, applying
// exponential growth plus jitter and capping at MaxDelay.
func calculateBackoff(config RetryConfig, attempt int) time.Duration {
	delay := float64(config.BaseDelay) * math.Pow(2, float64(attempt))
	delay += rand.Float64() * config.RandomFactor * delay
	if delay > float64(config.MaxDelay) {
		delay = float64(config.MaxDelay)
	}
	return time.Duration(delay)
}

// retryAfter returns the delay requested by a Retry-After header, if any.
// Njalla rate-limits, and honouring the server's own figure beats guessing.
func retryAfter(resp *http.Response) (time.Duration, bool) {
	value := resp.Header.Get("Retry-After")
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second, true
	}
	if when, err := http.ParseTime(value); err == nil {
		if d := time.Until(when); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// sleep waits for d, returning early with an error if ctx is cancelled.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("context cancelled during retry backoff: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// call performs a JSON-RPC request against the Njalla API, decoding the result
// into result when it is non-nil. API-level failures are returned as *APIError
// and are never retried, since they are deterministic.
func (c *client) call(ctx context.Context, method string, params, result any) error {
	req := jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
		ID:      "1",
	}

	reqBody, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	var lastErr error

	for attempt := 0; attempt <= c.retryConfig.MaxRetries; attempt++ {
		if attempt > 0 {
			delay := calculateBackoff(c.retryConfig, attempt-1)
			if override, ok := lastRetryAfter(lastErr); ok {
				delay = override
			}
			if err := sleep(ctx, delay); err != nil {
				return err
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, apiEndpoint, bytes.NewReader(reqBody))
		if err != nil {
			return fmt.Errorf("creating request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "application/json")
		httpReq.Header.Set("Authorization", "Njalla "+c.token)

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			// Do not retry if the context is what failed.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("making request: %w", err)
			}
			lastErr = fmt.Errorf("making request: %w", err)
			continue
		}

		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("reading response body: %w", readErr)
			continue
		}

		if resp.StatusCode >= 400 {
			httpErr := &httpStatusError{
				status: resp.StatusCode,
				body:   snippet(body),
			}
			if delay, ok := retryAfter(resp); ok {
				httpErr.retryAfter = &delay
			}
			lastErr = httpErr
			if retryableStatus(resp.StatusCode) {
				continue
			}
			return lastErr
		}

		var jsonResp jsonRPCResponse
		if err := json.Unmarshal(body, &jsonResp); err != nil {
			lastErr = fmt.Errorf("unmarshaling response %q: %w", snippet(body), err)
			continue
		}

		if jsonResp.Error != nil {
			// API-level errors are deterministic; retrying cannot help.
			return &APIError{Code: jsonResp.Error.Code, Message: jsonResp.Error.Message}
		}

		if result != nil && len(jsonResp.Result) > 0 {
			if err := json.Unmarshal(jsonResp.Result, result); err != nil {
				return fmt.Errorf("unmarshaling result: %w", err)
			}
		}

		return nil
	}

	return fmt.Errorf("giving up after %d attempts: %w", c.retryConfig.MaxRetries+1, lastErr)
}

// httpStatusError is a transport-level failure that carries the response body
// so the caller can see why the request was rejected.
type httpStatusError struct {
	status     int
	body       string
	retryAfter *time.Duration
}

func (e *httpStatusError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, e.body)
}

// lastRetryAfter extracts a server-requested delay from a previous attempt.
func lastRetryAfter(err error) (time.Duration, bool) {
	var httpErr *httpStatusError
	if errors.As(err, &httpErr) && httpErr.retryAfter != nil {
		return *httpErr.retryAfter, true
	}
	return 0, false
}

// snippet trims a response body to something reasonable for an error message.
func snippet(body []byte) string {
	const max = 256
	s := string(bytes.TrimSpace(body))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
