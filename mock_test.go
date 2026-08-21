package njalla

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
)

// recordedCall is one API call captured by mockClient.
type recordedCall struct {
	Method string
	Params map[string]any
}

// mockClient stands in for the Njalla API. Handlers are registered per method
// and receive the decoded parameters, so tests assert on exactly the JSON that
// would go over the wire, including which fields were omitted.
type mockClient struct {
	mu       sync.Mutex
	handlers map[string]func(params map[string]any) (any, error)
	calls    []recordedCall
}

func newMockClient() *mockClient {
	return &mockClient{handlers: map[string]func(map[string]any) (any, error){}}
}

// on registers the handler for a method.
func (m *mockClient) on(method string, fn func(params map[string]any) (any, error)) *mockClient {
	m.handlers[method] = fn
	return m
}

// reply registers a handler that always returns the same value.
func (m *mockClient) reply(method string, result any) *mockClient {
	return m.on(method, func(map[string]any) (any, error) { return result, nil })
}

// fail registers a handler that always returns the given error.
func (m *mockClient) fail(method string, err error) *mockClient {
	return m.on(method, func(map[string]any) (any, error) { return nil, err })
}

func (m *mockClient) call(ctx context.Context, method string, params, result any) error {
	encoded, err := json.Marshal(params)
	if err != nil {
		return err
	}
	decoded := map[string]any{}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return err
	}

	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{Method: method, Params: decoded})
	handler, ok := m.handlers[method]
	m.mu.Unlock()

	if !ok {
		return fmt.Errorf("mock: no handler for method %q", method)
	}

	value, err := handler(decoded)
	if err != nil {
		return err
	}
	if result == nil || value == nil {
		return nil
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, result)
}

// callsTo returns every recorded call to a method, in order.
func (m *mockClient) callsTo(method string) []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []recordedCall
	for _, c := range m.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

// methodSequence returns the methods called, in order.
func (m *mockClient) methodSequence() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.calls))
	for _, c := range m.calls {
		out = append(out, c.Method)
	}
	return out
}

// newTestProvider returns a Provider wired to a mock client.
func newTestProvider(m *mockClient) *Provider {
	p := &Provider{APIToken: "test-token"}
	p.clientOnce.Do(func() { p.client = m })
	return p
}

// param fetches a parameter from a recorded call.
func param(t *testing.T, c recordedCall, key string) any {
	t.Helper()
	return c.Params[key]
}

// jsonRecord builds an API record payload. Helper for table-driven fixtures
// that mirror what the live Njalla API returns.
func jsonRecord(fields map[string]any) map[string]any { return fields }
