// Package mcphttp implements a hardened HTTP, SSE, and stdio MCP (Model
// Context Protocol) client governed by ARES egress and sandbox controls. Stdio
// servers are executed as disposable sandboxed processes when a runner is wired.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/sandbox"
)

var (
	ErrStdioUnavailable = errors.New("mcphttp: stdio execution requires the sandbox runner")
	ErrServerOffline    = errors.New("mcphttp: MCP server is disabled")
)

// ServerConfig describes a registered MCP server.
type ServerConfig struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Transport      string            `json:"transport"` // http, sse, stdio
	Endpoint       string            `json:"endpoint"`
	Command        string            `json:"command,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	WorkDir        string            `json:"workdir,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Enabled        bool              `json:"enabled"`
	Headers        map[string]string `json:"headers,omitempty"`
	AllowedAgents  []string          `json:"allowed_agents,omitempty"`
	Description    string            `json:"description,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// ToolDescriptor represents a tool discovered from an MCP server.
type ToolDescriptor struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// Client invokes JSON-RPC 2.0 methods over HTTP/SSE MCP endpoints.
type Client struct {
	httpClient *http.Client
	seq        atomic.Int64
	policy     sandbox.Policy
	runner     *sandbox.Runner
}

// NewClient constructs a hardened MCP client enforcing egress controls.
func NewClient(gov *egress.Governor) *Client {
	if gov == nil {
		gov = egress.NewGovernor(egress.Config{})
	}
	return &Client{
		httpClient: gov.NewClient(false), // MCP servers must not hit loopback/metadata/private IPs
	}
}

// SetSandbox wires the execution policy and runner used for stdio MCP servers.
func (c *Client) SetSandbox(policy sandbox.Policy, runner *sandbox.Runner) {
	c.policy = policy
	c.runner = runner
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// ListTools queries tools/list on an enabled HTTP or SSE MCP server.
func (c *Client) ListTools(ctx context.Context, srv ServerConfig) ([]ToolDescriptor, error) {
	res, err := c.Call(ctx, srv, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []ToolDescriptor `json:"tools"`
	}
	if err := json.Unmarshal(res, &parsed); err != nil {
		return nil, fmt.Errorf("mcphttp: decode tools/list: %w", err)
	}
	return parsed.Tools, nil
}

// CallTool invokes tools/call with parameterized arguments.
func (c *Client) CallTool(ctx context.Context, srv ServerConfig, toolName string, args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	res, err := c.Call(ctx, srv, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": args,
	})
	if err != nil {
		return "", err
	}
	return string(res), nil
}

// Call sends a JSON-RPC 2.0 request to an HTTP or SSE MCP endpoint.
func (c *Client) Call(ctx context.Context, srv ServerConfig, method string, params any) (json.RawMessage, error) {
	if !srv.Enabled {
		return nil, ErrServerOffline
	}
	switch strings.ToLower(srv.Transport) {
	case "stdio":
		return c.callStdio(ctx, srv, method, params)
	case "sse":
		return c.callSSE(ctx, srv, method, params)
	case "http":
	default:
		return nil, fmt.Errorf("mcphttp: unsupported transport %q", srv.Transport)
	}
	reqBody, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      c.seq.Add(1),
		Method:  method,
		Params:  params,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range srv.Headers {
		req.Header.Set(k, v)
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return nil, fmt.Errorf("mcphttp: HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(msg)))
	}
	var raw []byte
	if strings.Contains(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
		raw, err = readFirstSSEData(res.Body)
	} else {
		raw, err = io.ReadAll(io.LimitReader(res.Body, 2<<20))
	}
	if err != nil {
		return nil, err
	}
	var rpcResp rpcResponse
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return nil, fmt.Errorf("mcphttp: decode response: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("mcphttp: RPC error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

func readFirstSSEData(r io.Reader) ([]byte, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 2<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "data:") {
			return []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), nil
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("mcphttp: SSE stream ended without data frame")
}

// callStdio runs a stdio MCP server inside the ARES sandbox (a disposable
// hardened container in required mode) and exchanges newline-delimited
// JSON-RPC messages for one request.
func (c *Client) callStdio(ctx context.Context, srv ServerConfig, method string, params any) (json.RawMessage, error) {
	if strings.TrimSpace(srv.Command) == "" {
		return nil, errors.New("mcphttp: stdio server requires command")
	}
	if c.runner == nil || len(c.policy.SandboxMode) == 0 {
		return nil, ErrStdioUnavailable
	}
	id := c.seq.Add(1)
	lines := []any{
		rpcRequest{JSONRPC: "2.0", ID: id, Method: "initialize", Params: map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "ares-x", "version": "1.0.0"},
		}},
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		rpcRequest{JSONRPC: "2.0", ID: id + 1000000, Method: method, Params: params},
	}
	var in bytes.Buffer
	for _, l := range lines {
		b, _ := json.Marshal(l)
		in.Write(b)
		in.WriteByte('\n')
	}
	argv := append([]string{srv.Command}, srv.Args...)
	timeout := srv.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}
	res, err := c.runner.ExecStdio(ctx, sandbox.ExecRequest{
		TaskID:  "mcp-" + srv.Name,
		Tool:    "mcp:" + srv.Name,
		Argv:    argv,
		Env:     srv.Env,
		Dir:     srv.WorkDir,
		Timeout: time.Duration(timeout) * time.Second,
	}, in.Bytes())
	if err != nil {
		return nil, err
	}
	reqID := id + 1000000
	sc := bufio.NewScanner(strings.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rr rpcResponse
		if err := json.Unmarshal([]byte(line), &rr); err != nil {
			continue
		}
		if rr.ID != reqID && rr.ID != id {
			continue
		}
		if rr.ID == id && method != "initialize" {
			// Initialization response; keep reading for the actual request.
			if rr.Error != nil {
				return nil, fmt.Errorf("mcphttp: initialize error %d: %s", rr.Error.Code, rr.Error.Message)
			}
			continue
		}
		if rr.Error != nil {
			return nil, fmt.Errorf("mcphttp: RPC error %d: %s", rr.Error.Code, rr.Error.Message)
		}
		return rr.Result, nil
	}
	msg := strings.TrimSpace(res.Stderr)
	if msg == "" {
		msg = "no JSON-RPC response on stdout"
	}
	return nil, fmt.Errorf("mcphttp: stdio call failed (exit=%d): %s", res.ExitCode, msg)
}

// callSSE performs the MCP SSE handshake: open a long-lived GET stream, wait for
// the server's session endpoint event, POST the JSON-RPC request to that
// endpoint, and correlate the response message by ID. The session endpoint must
// stay on the same scheme/host as the registered server to prevent redirect
// abuse, and all HTTP still flows through the governed egress client.
func (c *Client) callSSE(ctx context.Context, srv ServerConfig, method string, params any) (json.RawMessage, error) {
	timeout := srv.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	base, err := url.Parse(srv.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("mcphttp: invalid SSE endpoint: %w", err)
	}
	getReq, err := http.NewRequestWithContext(runCtx, http.MethodGet, srv.Endpoint, nil)
	if err != nil {
		return nil, err
	}
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Cache-Control", "no-cache")
	for k, v := range srv.Headers {
		getReq.Header.Set(k, v)
	}
	stream, err := c.httpClient.Do(getReq)
	if err != nil {
		return nil, err
	}
	defer stream.Body.Close()
	if stream.StatusCode < 200 || stream.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(stream.Body, 512))
		return nil, fmt.Errorf("mcphttp: SSE HTTP %d: %s", stream.StatusCode, strings.TrimSpace(string(msg)))
	}

	reqID := c.seq.Add(1)
	type parsedEvent struct {
		event string
		data  string
	}
	events := make(chan parsedEvent, 32)
	readErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(io.LimitReader(stream.Body, 8<<20))
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		event, data := "", ""
		for sc.Scan() {
			line := sc.Text()
			trim := strings.TrimRight(line, "\r")
			if trim == "" {
				if data != "" {
					select {
					case events <- parsedEvent{event: event, data: data}:
					case <-runCtx.Done():
						return
					}
				}
				event, data = "", ""
				continue
			}
			if strings.HasPrefix(trim, "event:") {
				event = strings.TrimSpace(strings.TrimPrefix(trim, "event:"))
			} else if strings.HasPrefix(trim, "data:") {
				chunk := strings.TrimSpace(strings.TrimPrefix(trim, "data:"))
				if data == "" {
					data = chunk
				} else {
					data += "\n" + chunk
				}
			}
		}
		if err := sc.Err(); err != nil {
			readErr <- err
		} else {
			readErr <- io.EOF
		}
	}()

	var sessionEndpoint string
	// Wait for endpoint event (some servers first emit an initialize/hello
	// message; accept endpoint from any event carrying a URL/path in data).
	deadline := time.NewTimer(time.Duration(timeout) * time.Second)
	defer deadline.Stop()
	for sessionEndpoint == "" {
		select {
		case <-runCtx.Done():
			return nil, runCtx.Err()
		case <-deadline.C:
			return nil, errors.New("mcphttp: timed out waiting for SSE session endpoint")
		case err := <-readErr:
			return nil, fmt.Errorf("mcphttp: SSE stream ended before endpoint event: %w", err)
		case ev := <-events:
			if strings.EqualFold(ev.event, "endpoint") || strings.HasPrefix(ev.data, "/") || strings.HasPrefix(ev.data, "http") {
				if strings.EqualFold(ev.event, "endpoint") || !strings.HasPrefix(strings.TrimSpace(ev.data), "{") {
					sessionEndpoint = strings.TrimSpace(ev.data)
				}
			}
		}
	}
	sessionURL, err := base.Parse(sessionEndpoint)
	if err != nil {
		return nil, fmt.Errorf("mcphttp: invalid SSE session endpoint: %w", err)
	}
	if !strings.EqualFold(sessionURL.Scheme, base.Scheme) || !strings.EqualFold(sessionURL.Host, base.Host) {
		return nil, fmt.Errorf("mcphttp: SSE session endpoint %q must stay on the registered server host", sessionURL.String())
	}

	reqBody, _ := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: reqID, Method: method, Params: params})
	postReq, err := http.NewRequestWithContext(runCtx, http.MethodPost, sessionURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range srv.Headers {
		postReq.Header.Set(k, v)
	}
	postRes, err := c.httpClient.Do(postReq)
	if err != nil {
		return nil, err
	}
	defer postRes.Body.Close()
	if postRes.StatusCode < 200 || postRes.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(postRes.Body, 512))
		return nil, fmt.Errorf("mcphttp: SSE POST HTTP %d: %s", postRes.StatusCode, strings.TrimSpace(string(msg)))
	}
	// Some servers answer synchronously with application/json despite SSE setup.
	if strings.Contains(strings.ToLower(postRes.Header.Get("Content-Type")), "application/json") {
		raw, _ := io.ReadAll(io.LimitReader(postRes.Body, 2<<20))
		var rr rpcResponse
		if err := json.Unmarshal(raw, &rr); err == nil {
			if rr.Error != nil {
				return nil, fmt.Errorf("mcphttp: RPC error %d: %s", rr.Error.Code, rr.Error.Message)
			}
			if rr.ID == reqID {
				return rr.Result, nil
			}
		}
	}
	for {
		select {
		case <-runCtx.Done():
			return nil, runCtx.Err()
		case err := <-readErr:
			return nil, fmt.Errorf("mcphttp: SSE stream ended before response: %w", err)
		case ev := <-events:
			data := strings.TrimSpace(ev.data)
			if !strings.HasPrefix(data, "{") {
				continue
			}
			var rr rpcResponse
			if err := json.Unmarshal([]byte(data), &rr); err != nil {
				continue
			}
			if rr.ID != reqID {
				continue
			}
			if rr.Error != nil {
				return nil, fmt.Errorf("mcphttp: RPC error %d: %s", rr.Error.Code, rr.Error.Message)
			}
			return rr.Result, nil
		}
	}
}
