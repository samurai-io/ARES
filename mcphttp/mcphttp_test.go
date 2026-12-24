package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/sandbox"
)

func TestHTTPAndSSETransports(t *testing.T) {
	// HTTP JSON-RPC MCP server.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"http_tool","description":"via http"}]}}`))
		case "tools/call":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	}))
	defer httpSrv.Close()

	c := NewClient(nil)
	c.httpClient = httpSrv.Client()
	tools, err := c.ListTools(context.Background(), ServerConfig{Name: "h", Transport: "http", Endpoint: httpSrv.URL, Enabled: true})
	if err != nil || len(tools) != 1 || tools[0].Name != "http_tool" {
		t.Fatalf("HTTP ListTools = %+v, %v", tools, err)
	}
	out, err := c.CallTool(context.Background(), ServerConfig{Name: "h", Transport: "http", Endpoint: httpSrv.URL, Enabled: true}, "http_tool", map[string]any{"a": 1})
	if err != nil || !strings.Contains(out, "ok") {
		t.Fatalf("HTTP CallTool = %q, %v", out, err)
	}

	// SSE MCP server: GET stream emits endpoint event, POST returns JSON.
	var sseURL string
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /messages?session=abc\n\n")
			fl.Flush()
			<-r.Context().Done()
		case "/messages":
			var req rpcRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"sse_tool","description":"via sse"}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()
	sseURL = sseSrv.URL + "/sse"
	c2 := NewClient(nil)
	c2.httpClient = sseSrv.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err = c2.ListTools(ctx, ServerConfig{Name: "s", Transport: "sse", Endpoint: sseURL, Enabled: true, TimeoutSeconds: 3})
	if err != nil || len(tools) != 1 || tools[0].Name != "sse_tool" {
		t.Fatalf("SSE ListTools = %+v, %v", tools, err)
	}

	// Disabled server is refused before any network access.
	if _, err := c.ListTools(context.Background(), ServerConfig{Name: "off", Transport: "http", Endpoint: "https://example.org", Enabled: false}); err == nil {
		t.Fatal("expected disabled server error")
	}
}

func TestStdioTransportRunsUnderSandboxPolicy(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "mcp.py")
	code := `import sys, json
for line in sys.stdin:
    try:
        req = json.loads(line)
    except Exception:
        continue
    if 'id' not in req:
        continue
    m = req.get('method')
    if m == 'tools/list':
        res = {'tools': [{'name': 'echo', 'description': 'echo tool'}]}
    elif m == 'tools/call':
        msg = (req.get('params') or {}).get('arguments', {}).get('msg', '')
        res = {'content': [{'type': 'text', 'text': msg}]}
    else:
        res = {}
    print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': res}), flush=True)
`
	if err := os.WriteFile(script, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicit lab policy for unit test execution; required mode would run the
	// same argv inside a disposable hardened container.
	pol, err := sandbox.LoadPolicyFromEnv(func(k string) string {
		switch k {
		case "ARES_SANDBOX":
			return "off"
		case "ARES_ALLOW_UNISOLATED_DEV":
			return "1"
		case "ARES_LAB_MODE_CONFIRM":
			return sandbox.LabConfirmToken
		case "ARES_WORKSPACE_ROOT":
			return dir
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := sandbox.NewRunner(pol)
	c := NewClient(nil)
	c.SetSandbox(pol, runner)
	srv := ServerConfig{Name: "local", Transport: "stdio", Command: "python3", Args: []string{script}, Enabled: true, TimeoutSeconds: 10}
	tools, err := c.ListTools(context.Background(), srv)
	if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("stdio ListTools = %+v, %v", tools, err)
	}
	out, err := c.CallTool(context.Background(), srv, "echo", map[string]any{"msg": "hello"})
	if err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("stdio CallTool = %q, %v", out, err)
	}
	// Without sandbox wiring stdio is refused even with a command.
	c2 := NewClient(nil)
	if _, err := c2.ListTools(context.Background(), srv); err == nil {
		t.Fatal("expected stdio unavailable without runner")
	}
}
