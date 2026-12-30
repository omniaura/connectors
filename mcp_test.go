package connectors_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omniaura/connectors"
	"github.com/omniaura/go-kit/errs"
	"github.com/rs/zerolog"
)

func mcpTestManifest(baseURL string) connectors.Manifest {
	minLevel := 0.0
	maxLevel := 254.0
	return connectors.Manifest{
		Slug:      "smarthome",
		Name:      "Smart Home",
		Transport: connectors.TransportMCP,
		BaseURL:   baseURL,
		Auth: connectors.Auth{
			Type: connectors.AuthOAuth2,
			OAuth2: &connectors.OAuth2Config{
				AuthorizeURL: "https://accounts.example/auth",
				TokenURL:     "https://oauth2.example/token",
				Scopes:       []string{"home.readwrite"},
				PKCE:         true,
			},
		},
		Check: &connectors.Check{MCPTool: "list_homes"},
		MCP: &connectors.MCPConfig{
			Path: "/mcp",
			Tools: []connectors.MCPTool{
				{
					Name:        "list_homes",
					MCPTool:     "list_homes",
					Description: "List homes.",
					ReadOnly:    true,
				},
				{
					Name:        "set_brightness",
					MCPTool:     "run_home_actions",
					Description: "Set brightness.",
					ReadOnly:    false,
					Arguments: []connectors.MCPArg{
						{Name: "device_id", Type: "string", Required: true, Target: "homeActionRequests[0].id"},
						{Name: "level", Type: "integer", Required: true, Minimum: &minLevel, Maximum: &maxLevel, Target: "homeActionRequests[0].parameters.level"},
						{
							Name:    "with_on_off",
							Type:    "boolean",
							Default: true,
							Target:  "homeActionRequests[0].command",
							ValueMap: map[string]any{
								"true":  "LevelControl.MoveToLevelWithOnOff",
								"false": "LevelControl.MoveToLevel",
							},
						},
					},
				},
				{
					Name:                 "lock_door",
					MCPTool:              "run_home_actions",
					Description:          "Lock door.",
					ReadOnly:             false,
					RequiresConfirmation: true,
					Static: map[string]any{
						"homeActionRequests[0].command": "DoorLock.LockDoor",
					},
					Arguments: []connectors.MCPArg{
						{Name: "device_id", Type: "string", Required: true, Target: "homeActionRequests[0].id"},
					},
				},
			},
		},
	}
}

func TestMCPManifestValidation(t *testing.T) {
	bad := []string{
		"slug: ok\ntransport: unknown\nspec: x\nauth: {type: none}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: bearer}\n",
		"slug: ok\ntransport: mcp\nspec: x\nbase_url: https://x.example\nauth: {type: bearer}\nmcp: {tools: [{name: a, mcp_tool: b, description: d}]}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: bearer}\nmcp: {path: ../evil, tools: [{name: a, mcp_tool: b, description: d}]}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: bearer}\nmcp: {tools: [{name: a, mcp_tool: b, description: d, arguments: [{name: x, type: string, value_map: {on: On}}]}]}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: bearer}\nmcp: {tools: [{name: a, mcp_tool: b, description: d, require_any_of: [missing]}]}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: oauth2}\nmcp: {tools: [{name: a, mcp_tool: b, description: d}]}\n",
		"slug: ok\ntransport: mcp\nbase_url: https://x.example\nauth: {type: bearer}\ncheck: {path: /health}\nmcp: {tools: [{name: a, mcp_tool: b, description: d}]}\n",
	}
	for _, src := range bad {
		if _, err := connectors.ParseManifest([]byte(src)); err == nil {
			t.Errorf("accepted invalid mcp manifest:\n%s", src)
		}
	}
}

func TestMCPStreamableHTTPJSONAndSSE(t *testing.T) {
	var useSSE atomic.Bool
	var lastRPC map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"status":"UNAUTHENTICATED","message":"Invalid credentials"}}`)
			return
		}
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			t.Errorf("missing SSE Accept header: %q", r.Header.Get("Accept"))
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &lastRPC)

		if useSSE.Load() {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, ": keepalive\n\n")
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n")
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"structures\\\":[{\\\"structureId\\\":\\\"s1\\\",\\\"displayName\\\":\\\"Home\\\"}]}\"}]}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"structures":[{"structureId":"s1","displayName":"Home"}]}}}`)
	}))
	defer srv.Close()

	c, err := connectors.Load(context.Background(), mcpTestManifest(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	creds := connectors.Credentials{"access_token": "tok-1"}

	// JSON response.
	r, err := c.Execute(context.Background(), creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`))
	if err != nil || !r.OK() || !strings.Contains(r.String(), `"structureId":"s1"`) {
		t.Fatalf("json response: err=%v r=%+v", err, r)
	}

	// SSE response (skips keepalive and notification frames, matches id 1).
	useSSE.Store(true)
	r, err = c.Execute(context.Background(), creds, "SMARTHOME_LIST_HOMES", nil)
	if err != nil || !r.OK() || !strings.Contains(r.String(), `"displayName":"Home"`) {
		t.Fatalf("sse response: err=%v r=%+v", err, r)
	}

	// Check uses check.mcp_tool (list_homes).
	if err := c.Check(context.Background(), creds); err != nil {
		t.Fatalf("check valid token: %v", err)
	}
	if err := c.Check(context.Background(), connectors.Credentials{"access_token": "bad"}); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("check invalid token: %v", err)
	}
}

func TestMCPHostConfirmationEnforcement(t *testing.T) {
	var upstreamCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ok":true}}}`)
	}))
	defer srv.Close()

	creds := connectors.Credentials{"access_token": "tok-1"}
	ctx := context.Background()

	c, err := connectors.Load(ctx, mcpTestManifest(srv.URL))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without host confirmation: rejected before hitting upstream.
	if _, err := c.Execute(ctx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1"}`)); !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("unconfirmed lock must fail with ErrConfirmationRequired, got %v", err)
	}
	// 2. Model-supplied confirmation flag is rejected as unknown argument (and never satisfies host check).
	if _, err := c.Execute(ctx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1","confirm":true}`)); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("model-supplied confirm flag must be rejected, got %v", err)
	}
	// 3. Context confirmation for a different tool does not authorize lock_door.
	wrongCtx := connectors.WithToolConfirmation(ctx, "SMARTHOME_SET_BRIGHTNESS")
	if _, err := c.Execute(wrongCtx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1"}`)); !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("wrong-tool confirmation must fail, got %v", err)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("unconfirmed lock attempts reached upstream %d times", upstreamCalls.Load())
	}

	// 4. Context confirmation for exact tool name allows execution.
	okCtx := connectors.WithToolConfirmation(ctx, "SMARTHOME_LOCK_DOOR")
	r, err := c.Execute(okCtx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1"}`))
	if err != nil || !r.OK() {
		t.Fatalf("host-confirmed lock failed: %v %+v", err, r)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", upstreamCalls.Load())
	}

	// 5. Confirmer callback declining blocks execution even if context confirmation is set.
	denied := errors.New("user clicked cancel")
	cDeny, err := connectors.Load(ctx, mcpTestManifest(srv.URL), connectors.WithConfirmer(func(_ context.Context, req connectors.ConfirmationRequest) error {
		if req.Tool != "SMARTHOME_LOCK_DOOR" || req.Connector != "smarthome" {
			t.Errorf("unexpected confirmation request: %+v", req)
		}
		return denied
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cDeny.Execute(okCtx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1"}`)); !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("declined confirmer must fail with ErrConfirmationRequired, got %v", err)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("declined lock reached upstream (calls=%d)", upstreamCalls.Load())
	}

	// 6. Confirmer callback approving allows execution.
	cAllow, err := connectors.Load(ctx, mcpTestManifest(srv.URL), connectors.WithConfirmer(func(_ context.Context, req connectors.ConfirmationRequest) error {
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := cAllow.Execute(ctx, creds, "SMARTHOME_LOCK_DOOR", json.RawMessage(`{"device_id":"lock1"}`)); err != nil || !r.OK() {
		t.Fatalf("approved confirmer lock failed: %v %+v", err, r)
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", upstreamCalls.Load())
	}
}

func TestMCPGuaranteesValidationNoRetryRedirectsCookiesBoundsAndErrors(t *testing.T) {
	var calls atomic.Int32
	var mode atomic.Value
	mode.Store("503")

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("MCP request followed cross-host redirect")
	}))
	defer other.Close()

	var sawCookie atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if _, err := r.Cookie("mcp_sid"); err == nil {
			sawCookie.Store(true)
		}
		http.SetCookie(w, &http.Cookie{Name: "mcp_sid", Value: "u1", Path: "/"})
		switch mode.Load().(string) {
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"unavailable"}`)
		case "redirect":
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
		case "large":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"`+strings.Repeat("z", 5000)+`"}]}}`)
		case "429":
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"status":"RESOURCE_EXHAUSTED","message":"Rate limit exceeded"}}`)
		case "rpc_rate_limit":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"RESOURCE_EXHAUSTED: too many requests"}}`)
		case "subscription":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"PERMISSION_DENIED: An active Google Home Premium Advanced subscription is required."}]}}`)
		case "revoked_scope":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"status":"PERMISSION_DENIED","message":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}}`)
		case "ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ok":true}}}`)
		}
	}))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	c, err := connectors.Load(context.Background(), mcpTestManifest(srv.URL),
		connectors.WithHTTPClient(&http.Client{Jar: jar}),
		connectors.WithMaxResponseBytes(1000))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	creds := connectors.Credentials{"access_token": "tok-1"}

	// Validation checks reject bad args before sending.
	for name, args := range map[string]string{
		"missing required": `{"device_id":"d1"}`,
		"empty device_id":  `{"device_id":"   ","level":50}`,
		"float for int":    `{"device_id":"d1","level":50.5}`,
		"above max":        `{"device_id":"d1","level":255}`,
		"below min":        `{"device_id":"d1","level":-1}`,
		"unknown arg":      `{"device_id":"d1","level":50,"extra":1}`,
	} {
		if _, err := c.Execute(ctx, creds, "SMARTHOME_SET_BRIGHTNESS", json.RawMessage(args)); !connectors.ErrInvalidArguments.Is(err) {
			t.Fatalf("%s: expected ErrInvalidArguments, got %v", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid arguments reached upstream %d times", calls.Load())
	}

	// Failed write is never retried.
	r, err := c.Execute(ctx, creds, "SMARTHOME_SET_BRIGHTNESS", json.RawMessage(`{"device_id":"d1","level":100}`))
	if err != nil || r.Status != http.StatusServiceUnavailable {
		t.Fatalf("503 write: err=%v r=%+v", err, r)
	}
	if calls.Load() != 1 {
		t.Fatalf("failed MCP write was sent %d times, want 1", calls.Load())
	}

	// Cross-host redirect is returned, not followed.
	mode.Store("redirect")
	r, err = c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`))
	if err != nil || r.Status != http.StatusFound {
		t.Fatalf("redirect: err=%v r=%+v", err, r)
	}

	// Large response is bounded and marked truncated.
	mode.Store("large")
	r, err = c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`))
	if err != nil || !r.Truncated || len(r.Body) != 1000 {
		t.Fatalf("large: err=%v truncated=%v len=%d", err, r.Truncated, len(r.Body))
	}

	// HTTP 429 rate-limit surfaces ErrRateLimited with RetryAfter.
	mode.Store("429")
	_, err = c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`))
	if !connectors.ErrRateLimited.Is(err) {
		t.Fatalf("429: got %v", err)
	}
	if d, ok := errs.RetryAfterOf(err); !ok || d != 12*time.Second {
		t.Fatalf("RetryAfter = %v (%v), want 12s", d, ok)
	}

	// JSON-RPC RESOURCE_EXHAUSTED surfaces ErrRateLimited.
	mode.Store("rpc_rate_limit")
	if _, err := c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrRateLimited.Is(err) {
		t.Fatalf("rpc rate limit: got %v", err)
	}

	// Missing Google Home Premium subscription surfaces ErrSubscriptionRequired.
	mode.Store("subscription")
	if _, err := c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrSubscriptionRequired.Is(err) {
		t.Fatalf("subscription: got %v", err)
	}

	// Insufficient OAuth scope surfaces ErrAuthRevoked.
	mode.Store("revoked_scope")
	if _, err := c.Execute(ctx, creds, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("revoked scope: got %v", err)
	}

	// Per-user isolation: cookies are not shared across callers.
	mode.Store("ok")
	for _, tok := range []string{"user-a-tok", "user-b-tok"} {
		if _, err := c.Execute(ctx, connectors.Credentials{"access_token": tok}, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if sawCookie.Load() {
		t.Fatal("cookie set for one user leaked to another user's MCP call")
	}
}

func TestMCPTransportErrorDoesNotLeakAccessToken(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	addr := dead.URL
	dead.Close()

	const secretTok = "ya29_secret_mcp_token_do_not_log"
	c, err := connectors.Load(context.Background(), mcpTestManifest(addr))
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	ctx := zerolog.New(&logged).WithContext(context.Background())
	var recorded []string
	errs.AddSink(errs.SinkFunc(func(_ context.Context, r errs.Record) {
		b, _ := json.Marshal(r)
		recorded = append(recorded, string(b)+" "+r.Detail())
	}))
	t.Cleanup(errs.ResetSinks)

	_, execErr := c.Execute(ctx, connectors.Credentials{"access_token": secretTok}, "SMARTHOME_LIST_HOMES", json.RawMessage(`{}`))
	checkErr := c.Check(ctx, connectors.Credentials{"access_token": secretTok})
	if !connectors.ErrRequestFailed.Is(execErr) || !connectors.ErrCheckUnavailable.Is(checkErr) {
		t.Fatalf("exec=%v check=%v", execErr, checkErr)
	}
	for _, err := range []error{execErr, checkErr} {
		var e *errs.Error
		if !errors.As(err, &e) {
			t.Fatalf("not *errs.Error: %v", err)
		}
		e.Record(true).Emit("test")
		diag, _ := json.Marshal(errs.Diagnose(e))
		seen := err.Error() + " " + e.Detail() + " " + fmt.Sprint(e.Attrs()) + " " + string(diag)
		if strings.Contains(seen, secretTok) {
			t.Fatalf("token leaked into error details: %s", seen)
		}
	}
	if strings.Contains(logged.String(), secretTok) || strings.Contains(strings.Join(recorded, "\n"), secretTok) {
		t.Fatalf("token leaked into logs/records")
	}
}
