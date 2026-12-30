package manifests_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/omniaura/connectors"
	"github.com/omniaura/connectors/manifests"
)

type recordedMCPCall struct {
	Tool      string
	Arguments map[string]any
}

type mockGoogleHomeServer struct {
	mu           sync.Mutex
	calls        []recordedMCPCall
	validToken   string
	nextError    string
	prohibitLock bool
	srv          *httptest.Server
}

func newMockGoogleHomeServer(t *testing.T, validToken string) *mockGoogleHomeServer {
	t.Helper()
	m := &mockGoogleHomeServer{validToken: validToken}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockGoogleHomeServer) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/token":
		m.handleToken(w, r)
	case "/revoke":
		w.WriteHeader(http.StatusOK)
	case "/mcp":
		m.handleMCP(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *mockGoogleHomeServer) handleToken(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	w.Header().Set("Content-Type", "application/json")
	switch form.Get("grant_type") {
	case "authorization_code":
		if form.Get("code") == "good-code" && form.Get("code_verifier") != "" {
			_, _ = io.WriteString(w, `{"access_token":"`+m.validToken+`","refresh_token":"1//gh-refresh","token_type":"Bearer","expires_in":3600,"scope":"https://www.googleapis.com/auth/home.platform.v2"}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	case "refresh_token":
		if form.Get("refresh_token") == "1//gh-refresh" {
			_, _ = io.WriteString(w, `{"access_token":"ya29.refreshed","token_type":"Bearer","expires_in":3600}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (m *mockGoogleHomeServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	mode := m.nextError
	m.nextError = ""
	validTok := m.validToken
	prohibitLock := m.prohibitLock
	m.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+validTok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":401,"status":"UNAUTHENTICATED","message":"Request had invalid authentication credentials."}}`)
		return
	}
	switch mode {
	case "rate_limit":
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Rate limit exceeded for Home MCP."}}`)
		return
	case "missing_subscription":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"PERMISSION_DENIED: An active Google Home Premium Advanced subscription is required."}]}}`)
		return
	case "revoked":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"UNAUTHENTICATED: OAuth token has been expired or revoked."}}`)
		return
	}

	var rpc struct {
		Method string `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &rpc)

	m.mu.Lock()
	m.calls = append(m.calls, recordedMCPCall{Tool: rpc.Params.Name, Arguments: rpc.Params.Arguments})
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch rpc.Params.Name {
	case "list_homes":
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"structures":[{"structureId":"structure@home1","displayName":"Main Home"}]}}}`)
	case "list_home_resources":
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"resources":[{"id":"room@living","type":"Room","displayName":"Living Room","parentIds":["structure@home1"]},{"id":"device@lamp1","type":"GoogleLightDevice","displayName":"Floor Lamp","parentIds":["room@living"],"supportedTraits":["OnOff","LevelControl"]},{"id":"device@tstat1","type":"ThermostatDevice","displayName":"Hallway Thermostat","parentIds":["room@living"],"supportedTraits":["Thermostat","ExtendedThermostat"]},{"id":"device@lock1","type":"DoorLockDevice","displayName":"Front Door","parentIds":["room@living"],"supportedTraits":["DoorLock"]}]}}}`)
	case "list_home_states":
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"states":[{"id":"device@lamp1","type":"GoogleLightDevice","displayName":"Floor Lamp","resourceConnectivityState":"ONLINE","traits":{"OnOff":{"onOff":true},"LevelControl":{"currentLevel":180}},"timestamp":"2026-12-30T15:00:00Z"},{"id":"device@lock1","type":"DoorLockDevice","displayName":"Front Door","resourceConnectivityState":"ONLINE","traits":{"DoorLock":{"lockState":"LOCKED"}},"timestamp":"2026-12-30T15:00:00Z"}]}}}`)
	case "run_home_actions":
		if prohibitLock {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"PERMISSION_DENIED: Action is prohibited by Home MCP safety policy."}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"homeActionResponses":[{"id":"device@ok","response":{}}]}}}`)
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown tool"}}`)
	}
}

func (m *mockGoogleHomeServer) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

func (m *mockGoogleHomeServer) lastCall() recordedMCPCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[len(m.calls)-1]
}

func TestGoogleHomeManifestRegistrationAndSafetySurface(t *testing.T) {
	if !slices.Contains(manifests.Slugs(), "google_home") {
		t.Fatalf("manifests.Slugs() = %v, missing google_home", manifests.Slugs())
	}
	m, err := manifests.Get("google_home")
	if err != nil {
		t.Fatal(err)
	}
	if m.Transport != connectors.TransportMCP || m.BaseURL != "https://home.googleapis.com" || m.MCP.Path != "/mcp" {
		t.Fatalf("unexpected manifest transport/endpoint: %+v", m)
	}
	if m.Auth.Type != connectors.AuthOAuth2 || m.Auth.OAuth2 == nil || !m.Auth.OAuth2.PKCE {
		t.Fatalf("unexpected oauth2 config: %+v", m.Auth)
	}
	if !slices.Contains(m.Auth.OAuth2.Scopes, "https://www.googleapis.com/auth/home.platform.v2") {
		t.Fatalf("missing home.platform.v2 scope: %v", m.Auth.OAuth2.Scopes)
	}

	c, err := connectors.Load(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range c.Tools() {
		names = append(names, tool.Name)
		lower := strings.ToLower(tool.Name)
		if strings.Contains(lower, "run_home_actions") || strings.Contains(lower, "generic") {
			t.Fatalf("must not expose generic action tool: %s", tool.Name)
		}
		if strings.Contains(lower, "unlock") || strings.Contains(lower, "disarm") {
			t.Fatalf("must not expose prohibited unlock/disarm tool: %s", tool.Name)
		}
	}
	wantTools := []string{
		"GOOGLE_HOME_LIST_HOMES",
		"GOOGLE_HOME_LIST_RESOURCES",
		"GOOGLE_HOME_LIST_STATES",
		"GOOGLE_HOME_SET_POWER",
		"GOOGLE_HOME_SET_BRIGHTNESS",
		"GOOGLE_HOME_SET_THERMOSTAT",
		"GOOGLE_HOME_ADJUST_THERMOSTAT",
		"GOOGLE_HOME_LOCK_DEVICE",
	}
	if strings.Join(names, ",") != strings.Join(wantTools, ",") {
		t.Fatalf("tools = %v, want %v", names, wantTools)
	}

	for _, ro := range []string{"GOOGLE_HOME_LIST_HOMES", "GOOGLE_HOME_LIST_RESOURCES", "GOOGLE_HOME_LIST_STATES"} {
		tool, _ := c.Tool(ro)
		if !tool.ReadOnly || tool.RequiresConfirmation {
			t.Fatalf("%s: ReadOnly=%v RequiresConfirmation=%v", ro, tool.ReadOnly, tool.RequiresConfirmation)
		}
	}
	lock, _ := c.Tool("GOOGLE_HOME_LOCK_DEVICE")
	if lock.ReadOnly || !lock.RequiresConfirmation {
		t.Fatalf("lock tool must be write and require host confirmation: %+v", lock)
	}
}

func TestGoogleHomeDiscoveryStatesControlsLocksOAuthAndErrors(t *testing.T) {
	mock := newMockGoogleHomeServer(t, "ya29.home-valid")
	m, err := manifests.Get("google_home")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := connectors.Load(ctx, m,
		connectors.WithBaseURL(mock.srv.URL),
		connectors.WithOAuth2Endpoints("https://accounts.google.com/o/oauth2/v2/auth", mock.srv.URL+"/token", mock.srv.URL+"/revoke"),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. OAuth 2 authorization code flow (state + PKCE + exchange + refresh).
	client := connectors.OAuth2Client{
		ClientID:     "ditto-google-home-client",
		ClientSecret: "ditto-secret",
		RedirectURI:  "https://app.heyditto.ai/oauth/google-home/callback",
	}
	state, err := connectors.NewState()
	if err != nil {
		t.Fatal(err)
	}
	pkce, err := connectors.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := c.AuthCodeURL(client, state, pkce)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(authURL, "https://accounts.google.com/o/oauth2/v2/auth?") ||
		!strings.Contains(authURL, "home.platform.v2") ||
		!strings.Contains(authURL, "code_challenge_method=S256") {
		t.Fatalf("unexpected auth URL: %s", authURL)
	}
	if err := connectors.ValidateCallbackState(state, state); err != nil {
		t.Fatal(err)
	}
	tok, err := c.ExchangeCode(ctx, client, "good-code", pkce.Verifier)
	if err != nil {
		t.Fatal(err)
	}
	creds := tok.Credentials()
	if err := c.Check(ctx, creds); err != nil {
		t.Fatalf("Check failed: %v", err)
	}

	// 2. Discovery: homes, rooms and devices.
	r, err := c.Execute(ctx, creds, "GOOGLE_HOME_LIST_HOMES", json.RawMessage(`{}`))
	if err != nil || !r.OK() || !strings.Contains(r.String(), "structure@home1") {
		t.Fatalf("list_homes: err=%v r=%+v", err, r)
	}
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_LIST_RESOURCES", json.RawMessage(`{"structure_id":"structure@home1","view":"VIEW_FULL","resource_traits":["OnOff","DoorLock"]}`))
	if err != nil || !r.OK() || !strings.Contains(r.String(), "room@living") || !strings.Contains(r.String(), "device@lamp1") {
		t.Fatalf("list_resources: err=%v r=%+v", err, r)
	}
	last := mock.lastCall()
	if last.Tool != "list_home_resources" || last.Arguments["structureId"] != "structure@home1" || last.Arguments["view"] != "VIEW_FULL" {
		t.Fatalf("unexpected list_home_resources args: %+v", last)
	}

	// 3. State & connectivity reads.
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_LIST_STATES", json.RawMessage(`{"structure_id":"structure@home1","display_names":["Floor Lamp"],"freshness":"DEFAULT","show_synonyms":true}`))
	if err != nil || !r.OK() || !strings.Contains(r.String(), `"resourceConnectivityState":"ONLINE"`) {
		t.Fatalf("list_states: err=%v r=%+v", err, r)
	}
	last = mock.lastCall()
	if last.Tool != "list_home_states" || last.Arguments["freshness"] != "DEFAULT" || last.Arguments["showSynonyms"] != true {
		t.Fatalf("unexpected list_home_states args: %+v", last)
	}

	// 4. Control: On/Off.
	for action, wantCmd := range map[string]string{
		"on":     "OnOff.On",
		"off":    "OnOff.Off",
		"toggle": "OnOff.Toggle",
	} {
		r, err = c.Execute(ctx, creds, "GOOGLE_HOME_SET_POWER", json.RawMessage(`{"structure_id":"structure@home1","device_id":"device@lamp1","device_type":"GoogleLightDevice","action":"`+action+`"}`))
		if err != nil || !r.OK() {
			t.Fatalf("set_power(%s): err=%v r=%+v", action, err, r)
		}
		req0 := firstActionRequest(t, mock.lastCall())
		if req0["command"] != wantCmd || req0["id"] != "device@lamp1" || req0["type"] != "GoogleLightDevice" {
			t.Fatalf("set_power(%s) sent %+v", action, req0)
		}
	}

	// 5. Control: Brightness (default with_on_off=true, and explicit with_on_off=false).
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_SET_BRIGHTNESS", json.RawMessage(`{"device_id":"device@lamp1","device_type":"GoogleLightDevice","level":128,"transition_time":10}`))
	if err != nil || !r.OK() {
		t.Fatalf("set_brightness default: err=%v r=%+v", err, r)
	}
	req0 := firstActionRequest(t, mock.lastCall())
	params0 := req0["parameters"].(map[string]any)
	if req0["command"] != "LevelControl.MoveToLevelWithOnOff" || params0["level"] != float64(128) || params0["transitionTime"] != float64(10) {
		t.Fatalf("set_brightness default sent %+v", req0)
	}
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_SET_BRIGHTNESS", json.RawMessage(`{"device_id":"device@lamp1","device_type":"GoogleLightDevice","level":64,"with_on_off":false}`))
	if err != nil || !r.OK() {
		t.Fatalf("set_brightness level-only: err=%v r=%+v", err, r)
	}
	if firstActionRequest(t, mock.lastCall())["command"] != "LevelControl.MoveToLevel" {
		t.Fatalf("expected LevelControl.MoveToLevel, got %+v", mock.lastCall())
	}

	// 6. Control: Thermostat set mode/temperature and relative raise/lower.
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_SET_THERMOSTAT", json.RawMessage(`{"device_id":"device@tstat1","device_type":"ThermostatDevice"}`)); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("set_thermostat without mode/target must fail: %v", err)
	}
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_SET_THERMOSTAT", json.RawMessage(`{"device_id":"device@tstat1","device_type":"ThermostatDevice","mode":"Heat","heating_target_centidegrees":2150}`))
	if err != nil || !r.OK() {
		t.Fatalf("set_thermostat: err=%v r=%+v", err, r)
	}
	req0 = firstActionRequest(t, mock.lastCall())
	params0 = req0["parameters"].(map[string]any)
	if req0["command"] != "ExtendedThermostat.SetTemperatureAndMode" || params0["mode"] != "Heat" || params0["heatingTarget"] != float64(2150) {
		t.Fatalf("set_thermostat sent %+v", req0)
	}
	r, err = c.Execute(ctx, creds, "GOOGLE_HOME_ADJUST_THERMOSTAT", json.RawMessage(`{"device_id":"device@tstat1","device_type":"ThermostatDevice","mode":"Heat","amount_decidegrees":-15}`))
	if err != nil || !r.OK() {
		t.Fatalf("adjust_thermostat: err=%v r=%+v", err, r)
	}
	req0 = firstActionRequest(t, mock.lastCall())
	params0 = req0["parameters"].(map[string]any)
	if req0["command"] != "Thermostat.SetpointRaiseLower" || params0["mode"] != "Heat" || params0["amount"] != float64(-15) {
		t.Fatalf("adjust_thermostat sent %+v", req0)
	}

	// 7. Control: Lock actions MUST fail without host-enforced confirmation.
	beforeLockAttempts := mock.callCount()
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice"}`)); !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("unconfirmed lock must return ErrConfirmationRequired, got %v", err)
	}
	// Model-supplied confirmation flag alone MUST be rejected.
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice","confirm":true}`)); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("model-supplied confirm flag must be rejected, got %v", err)
	}
	// Attempt to pass an unlock trait/command MUST be rejected.
	if _, err := c.Execute(connectors.WithToolConfirmation(ctx, "GOOGLE_HOME_LOCK_DEVICE"), creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice","trait":"Unlock"}`)); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("unlock trait must be rejected, got %v", err)
	}
	if mock.callCount() != beforeLockAttempts {
		t.Fatalf("rejected lock attempts sent %d upstream calls", mock.callCount()-beforeLockAttempts)
	}

	// Host-confirmed lock via context executes DoorLock.LockDoor.
	r, err = c.Execute(connectors.WithToolConfirmation(ctx, "GOOGLE_HOME_LOCK_DEVICE"), creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice"}`))
	if err != nil || !r.OK() {
		t.Fatalf("confirmed DoorLock failed: err=%v r=%+v", err, r)
	}
	if firstActionRequest(t, mock.lastCall())["command"] != "DoorLock.LockDoor" {
		t.Fatalf("expected DoorLock.LockDoor, got %+v", mock.lastCall())
	}

	// Host-confirmed lock via Confirmer executes LockUnlock.Lock; declined confirmer blocks it.
	var allowLock bool
	cConfirmed, err := connectors.Load(ctx, m,
		connectors.WithBaseURL(mock.srv.URL),
		connectors.WithConfirmer(func(_ context.Context, req connectors.ConfirmationRequest) error {
			if !allowLock {
				return errors.New("denied by user")
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cConfirmed.Execute(ctx, creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice","trait":"LockUnlock"}`)); !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("declined lock should fail: %v", err)
	}
	allowLock = true
	r, err = cConfirmed.Execute(ctx, creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice","trait":"LockUnlock"}`))
	if err != nil || !r.OK() || firstActionRequest(t, mock.lastCall())["command"] != "LockUnlock.Lock" {
		t.Fatalf("confirmed LockUnlock: err=%v r=%+v call=%+v", err, r, mock.lastCall())
	}

	// 8. Error handling: rate limit, missing subscription, revoked auth, prohibited action.
	mock.mu.Lock()
	mock.nextError = "rate_limit"
	mock.mu.Unlock()
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrRateLimited.Is(err) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}

	mock.mu.Lock()
	mock.nextError = "missing_subscription"
	mock.mu.Unlock()
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrSubscriptionRequired.Is(err) {
		t.Fatalf("expected ErrSubscriptionRequired, got %v", err)
	}

	mock.mu.Lock()
	mock.nextError = "revoked"
	mock.mu.Unlock()
	if _, err := c.Execute(ctx, creds, "GOOGLE_HOME_LIST_HOMES", json.RawMessage(`{}`)); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("expected ErrAuthRevoked, got %v", err)
	}

	// Revoked refresh token surfaces ErrAuthRevoked.
	if _, err := c.RefreshToken(ctx, client, "1//revoked-token"); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("expected ErrAuthRevoked on revoked refresh token, got %v", err)
	}
	// Valid refresh preserves refresh token.
	refreshed, err := c.RefreshToken(ctx, client, tok.RefreshToken)
	if err != nil || refreshed.AccessToken != "ya29.refreshed" || refreshed.RefreshToken != "1//gh-refresh" {
		t.Fatalf("refresh: err=%v tok=%+v", err, refreshed)
	}

	// Prohibited action from Google Home MCP surfaces clearly as a 403 Result.
	mock.mu.Lock()
	mock.prohibitLock = true
	mock.mu.Unlock()
	r, err = c.Execute(connectors.WithToolConfirmation(ctx, "GOOGLE_HOME_LOCK_DEVICE"), creds, "GOOGLE_HOME_LOCK_DEVICE", json.RawMessage(`{"device_id":"device@lock1","device_type":"DoorLockDevice"}`))
	if err != nil || r.Status != http.StatusForbidden || !strings.Contains(r.String(), "prohibited") {
		t.Fatalf("prohibited action: err=%v r=%+v", err, r)
	}
}

func firstActionRequest(t *testing.T, call recordedMCPCall) map[string]any {
	t.Helper()
	if call.Tool != "run_home_actions" {
		t.Fatalf("upstream tool = %q, want run_home_actions", call.Tool)
	}
	reqs, ok := call.Arguments["homeActionRequests"].([]any)
	if !ok || len(reqs) != 1 {
		t.Fatalf("homeActionRequests = %#v", call.Arguments["homeActionRequests"])
	}
	req0, ok := reqs[0].(map[string]any)
	if !ok {
		t.Fatalf("homeActionRequests[0] = %#v", reqs[0])
	}
	return req0
}
