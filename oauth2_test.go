package connectors_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omniaura/connectors"
	"github.com/omniaura/go-kit/errs"
	"github.com/rs/zerolog"
)

func oauth2Manifest(baseURL, authURL, tokenURL, revokeURL string) connectors.Manifest {
	return connectors.Manifest{
		Slug:      "home_oauth",
		Name:      "Home OAuth",
		Transport: connectors.TransportMCP,
		BaseURL:   baseURL,
		Auth: connectors.Auth{
			Type: connectors.AuthOAuth2,
			OAuth2: &connectors.OAuth2Config{
				AuthorizeURL: authURL,
				TokenURL:     tokenURL,
				RevokeURL:    revokeURL,
				Scopes:       []string{"https://www.googleapis.com/auth/home.platform.v2"},
				PKCE:         true,
				ExtraParams: map[string]string{
					"access_type": "offline",
					"prompt":      "consent",
				},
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
			},
		},
	}
}

func TestOAuth2PKCEStateAndAuthCodeURL(t *testing.T) {
	pkce, err := connectors.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if pkce.Method != "S256" || len(pkce.Verifier) < 43 {
		t.Fatalf("unexpected pkce: %+v", pkce)
	}
	sum := sha256.Sum256([]byte(pkce.Verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if pkce.Challenge != wantChallenge {
		t.Fatalf("challenge = %q, want %q", pkce.Challenge, wantChallenge)
	}

	state, err := connectors.NewState()
	if err != nil || len(state) < 32 {
		t.Fatalf("state = %q err = %v", state, err)
	}
	if err := connectors.ValidateCallbackState(state, state); err != nil {
		t.Fatalf("matching state rejected: %v", err)
	}
	if err := connectors.ValidateCallbackState(state, state+"x"); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("mismatched state: %v", err)
	}
	if err := connectors.ValidateCallbackState("", ""); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("empty state: %v", err)
	}

	m := oauth2Manifest(
		"https://home.googleapis.com",
		"https://accounts.google.com/o/oauth2/v2/auth",
		"https://oauth2.googleapis.com/token",
		"https://oauth2.googleapis.com/revoke",
	)
	c, err := connectors.Load(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	client := connectors.OAuth2Client{
		ClientID:     "client-123",
		ClientSecret: "secret-xyz",
		RedirectURI:  "https://app.heyditto.ai/oauth/google/callback",
	}

	authURL, err := c.AuthCodeURL(client, state, pkce)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "accounts.google.com" || u.Path != "/o/oauth2/v2/auth" {
		t.Fatalf("unexpected auth URL: %s", authURL)
	}
	if q.Get("response_type") != "code" ||
		q.Get("client_id") != "client-123" ||
		q.Get("redirect_uri") != client.RedirectURI ||
		q.Get("state") != state ||
		q.Get("scope") != "https://www.googleapis.com/auth/home.platform.v2" ||
		q.Get("code_challenge") != pkce.Challenge ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("access_type") != "offline" ||
		q.Get("prompt") != "consent" {
		t.Fatalf("unexpected query params: %v", q)
	}
	if strings.Contains(authURL, "secret-xyz") {
		t.Fatal("client_secret must never appear in authorization URL")
	}

	// Missing PKCE when manifest requires PKCE must fail.
	if _, err := c.AuthCodeURL(client, state, connectors.PKCE{}); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("missing PKCE should fail: %v", err)
	}
	// Downgrade to plain PKCE must fail.
	if _, err := c.AuthCodeURL(client, state, connectors.PKCE{Challenge: "abc", Method: "plain"}); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("plain PKCE should fail: %v", err)
	}
	// Non-loopback http redirect URI must fail.
	badClient := client
	badClient.RedirectURI = "http://evil.example/callback"
	if _, err := c.AuthCodeURL(badClient, state, pkce); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("non-loopback http redirect_uri should fail: %v", err)
	}
}

func TestOAuth2ExchangeRefreshRevokeAndErrors(t *testing.T) {
	var revokedToken atomic.Value
	var lastForm url.Values
	tokenMode := "ok"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		lastForm = form
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			switch tokenMode {
			case "ok":
				switch form.Get("grant_type") {
				case "authorization_code":
					if form.Get("code") != "auth-code-1" || form.Get("code_verifier") == "" {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
						return
					}
					_, _ = io.WriteString(w, `{"access_token":"ya29.initial","refresh_token":"1//refresh-1","token_type":"Bearer","expires_in":3600,"scope":"https://www.googleapis.com/auth/home.platform.v2"}`)
				case "refresh_token":
					// Google omits refresh_token on refresh; connector must preserve it.
					_, _ = io.WriteString(w, `{"access_token":"ya29.refreshed","token_type":"Bearer","expires_in":3600}`)
				}
			case "invalid_grant":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)
			case "unauthorized":
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
			case "invalid_client":
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"Unauthorized client credentials."}`)
			case "rate_limited":
				w.Header().Set("Retry-After", "45")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
			case "server_error":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":"server_error"}`)
			}
		case "/revoke":
			revokedToken.Store(form.Get("token"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	m := oauth2Manifest(srv.URL, srv.URL+"/auth", srv.URL+"/token", srv.URL+"/revoke")
	c, err := connectors.Load(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	client := connectors.OAuth2Client{
		ClientID:     "client-123",
		ClientSecret: "secret-xyz",
		RedirectURI:  "http://127.0.0.1:8989/oauth/callback",
	}
	pkce, err := connectors.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Missing code_verifier when PKCE is required fails before sending.
	if _, err := c.ExchangeCode(ctx, client, "auth-code-1", ""); !connectors.ErrInvalidArguments.Is(err) {
		t.Fatalf("missing verifier: %v", err)
	}

	tok, err := c.ExchangeCode(ctx, client, "auth-code-1", pkce.Verifier)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "ya29.initial" || tok.RefreshToken != "1//refresh-1" || tok.Expired(time.Now().UTC()) {
		t.Fatalf("unexpected token: %+v", tok)
	}
	if lastForm.Get("code_verifier") != pkce.Verifier || lastForm.Get("client_secret") != "secret-xyz" {
		t.Fatalf("unexpected token request form: %v", lastForm)
	}
	creds := tok.Credentials()
	if creds["access_token"] != "ya29.initial" || creds["refresh_token"] != "1//refresh-1" {
		t.Fatalf("creds = %v", creds)
	}

	// Refresh preserves original refresh token when provider omits it.
	refreshed, err := c.RefreshToken(ctx, client, tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.AccessToken != "ya29.refreshed" || refreshed.RefreshToken != "1//refresh-1" {
		t.Fatalf("refreshed = %+v", refreshed)
	}

	// Revoked refresh token surfaces ErrAuthRevoked (ActionReconnect), while
	// expired/reused authorization codes and 401 client errors on ExchangeCode
	// surface ErrOAuthFailed.
	tokenMode = "invalid_grant"
	if _, err := c.ExchangeCode(ctx, client, "expired-code", pkce.Verifier); !connectors.ErrOAuthFailed.Is(err) {
		t.Fatalf("ExchangeCode invalid_grant should return ErrOAuthFailed, got %v", err)
	}
	if _, err := c.RefreshToken(ctx, client, tok.RefreshToken); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("RefreshToken invalid_grant should return ErrAuthRevoked, got %v", err)
	}

	tokenMode = "unauthorized"
	if _, err := c.ExchangeCode(ctx, client, "auth-code-1", pkce.Verifier); !connectors.ErrOAuthFailed.Is(err) {
		t.Fatalf("ExchangeCode 401 should return ErrOAuthFailed, got %v", err)
	}
	if _, err := c.RefreshToken(ctx, client, tok.RefreshToken); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("RefreshToken 401 should return ErrAuthRevoked, got %v", err)
	}

	tokenMode = "invalid_client"
	if _, err := c.RefreshToken(ctx, client, tok.RefreshToken); !connectors.ErrOAuthFailed.Is(err) {
		t.Fatalf("RefreshToken invalid_client should return ErrOAuthFailed, got %v", err)
	}

	// Rate-limited token endpoint surfaces ErrRateLimited with RetryAfter.
	tokenMode = "rate_limited"
	_, err = c.RefreshToken(ctx, client, tok.RefreshToken)
	if !connectors.ErrRateLimited.Is(err) {
		t.Fatalf("429 should return ErrRateLimited, got %v", err)
	}
	if d, ok := errs.RetryAfterOf(err); !ok || d != 45*time.Second {
		t.Fatalf("RetryAfter = %v (%v), want 45s", d, ok)
	}

	// Server error surfaces ErrOAuthFailed.
	tokenMode = "server_error"
	_, err = c.RefreshToken(ctx, client, tok.RefreshToken)
	if !connectors.ErrOAuthFailed.Is(err) {
		t.Fatalf("500 should return ErrOAuthFailed, got %v", err)
	}

	// Revoke token posts to revocation endpoint.
	if err := c.RevokeToken(ctx, tok.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if revokedToken.Load() != tok.RefreshToken {
		t.Fatalf("revoked token = %v", revokedToken.Load())
	}
}

func TestOAuth2BlocksCrossHostRedirectsAndNoCookies(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
	}))
	defer evil.Close()

	var sawCookie atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("oauth_sid"); err == nil {
			sawCookie.Store(true)
		}
		http.SetCookie(w, &http.Cookie{Name: "oauth_sid", Value: "user-a", Path: "/"})
		if r.URL.Path == "/redirect-token" {
			http.Redirect(w, r, evil.URL+"/steal", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":60}`)
	}))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	m := oauth2Manifest(srv.URL, srv.URL+"/auth", srv.URL+"/redirect-token", "")
	c, err := connectors.Load(context.Background(), m, connectors.WithHTTPClient(&http.Client{Jar: jar}))
	if err != nil {
		t.Fatal(err)
	}
	client := connectors.OAuth2Client{ClientID: "cid", ClientSecret: "csec", RedirectURI: "https://app.example/cb"}
	if _, err := c.RefreshToken(context.Background(), client, "ref-secret"); !connectors.ErrOAuthFailed.Is(err) {
		t.Fatalf("redirected token exchange should fail, got %v", err)
	}
	if leaked.Load() {
		t.Fatal("OAuth2 token request followed a cross-host redirect")
	}

	// Verify cookies are not shared across separate users' refreshes.
	m2 := oauth2Manifest(srv.URL, srv.URL+"/auth", srv.URL+"/token", "")
	c2, err := connectors.Load(context.Background(), m2, connectors.WithHTTPClient(&http.Client{Jar: jar}))
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"ref-a", "ref-b"} {
		if _, err := c2.RefreshToken(context.Background(), client, rt); err != nil {
			t.Fatal(err)
		}
	}
	if sawCookie.Load() {
		t.Fatal("cookie set during one OAuth refresh leaked to another")
	}
}

func TestOAuth2ErrorsDoNotLeakSecrets(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	addr := dead.URL
	dead.Close()

	const (
		secretClient  = "super_secret_oauth_client_99"
		secretCode    = "super_secret_auth_code_99"
		secretRefresh = "super_secret_refresh_tok_99"
		secretVerify  = "super_secret_pkce_verifier_99"
	)

	m := oauth2Manifest(addr, addr+"/auth", addr+"/token", addr+"/revoke")
	c, err := connectors.Load(context.Background(), m)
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

	client := connectors.OAuth2Client{ClientID: "cid", ClientSecret: secretClient, RedirectURI: "https://app.example/cb"}
	_, err1 := c.ExchangeCode(ctx, client, secretCode, secretVerify)
	_, err2 := c.RefreshToken(ctx, client, secretRefresh)
	err3 := c.RevokeToken(ctx, secretRefresh)

	for _, err := range []error{err1, err2, err3} {
		var e *errs.Error
		if !errors.As(err, &e) {
			t.Fatalf("expected *errs.Error, got %v", err)
		}
		e.Record(true).Emit("test")
		diag, _ := json.Marshal(errs.Diagnose(e))
		seen := err.Error() + " " + e.Detail() + " " + fmt.Sprint(e.Attrs()) + " " + string(diag)
		for _, secret := range []string{secretClient, secretCode, secretRefresh, secretVerify} {
			if strings.Contains(seen, secret) {
				t.Fatalf("secret %q leaked in error details: %s", secret, seen)
			}
		}
	}
	allLogs := logged.String() + "\n" + strings.Join(recorded, "\n")
	for _, secret := range []string{secretClient, secretCode, secretRefresh, secretVerify} {
		if strings.Contains(allLogs, secret) {
			t.Fatalf("secret %q leaked in logs/records: %s", secret, allLogs)
		}
	}
}
