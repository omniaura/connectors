package connectors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/omniaura/go-kit/errs"
)

// PKCE holds a Proof Key for Code Exchange (RFC 7636) verifier and S256
// challenge pair.
type PKCE struct {
	Verifier  string
	Challenge string
	Method    string
}

// NewPKCE generates a cryptographically random RFC 7636 verifier and its S256
// code challenge.
func NewPKCE() (PKCE, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return PKCE{}, fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return PKCE{
		Verifier:  verifier,
		Challenge: challenge,
		Method:    "S256",
	}, nil
}

// NewState generates a cryptographically random OAuth 2 state value.
func NewState() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate oauth2 state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidateCallbackState verifies an OAuth 2 callback state parameter in
// constant time. Neither value is included in the returned error.
func ValidateCallbackState(expected, got string) error {
	if expected == "" || got == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(got)) != 1 {
		return ErrInvalidArguments.New(context.Background()).Field("state", "does not match expected state")
	}
	return nil
}

// OAuth2Client carries the host's OAuth 2 client registration details.
type OAuth2Client struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
}

// OAuth2Token is the token set returned by an OAuth 2 code exchange or refresh.
type OAuth2Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	ExpiresIn    int64     `json:"expires_in,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// Credentials converts the token into Credentials for Execute and Check.
func (t OAuth2Token) Credentials() Credentials {
	creds := Credentials{}
	if t.AccessToken != "" {
		creds["access_token"] = t.AccessToken
	}
	if t.RefreshToken != "" {
		creds["refresh_token"] = t.RefreshToken
	}
	return creds
}

// Expired reports whether the token has a known expiry at or before now.
func (t OAuth2Token) Expired(now time.Time) bool {
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

func (c *Connector) oauth2Config(ctx context.Context) (*OAuth2Config, error) {
	if c.manifest.Auth.Type != AuthOAuth2 || c.manifest.Auth.OAuth2 == nil {
		return nil, ErrInvalidArguments.New(ctx).Field("auth", "connector does not use oauth2")
	}
	return c.manifest.Auth.OAuth2, nil
}

func validateRedirectURI(raw string) error {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, "\r\n") {
		return fmt.Errorf("redirect_uri is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("redirect_uri must be a valid URI")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "javascript" || scheme == "data" || scheme == "vbscript" {
		return fmt.Errorf("redirect_uri scheme %q is not allowed", scheme)
	}
	if scheme == "http" && !isLoopback(u.Hostname()) {
		return fmt.Errorf("http redirect_uri is only allowed on loopback")
	}
	return nil
}

// AuthCodeURL builds the OAuth 2 authorization URL with state and optional
// (or manifest-required) S256 PKCE parameters.
func (c *Connector) AuthCodeURL(client OAuth2Client, state string, pkce PKCE) (string, error) {
	cfg, err := c.oauth2Config(context.Background())
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(client.ClientID) == "" {
		return "", ErrInvalidArguments.New(context.Background()).Field("client_id", "is required")
	}
	if err := validateRedirectURI(client.RedirectURI); err != nil {
		return "", ErrInvalidArguments.New(context.Background()).Field("redirect_uri", err.Error())
	}
	if strings.TrimSpace(state) == "" {
		return "", ErrInvalidArguments.New(context.Background()).Field("state", "is required")
	}
	if cfg.PKCE && strings.TrimSpace(pkce.Challenge) == "" {
		return "", ErrInvalidArguments.New(context.Background()).Field("pkce", "S256 code challenge is required")
	}
	if pkce.Challenge != "" && pkce.Method != "" && pkce.Method != "S256" {
		return "", ErrInvalidArguments.New(context.Background()).Field("pkce", "only S256 code challenge method is supported")
	}
	rawURL := c.authorizeURL
	if rawURL == "" {
		rawURL = cfg.AuthorizeURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", ErrOAuthFailed.New(context.Background()).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	q := u.Query()
	extraKeys := make([]string, 0, len(cfg.ExtraParams))
	for k := range cfg.ExtraParams {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		q.Set(k, cfg.ExtraParams[k])
	}
	// Core OAuth 2 parameters always win over ExtraParams.
	q.Set("response_type", "code")
	q.Set("client_id", client.ClientID)
	q.Set("redirect_uri", client.RedirectURI)
	q.Set("state", state)
	if len(cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	if pkce.Challenge != "" {
		q.Set("code_challenge", pkce.Challenge)
		q.Set("code_challenge_method", "S256")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an authorization code (and PKCE verifier) for an
// OAuth 2 token set at the manifest's configured token endpoint.
func (c *Connector) ExchangeCode(ctx context.Context, client OAuth2Client, code, codeVerifier string) (OAuth2Token, error) {
	cfg, err := c.oauth2Config(ctx)
	if err != nil {
		return OAuth2Token{}, err
	}
	if strings.TrimSpace(client.ClientID) == "" {
		return OAuth2Token{}, ErrInvalidArguments.New(ctx).Field("client_id", "is required")
	}
	if err := validateRedirectURI(client.RedirectURI); err != nil {
		return OAuth2Token{}, ErrInvalidArguments.New(ctx).Field("redirect_uri", err.Error())
	}
	if strings.TrimSpace(code) == "" {
		return OAuth2Token{}, ErrInvalidArguments.New(ctx).Field("code", "is required")
	}
	if cfg.PKCE && strings.TrimSpace(codeVerifier) == "" {
		return OAuth2Token{}, ErrInvalidArguments.New(ctx).Field("code_verifier", "is required when PKCE is enabled")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", client.RedirectURI)
	form.Set("client_id", client.ClientID)
	if client.ClientSecret != "" {
		form.Set("client_secret", client.ClientSecret)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	return c.postToken(ctx, cfg, form, "")
}

// RefreshToken exchanges a refresh token for a new access token. If the
// provider omits refresh_token in the response (as Google does), the supplied
// refresh token is preserved on the returned OAuth2Token.
func (c *Connector) RefreshToken(ctx context.Context, client OAuth2Client, refreshToken string) (OAuth2Token, error) {
	cfg, err := c.oauth2Config(ctx)
	if err != nil {
		return OAuth2Token{}, err
	}
	if strings.TrimSpace(client.ClientID) == "" {
		return OAuth2Token{}, ErrInvalidArguments.New(ctx).Field("client_id", "is required")
	}
	if strings.TrimSpace(refreshToken) == "" {
		return OAuth2Token{}, ErrMissingCredentials.New(ctx).Field("refresh_token", "is required").AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", client.ClientID)
	if client.ClientSecret != "" {
		form.Set("client_secret", client.ClientSecret)
	}
	return c.postToken(ctx, cfg, form, refreshToken)
}

// RevokeToken revokes an access or refresh token at the manifest's configured
// revocation endpoint.
func (c *Connector) RevokeToken(ctx context.Context, token string) error {
	cfg, err := c.oauth2Config(ctx)
	if err != nil {
		return err
	}
	revokeURL := c.revokeURL
	if revokeURL == "" {
		revokeURL = cfg.RevokeURL
	}
	if revokeURL == "" {
		return ErrInvalidArguments.New(ctx).Field("revoke_url", "connector has no revocation endpoint")
	}
	if strings.TrimSpace(token) == "" {
		return ErrMissingCredentials.New(ctx).Field("token", "is required").AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	form := url.Values{}
	form.Set("token", token)
	status, hdr, body, err := c.oauth2Post(ctx, revokeURL, form)
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}
	if status == http.StatusTooManyRequests {
		e := ErrRateLimited.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", status))
		if d, ok := parseRetryAfter(hdr.Get("Retry-After")); ok {
			e = e.RetryAfter(d)
		}
		return e
	}
	var oe oauth2ErrorBody
	_ = json.Unmarshal(body, &oe)
	if oe.Error == "invalid_token" {
		return nil // already revoked
	}
	return ErrOAuthFailed.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", status), errs.String("oauth_error", oe.Error))
}

type oauth2ErrorBody struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (c *Connector) postToken(ctx context.Context, cfg *OAuth2Config, form url.Values, keepRefresh string) (OAuth2Token, error) {
	tokenURL := c.tokenURL
	if tokenURL == "" {
		tokenURL = cfg.TokenURL
	}
	status, hdr, body, err := c.oauth2Post(ctx, tokenURL, form)
	if err != nil {
		return OAuth2Token{}, err
	}
	if status == http.StatusTooManyRequests {
		e := ErrRateLimited.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", status))
		if d, ok := parseRetryAfter(hdr.Get("Retry-After")); ok {
			e = e.RetryAfter(d)
		}
		return OAuth2Token{}, e
	}
	if status < 200 || status >= 300 {
		var oe oauth2ErrorBody
		_ = json.Unmarshal(body, &oe)
		code := strings.ToLower(strings.TrimSpace(oe.Error))
		if form.Get("grant_type") == "refresh_token" &&
			(code == "invalid_grant" || (status == http.StatusUnauthorized && code != "invalid_client")) {
			return OAuth2Token{}, ErrAuthRevoked.New(ctx).AddAttrs(
				errs.String("connector", c.manifest.Slug),
				errs.Int("status", status),
				errs.String("oauth_error", code),
			)
		}
		return OAuth2Token{}, ErrOAuthFailed.New(ctx).AddAttrs(
			errs.String("connector", c.manifest.Slug),
			errs.Int("status", status),
			errs.String("oauth_error", code),
		)
	}
	var tok OAuth2Token
	if err := json.Unmarshal(body, &tok); err != nil {
		return OAuth2Token{}, ErrOAuthFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return OAuth2Token{}, ErrOAuthFailed.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("reason", "empty_access_token"))
	}
	if tok.RefreshToken == "" && keepRefresh != "" {
		tok.RefreshToken = keepRefresh
	}
	if tok.ExpiresIn > 0 {
		tok.ExpiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	return tok, nil
}

func (c *Connector) oauth2Post(ctx context.Context, endpoint string, form url.Values) (int, http.Header, []byte, error) {
	if err := checkBaseURL(endpoint); err != nil {
		return 0, nil, nil, ErrOAuthFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, nil, ErrOAuthFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		// Keep transport errors private so URLs or request context never reach logs.
		return 0, nil, nil, ErrOAuthFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, ErrOAuthFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	if int64(len(body)) > c.maxBytes {
		return 0, nil, nil, ErrOAuthFailed.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("reason", "token_response_too_large"))
	}
	return resp.StatusCode, resp.Header, body, nil
}

func parseRetryAfter(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
