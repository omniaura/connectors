package connectors

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// TransportType selects how the connector talks to the app.
type TransportType string

const (
	// TransportOpenAPI loads an OpenAPI 3.x document and calls HTTP endpoints.
	TransportOpenAPI TransportType = "openapi"
	// TransportMCP calls curated tools over an MCP Streamable HTTP endpoint.
	TransportMCP TransportType = "mcp"
)

// Manifest is everything about an app that its OpenAPI document does not
// say, or says wrongly: how credentials are sent, how to check them, where
// the API lives and which operations become tools. For MCP connectors, it
// also declares the curated tools and argument mappings exposed to models.
type Manifest struct {
	// Slug names the app in tool names (BLUEPILLOW_SEARCH_STAYS). Lower case
	// letters, digits and underscores.
	Slug        string `yaml:"slug" json:"slug"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// Transport defaults to openapi when omitted.
	Transport TransportType `yaml:"transport,omitempty" json:"transport,omitempty"`
	// Spec is the OpenAPI document: an https URL, or a path relative to
	// the manifest file. Required for openapi connectors; omitted for mcp.
	Spec string `yaml:"spec,omitempty" json:"spec,omitempty"`
	// BaseURL is where requests (and credentials) go. Required unless auth
	// is none (and always required for mcp connectors).
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	Docs    string `yaml:"docs,omitempty" json:"docs,omitempty"`
	Auth    Auth   `yaml:"auth" json:"auth"`
	// Check is a cheap authenticated request used to validate credentials
	// before they are saved. Without one, credentials cannot be checked.
	Check *Check     `yaml:"check,omitempty" json:"check,omitempty"`
	Tools ToolFilter `yaml:"tools,omitempty" json:"tools,omitempty"`
	// MCP configures Streamable HTTP MCP connectors (transport: mcp).
	MCP *MCPConfig `yaml:"mcp,omitempty" json:"mcp,omitempty"`
}

// AuthType is how a credential reaches the API.
type AuthType string

const (
	// AuthBearer sends "Authorization: Bearer <api_key>".
	AuthBearer AuthType = "bearer"
	// AuthHeader sends "<name>: <prefix><api_key>".
	AuthHeader AuthType = "header"
	// AuthQuery sends "?<name>=<api_key>".
	AuthQuery AuthType = "query"
	// AuthBasic sends HTTP Basic with username and password.
	AuthBasic AuthType = "basic"
	// AuthOAuth2 sends "Authorization: Bearer <access_token>" with OAuth 2
	// authorization code flow metadata (state, PKCE, refresh).
	AuthOAuth2 AuthType = "oauth2"
	// AuthNone sends nothing.
	AuthNone AuthType = "none"
)

// Auth describes the app's credential and how it is sent.
type Auth struct {
	Type AuthType `yaml:"type" json:"type"`
	// Name is the header or query parameter for header and query auth.
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// Prefix is prepended to the key for header auth, e.g. "Token ".
	Prefix string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	// Fields are what a person is asked for. Defaults: api_key, username
	// and password for basic auth, or access_token for oauth2.
	Fields []Field `yaml:"fields,omitempty" json:"fields,omitempty"`
	// OAuth2 describes OAuth 2 authorization code flow endpoints and scopes.
	// Required when Type is oauth2.
	OAuth2 *OAuth2Config `yaml:"oauth2,omitempty" json:"oauth2,omitempty"`
}

// OAuth2Config describes an OAuth 2 authorization code flow.
type OAuth2Config struct {
	AuthorizeURL string   `yaml:"authorize_url" json:"authorize_url"`
	TokenURL     string   `yaml:"token_url" json:"token_url"`
	RevokeURL    string   `yaml:"revoke_url,omitempty" json:"revoke_url,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	// PKCE requires S256 PKCE on authorization and code exchange.
	PKCE bool `yaml:"pkce,omitempty" json:"pkce,omitempty"`
	// ExtraParams are static authorization query parameters (for example
	// access_type=offline and prompt=consent to obtain refresh tokens).
	ExtraParams map[string]string `yaml:"extra_params,omitempty" json:"extra_params,omitempty"`
}

// Field is one credential input, enough to render a form for it.
type Field struct {
	Name  string `yaml:"name" json:"name"`
	Label string `yaml:"label,omitempty" json:"label,omitempty"`
	Help  string `yaml:"help,omitempty" json:"help,omitempty"`
	// URL is where a person gets the value.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// Public marks a value that is not a secret (an anonymous rate-limit
	// key, a username). Fields are secret unless marked public.
	Public bool `yaml:"public,omitempty" json:"public,omitempty"`
}

// Check is the credential-validation request. For OpenAPI connectors, Path may
// reference credential fields as {field}; their values are path-escaped. For
// MCP connectors, MCPTool names a read-only upstream MCP tool to call.
type Check struct {
	Method string `yaml:"method,omitempty" json:"method,omitempty"`
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
	// RejectedStatus lists the statuses that mean "these credentials are
	// wrong". Defaults to 401 and 403. An endpoint that looks the key up in
	// its own path may answer an unknown key with 404.
	RejectedStatus []int `yaml:"rejected_status,omitempty" json:"rejected_status,omitempty"`
	// MCPTool is the upstream MCP tool called by Check for transport: mcp.
	MCPTool string `yaml:"mcp_tool,omitempty" json:"mcp_tool,omitempty"`
	// MCPArguments are optional static arguments for Check.MCPTool.
	MCPArguments map[string]any `yaml:"mcp_arguments,omitempty" json:"mcp_arguments,omitempty"`
}

// ToolFilter selects operations by operation ID (full or FastAPI-short) or
// by tool name.
type ToolFilter struct {
	Include []string          `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string          `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Names   map[string]string `yaml:"names,omitempty" json:"names,omitempty"`
	// AllowWrites keeps non-GET (or non-read-only) operations. Defaults to
	// true; set false for a read-only connector.
	AllowWrites *bool `yaml:"allow_writes,omitempty" json:"allow_writes,omitempty"`
	// RequireConfirmation marks matching tools as requiring explicit
	// host-enforced user confirmation before execution.
	RequireConfirmation []string `yaml:"require_confirmation,omitempty" json:"require_confirmation,omitempty"`
}

// MCPConfig declares a Streamable HTTP MCP endpoint and its curated tools.
type MCPConfig struct {
	// Path is appended to BaseURL (for example "/mcp"). When empty, BaseURL
	// itself is used as the MCP endpoint.
	Path string `yaml:"path,omitempty" json:"path,omitempty"`
	// Tools lists the curated tools exposed to models. Exposing curated tools
	// prevents models from bypassing host confirmation or safety policies via
	// generic upstream action tools.
	Tools []MCPTool `yaml:"tools" json:"tools"`
}

// MCPTool declares one curated tool backed by an upstream MCP tool call.
type MCPTool struct {
	// Name is the short tool name (slug-prefixed into e.g. GOOGLE_HOME_LIST_HOMES).
	Name string `yaml:"name" json:"name"`
	// MCPTool is the upstream MCP tool name passed to tools/call.
	MCPTool     string `yaml:"mcp_tool" json:"mcp_tool"`
	Description string `yaml:"description" json:"description"`
	// ReadOnly marks operations that do not mutate state.
	ReadOnly bool `yaml:"read_only,omitempty" json:"read_only,omitempty"`
	// RequiresConfirmation marks security-sensitive actions that must be
	// explicitly confirmed out-of-band by the host before sending upstream.
	RequiresConfirmation bool `yaml:"requires_confirmation,omitempty" json:"requires_confirmation,omitempty"`
	// Arguments defines the JSON Schema and upstream mapping for each argument.
	Arguments []MCPArg `yaml:"arguments,omitempty" json:"arguments,omitempty"`
	// RequireAnyOf requires at least one of the listed argument names to be
	// supplied on every call.
	RequireAnyOf []string `yaml:"require_any_of,omitempty" json:"require_any_of,omitempty"`
	// Static sets fixed target-path values in the upstream MCP arguments object.
	Static map[string]any `yaml:"static,omitempty" json:"static,omitempty"`
}

// MCPArg defines one model-facing argument of an MCPTool.
type MCPArg struct {
	Name        string    `yaml:"name" json:"name"`
	Type        string    `yaml:"type" json:"type"`
	Items       *MCPItems `yaml:"items,omitempty" json:"items,omitempty"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
	Required    bool      `yaml:"required,omitempty" json:"required,omitempty"`
	Enum        []string  `yaml:"enum,omitempty" json:"enum,omitempty"`
	Minimum     *float64  `yaml:"minimum,omitempty" json:"minimum,omitempty"`
	Maximum     *float64  `yaml:"maximum,omitempty" json:"maximum,omitempty"`
	Default     any       `yaml:"default,omitempty" json:"default,omitempty"`
	// Target is a dot-separated path into the upstream MCP arguments object
	// (supporting array indices like "homeActionRequests[0].id"). Defaults to Name.
	Target string `yaml:"target,omitempty" json:"target,omitempty"`
	// ValueMap translates a validated enum or boolean argument into a fixed
	// upstream value (for example action "on" -> "OnOff.On").
	ValueMap map[string]any `yaml:"value_map,omitempty" json:"value_map,omitempty"`
}

// MCPItems describes the element type of an array MCPArg.
type MCPItems struct {
	Type string `yaml:"type" json:"type"`
}

var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ParseManifest reads a YAML (or JSON) manifest and validates it.
func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	return m, m.Validate()
}

// Validate checks the manifest and fills defaults in place.
func (m *Manifest) Validate() error {
	if !slugPattern.MatchString(m.Slug) {
		return fmt.Errorf("manifest slug %q must match %s", m.Slug, slugPattern)
	}
	if m.Transport == "" {
		m.Transport = TransportOpenAPI
	}
	switch m.Transport {
	case TransportOpenAPI:
		if strings.TrimSpace(m.Spec) == "" {
			return fmt.Errorf("manifest %s: spec is required", m.Slug)
		}
		if m.MCP != nil {
			return fmt.Errorf("manifest %s: mcp config is only valid when transport is mcp", m.Slug)
		}
	case TransportMCP:
		if strings.TrimSpace(m.Spec) != "" {
			return fmt.Errorf("manifest %s: spec must be empty when transport is mcp", m.Slug)
		}
		if strings.TrimSpace(m.BaseURL) == "" {
			return fmt.Errorf("manifest %s: base_url is required when transport is mcp", m.Slug)
		}
		if err := validateMCPConfig(m.Slug, m.MCP); err != nil {
			return err
		}
	default:
		return fmt.Errorf("manifest %s: unsupported transport %q", m.Slug, m.Transport)
	}
	if m.BaseURL != "" {
		if err := checkBaseURL(m.BaseURL); err != nil {
			return fmt.Errorf("manifest %s: %w", m.Slug, err)
		}
	} else if m.Auth.Type != AuthNone {
		// Credentials go only to a host the manifest names, never to a
		// server taken from a separately fetched document.
		return fmt.Errorf("manifest %s: base_url is required when auth is not none", m.Slug)
	}
	a := &m.Auth
	switch a.Type {
	case AuthBearer, AuthBasic, AuthNone:
		if a.OAuth2 != nil {
			return fmt.Errorf("manifest %s: auth.oauth2 is only valid when auth.type is oauth2", m.Slug)
		}
	case AuthHeader, AuthQuery:
		if a.OAuth2 != nil {
			return fmt.Errorf("manifest %s: auth.oauth2 is only valid when auth.type is oauth2", m.Slug)
		}
		if strings.TrimSpace(a.Name) == "" {
			return fmt.Errorf("manifest %s: %s auth needs a name", m.Slug, a.Type)
		}
	case AuthOAuth2:
		if err := validateOAuth2Config(m.Slug, a.OAuth2); err != nil {
			return err
		}
	case "":
		return fmt.Errorf("manifest %s: auth.type is required", m.Slug)
	default:
		return fmt.Errorf("manifest %s: unsupported auth type %q", m.Slug, a.Type)
	}
	if len(a.Fields) == 0 {
		switch a.Type {
		case AuthBasic:
			a.Fields = []Field{{Name: "username", Label: "Username", Public: true}, {Name: "password", Label: "Password"}}
		case AuthOAuth2:
			a.Fields = []Field{{Name: "access_token", Label: "Access token"}}
		case AuthNone:
		default:
			a.Fields = []Field{{Name: "api_key", Label: "API key"}}
		}
	}
	seen := map[string]bool{}
	for _, f := range a.Fields {
		if !fieldPattern.MatchString(f.Name) || seen[f.Name] {
			return fmt.Errorf("manifest %s: bad or duplicate credential field %q", m.Slug, f.Name)
		}
		seen[f.Name] = true
	}
	if a.Type == AuthBasic && (!seen["username"] || !seen["password"]) {
		return fmt.Errorf("manifest %s: basic auth needs username and password fields", m.Slug)
	}
	if a.Type == AuthOAuth2 && !seen["access_token"] {
		return fmt.Errorf("manifest %s: oauth2 auth needs an access_token field", m.Slug)
	}
	if m.Check != nil {
		if len(m.Check.RejectedStatus) == 0 {
			m.Check.RejectedStatus = []int{http.StatusUnauthorized, http.StatusForbidden}
		}
		for _, s := range m.Check.RejectedStatus {
			if s < 400 || s > 499 {
				return fmt.Errorf("manifest %s: check.rejected_status %d is not a 4xx status", m.Slug, s)
			}
		}
		switch m.Transport {
		case TransportMCP:
			if strings.TrimSpace(m.Check.MCPTool) == "" {
				return fmt.Errorf("manifest %s: check.mcp_tool is required for mcp transport", m.Slug)
			}
			if m.Check.Path != "" {
				return fmt.Errorf("manifest %s: check.path cannot be used with mcp transport", m.Slug)
			}
		default:
			if m.Check.MCPTool != "" {
				return fmt.Errorf("manifest %s: check.mcp_tool is only valid for mcp transport", m.Slug)
			}
			if m.Check.Method == "" {
				m.Check.Method = http.MethodGet
			}
			m.Check.Method = strings.ToUpper(m.Check.Method)
			if !strings.HasPrefix(m.Check.Path, "/") {
				return fmt.Errorf("manifest %s: check.path must start with /", m.Slug)
			}
			for _, name := range placeholders(m.Check.Path) {
				if !seen[name] {
					return fmt.Errorf("manifest %s: check.path references unknown field %q", m.Slug, name)
				}
			}
		}
	}
	return nil
}

func validateOAuth2Config(slug string, cfg *OAuth2Config) error {
	if cfg == nil {
		return fmt.Errorf("manifest %s: auth.oauth2 is required when auth.type is oauth2", slug)
	}
	if err := checkBaseURL(cfg.AuthorizeURL); err != nil {
		return fmt.Errorf("manifest %s: auth.oauth2.authorize_url: %w", slug, err)
	}
	if err := checkBaseURL(cfg.TokenURL); err != nil {
		return fmt.Errorf("manifest %s: auth.oauth2.token_url: %w", slug, err)
	}
	if cfg.RevokeURL != "" {
		if err := checkBaseURL(cfg.RevokeURL); err != nil {
			return fmt.Errorf("manifest %s: auth.oauth2.revoke_url: %w", slug, err)
		}
	}
	for _, s := range cfg.Scopes {
		if strings.TrimSpace(s) == "" || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("manifest %s: invalid oauth2 scope %q", slug, s)
		}
	}
	return nil
}

func validateMCPConfig(slug string, cfg *MCPConfig) error {
	if cfg == nil {
		return fmt.Errorf("manifest %s: mcp configuration is required", slug)
	}
	if cfg.Path != "" {
		if !strings.HasPrefix(cfg.Path, "/") || strings.ContainsAny(cfg.Path, "?#\\") || strings.HasPrefix(cfg.Path, "//") || hasDotSegment(cfg.Path) {
			return fmt.Errorf("manifest %s: mcp.path %q must be a clean absolute path", slug, cfg.Path)
		}
	}
	if len(cfg.Tools) == 0 {
		return fmt.Errorf("manifest %s: mcp.tools must declare at least one tool", slug)
	}
	seenTools := map[string]bool{}
	for _, t := range cfg.Tools {
		if !fieldPattern.MatchString(t.Name) || seenTools[t.Name] {
			return fmt.Errorf("manifest %s: bad or duplicate mcp tool name %q", slug, t.Name)
		}
		seenTools[t.Name] = true
		if strings.TrimSpace(t.MCPTool) == "" {
			return fmt.Errorf("manifest %s: mcp tool %q needs mcp_tool", slug, t.Name)
		}
		if strings.TrimSpace(t.Description) == "" {
			return fmt.Errorf("manifest %s: mcp tool %q needs description", slug, t.Name)
		}
		seenArgs := map[string]bool{}
		for _, arg := range t.Arguments {
			if !fieldPattern.MatchString(arg.Name) || seenArgs[arg.Name] {
				return fmt.Errorf("manifest %s: mcp tool %q has bad or duplicate argument %q", slug, t.Name, arg.Name)
			}
			seenArgs[arg.Name] = true
			if err := validateMCPArg(slug, t.Name, arg); err != nil {
				return err
			}
		}
		for _, name := range t.RequireAnyOf {
			if !seenArgs[name] {
				return fmt.Errorf("manifest %s: mcp tool %q require_any_of references unknown argument %q", slug, t.Name, name)
			}
		}
		for target := range t.Static {
			if _, err := parseTargetPath(target); err != nil {
				return fmt.Errorf("manifest %s: mcp tool %q static target %q: %w", slug, t.Name, target, err)
			}
		}
	}
	return nil
}

func validateMCPArg(slug, toolName string, arg MCPArg) error {
	switch arg.Type {
	case "string", "integer", "number", "boolean", "array":
	default:
		return fmt.Errorf("manifest %s: mcp tool %q argument %q has unsupported type %q", slug, toolName, arg.Name, arg.Type)
	}
	if arg.Type == "array" {
		if arg.Items == nil {
			return fmt.Errorf("manifest %s: mcp tool %q array argument %q requires items", slug, toolName, arg.Name)
		}
		switch arg.Items.Type {
		case "string", "integer", "number", "boolean":
		default:
			return fmt.Errorf("manifest %s: mcp tool %q argument %q has unsupported items.type %q", slug, toolName, arg.Name, arg.Items.Type)
		}
	} else if arg.Items != nil {
		return fmt.Errorf("manifest %s: mcp tool %q argument %q sets items on non-array type %q", slug, toolName, arg.Name, arg.Type)
	}
	if (arg.Minimum != nil || arg.Maximum != nil) && arg.Type != "integer" && arg.Type != "number" {
		return fmt.Errorf("manifest %s: mcp tool %q argument %q sets min/max on non-numeric type %q", slug, toolName, arg.Name, arg.Type)
	}
	if arg.Minimum != nil && arg.Maximum != nil && *arg.Minimum > *arg.Maximum {
		return fmt.Errorf("manifest %s: mcp tool %q argument %q has minimum > maximum", slug, toolName, arg.Name)
	}
	if len(arg.Enum) > 0 && arg.Type != "string" {
		return fmt.Errorf("manifest %s: mcp tool %q argument %q sets enum on non-string type %q", slug, toolName, arg.Name, arg.Type)
	}
	if arg.Target != "" {
		if _, err := parseTargetPath(arg.Target); err != nil {
			return fmt.Errorf("manifest %s: mcp tool %q argument %q target %q: %w", slug, toolName, arg.Name, arg.Target, err)
		}
	}
	if len(arg.ValueMap) > 0 {
		switch arg.Type {
		case "string":
			if len(arg.Enum) == 0 {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q with value_map must declare enum", slug, toolName, arg.Name)
			}
			for _, v := range arg.Enum {
				if _, ok := arg.ValueMap[v]; !ok {
					return fmt.Errorf("manifest %s: mcp tool %q argument %q enum value %q missing from value_map", slug, toolName, arg.Name, v)
				}
			}
		case "boolean":
			if _, ok := arg.ValueMap["true"]; !ok {
				return fmt.Errorf("manifest %s: mcp tool %q boolean argument %q value_map missing \"true\"", slug, toolName, arg.Name)
			}
			if _, ok := arg.ValueMap["false"]; !ok {
				return fmt.Errorf("manifest %s: mcp tool %q boolean argument %q value_map missing \"false\"", slug, toolName, arg.Name)
			}
		default:
			return fmt.Errorf("manifest %s: mcp tool %q argument %q value_map only supports string enum or boolean", slug, toolName, arg.Name)
		}
	}
	if arg.Default != nil {
		switch arg.Type {
		case "string":
			s, ok := arg.Default.(string)
			if !ok {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q default must be string", slug, toolName, arg.Name)
			}
			if len(arg.Enum) > 0 && !slices.Contains(arg.Enum, s) {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q default %q is not in enum", slug, toolName, arg.Name, s)
			}
		case "boolean":
			if _, ok := arg.Default.(bool); !ok {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q default must be boolean", slug, toolName, arg.Name)
			}
		case "integer":
			if _, ok := asInt64(arg.Default); !ok {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q default must be integer", slug, toolName, arg.Name)
			}
		case "number":
			if _, ok := asFloat64(arg.Default); !ok {
				return fmt.Errorf("manifest %s: mcp tool %q argument %q default must be number", slug, toolName, arg.Name)
			}
		}
	}
	return nil
}

type targetSegment struct {
	key   string
	index int // -1 if not an array element
}

func parseTargetPath(path string) ([]targetSegment, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("empty target path")
	}
	parts := strings.Split(path, ".")
	segs := make([]targetSegment, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("empty segment in target path")
		}
		seg := targetSegment{key: p, index: -1}
		if i := strings.IndexByte(p, '['); i >= 0 {
			if !strings.HasSuffix(p, "]") || i == 0 {
				return nil, fmt.Errorf("invalid array segment %q", p)
			}
			seg.key = p[:i]
			idxStr := p[i+1 : len(p)-1]
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 || idx > 16 {
				return nil, fmt.Errorf("invalid array index %q", idxStr)
			}
			seg.index = idx
		}
		if !targetKeyPattern.MatchString(seg.key) {
			return nil, fmt.Errorf("invalid segment key %q", seg.key)
		}
		segs = append(segs, seg)
	}
	return segs, nil
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case float64:
		if float64(int64(n)) == n {
			return int64(n), true
		}
	}
	return 0, false
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// keyField is the field whose value bearer, header, query and oauth2 auth send.
func (a Auth) keyField() string {
	if a.Type == AuthOAuth2 {
		for _, f := range a.Fields {
			if f.Name == "access_token" {
				return f.Name
			}
		}
	}
	if len(a.Fields) == 0 {
		return ""
	}
	return a.Fields[0].Name
}

var (
	fieldPattern       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	targetKeyPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	placeholderPattern = regexp.MustCompile(`\{([^{}]+)\}`)
)

func placeholders(path string) []string {
	var out []string
	for _, m := range placeholderPattern.FindAllStringSubmatch(path, -1) {
		out = append(out, m[1])
	}
	return out
}

func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid base URL %q", raw)
	}
	if !allowedScheme(u) {
		return fmt.Errorf("base URL %q must use https (http only on loopback)", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("base URL %q must not carry credentials, a query or a fragment", raw)
	}
	return nil
}

// allowedScheme accepts https, and http only for a loopback host.
func allowedScheme(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname()))
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
