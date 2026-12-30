package connectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/omniaura/go-kit/errs"
)

type mcpToolSpec struct {
	mcpTool      string
	args         []compiledMCPArg
	byName       map[string]compiledMCPArg
	requireAnyOf []string
	static       []compiledStatic
}

type compiledMCPArg struct {
	arg        MCPArg
	targetSegs []targetSegment
}

type compiledStatic struct {
	segs  []targetSegment
	value any
}

// NewMCP builds a connector backed by a Streamable HTTP MCP endpoint from a
// manifest with transport: mcp.
func NewMCP(m Manifest, opts ...Option) (*Connector, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Transport != TransportMCP || m.MCP == nil {
		return nil, fmt.Errorf("connector %s: manifest transport is %q, not mcp", m.Slug, m.Transport)
	}
	o := collect(opts)
	baseURL := o.baseURL
	if baseURL == "" {
		baseURL = m.BaseURL
	}
	if err := checkBaseURL(baseURL); err != nil {
		return nil, fmt.Errorf("connector %s: %w", m.Slug, err)
	}
	if o.tokenURL != "" {
		if err := checkBaseURL(o.tokenURL); err != nil {
			return nil, fmt.Errorf("connector %s: token URL: %w", m.Slug, err)
		}
	}
	if o.authorizeURL != "" {
		if err := checkBaseURL(o.authorizeURL); err != nil {
			return nil, fmt.Errorf("connector %s: authorize URL: %w", m.Slug, err)
		}
	}
	if o.revokeURL != "" {
		if err := checkBaseURL(o.revokeURL); err != nil {
			return nil, fmt.Errorf("connector %s: revoke URL: %w", m.Slug, err)
		}
	}
	base, _ := url.Parse(strings.TrimRight(baseURL, "/"))
	c := &Connector{
		manifest:     m,
		base:         base,
		byName:       map[string]int{},
		client:       limitedClient(o.client, o.maxBytes),
		maxBytes:     o.maxBytes,
		timeout:      o.timeout,
		confirmer:    o.confirmer,
		authorizeURL: o.authorizeURL,
		tokenURL:     o.tokenURL,
		revokeURL:    o.revokeURL,
	}
	allowWrites := m.Tools.AllowWrites == nil || *m.Tools.AllowWrites
	for _, mt := range m.MCP.Tools {
		name := mcpToolName(m, mt.Name)
		if !selectedMCP(m.Tools, mt.Name, name) {
			continue
		}
		if !allowWrites && !mt.ReadOnly {
			continue
		}
		tool, err := buildMCPTool(name, m.MCP.Path, mt, matchMCPFilter(m.Tools.RequireConfirmation, mt.Name, name))
		if err != nil {
			return nil, fmt.Errorf("connector %s: tool %s: %w", m.Slug, mt.Name, err)
		}
		if _, dup := c.byName[tool.Name]; dup {
			return nil, fmt.Errorf("connector %s: two tools map to %s; rename one with tools.names", m.Slug, tool.Name)
		}
		c.byName[tool.Name] = len(c.tools)
		c.tools = append(c.tools, tool)
	}
	for _, want := range m.Tools.Include {
		if !c.offersMCP(want) {
			return nil, fmt.Errorf("connector %s: tools.include names %q, which the manifest does not offer", m.Slug, want)
		}
	}
	for _, drop := range m.Tools.Exclude {
		found := false
		for _, mt := range m.MCP.Tools {
			if drop == mt.Name || drop == mcpToolName(m, mt.Name) {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("connector %s: tools.exclude names %q, which the manifest does not offer", m.Slug, drop)
		}
	}
	for _, reqConf := range m.Tools.RequireConfirmation {
		if !c.offersMCP(reqConf) {
			return nil, fmt.Errorf("connector %s: tools.require_confirmation names %q, which the manifest does not offer", m.Slug, reqConf)
		}
	}
	return c, nil
}

func (c *Connector) offersMCP(want string) bool {
	for _, t := range c.tools {
		if t.Name == want || t.OperationID == want {
			return true
		}
	}
	return false
}

func mcpToolName(m Manifest, shortName string) string {
	base := shortName
	if renamed, ok := m.Tools.Names[shortName]; ok && renamed != "" {
		base = renamed
	}
	base = camelToSnake(base)
	name := strings.Trim(nonName.ReplaceAllString(strings.ToUpper(m.Slug+"_"+base), "_"), "_")
	if len(name) > maxToolName {
		name = strings.TrimRight(name[:maxToolName], "_")
	}
	return name
}

func matchMCPFilter(list []string, shortName, fullName string) bool {
	for _, s := range list {
		if s == shortName || s == fullName {
			return true
		}
	}
	return false
}

func selectedMCP(f ToolFilter, shortName, fullName string) bool {
	if len(f.Include) > 0 && !matchMCPFilter(f.Include, shortName, fullName) {
		return false
	}
	return !matchMCPFilter(f.Exclude, shortName, fullName)
}

func buildMCPTool(name, path string, mt MCPTool, filterConfirm bool) (Tool, error) {
	props := map[string]any{}
	var required []string
	spec := &mcpToolSpec{
		mcpTool:      mt.MCPTool,
		byName:       make(map[string]compiledMCPArg, len(mt.Arguments)),
		requireAnyOf: slices.Clone(mt.RequireAnyOf),
	}
	staticKeys := make([]string, 0, len(mt.Static))
	for k := range mt.Static {
		staticKeys = append(staticKeys, k)
	}
	sort.Strings(staticKeys)
	for _, k := range staticKeys {
		segs, err := parseTargetPath(k)
		if err != nil {
			return Tool{}, err
		}
		spec.static = append(spec.static, compiledStatic{segs: segs, value: mt.Static[k]})
	}
	for _, arg := range mt.Arguments {
		target := arg.Target
		if target == "" {
			target = arg.Name
		}
		segs, err := parseTargetPath(target)
		if err != nil {
			return Tool{}, err
		}
		ca := compiledMCPArg{arg: arg, targetSegs: segs}
		spec.args = append(spec.args, ca)
		spec.byName[arg.Name] = ca

		s := map[string]any{"type": arg.Type}
		if arg.Description != "" {
			s["description"] = arg.Description
		}
		if arg.Items != nil {
			s["items"] = map[string]any{"type": arg.Items.Type}
		}
		if len(arg.Enum) > 0 {
			s["enum"] = slices.Clone(arg.Enum)
		}
		if arg.Minimum != nil {
			s["minimum"] = *arg.Minimum
		}
		if arg.Maximum != nil {
			s["maximum"] = *arg.Maximum
		}
		if arg.Default != nil {
			s["default"] = arg.Default
		}
		props[arg.Name] = s
		if arg.Required {
			required = append(required, arg.Name)
		}
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		sort.Strings(required)
		schema["required"] = required
	}
	rawSchema, err := json.Marshal(schema)
	if err != nil {
		return Tool{}, fmt.Errorf("schema does not encode: %w", err)
	}
	desc := strings.TrimSpace(mt.Description)
	if len(desc) > maxDescription {
		cut := maxDescription - len("…")
		for cut > 0 && !isRuneStart(desc[cut]) {
			cut--
		}
		desc = strings.TrimSpace(desc[:cut]) + "…"
	}
	return Tool{
		Name:                 name,
		Description:          desc,
		Schema:               rawSchema,
		OperationID:          mt.Name,
		Method:               http.MethodPost,
		Path:                 path,
		ReadOnly:             mt.ReadOnly,
		RequiresConfirmation: mt.RequiresConfirmation || filterConfirm,
		mcpSpec:              spec,
	}, nil
}

func isRuneStart(b byte) bool { return (b & 0xC0) != 0x80 }

func (c *Connector) executeMCP(ctx context.Context, creds Credentials, t Tool, rawArgs json.RawMessage) (Result, error) {
	payload, err := buildMCPArguments(ctx, t.mcpSpec, rawArgs)
	if err != nil {
		return Result{}, err
	}
	if err := c.enforceConfirmation(ctx, t, rawArgs); err != nil {
		return Result{}, err
	}
	return c.sendMCP(ctx, creds, t.mcpSpec.mcpTool, payload)
}

func buildMCPArguments(ctx context.Context, spec *mcpToolSpec, rawArgs json.RawMessage) (map[string]any, error) {
	values := map[string]json.RawMessage{}
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &values); err != nil {
			return nil, ErrInvalidArguments.New(ctx).AddError(err).Field("arguments", "must be a JSON object")
		}
	}
	for key := range values {
		if _, known := spec.byName[key]; !known {
			return nil, ErrInvalidArguments.New(ctx).Field(key, "is not an argument of this tool")
		}
	}
	for _, ca := range spec.args {
		if !ca.arg.Required {
			continue
		}
		v, ok := values[ca.arg.Name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, ErrInvalidArguments.New(ctx).Field(ca.arg.Name, "is required")
		}
	}
	if len(spec.requireAnyOf) > 0 {
		anyPresent := false
		for _, name := range spec.requireAnyOf {
			if v, ok := values[name]; ok && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				anyPresent = true
				break
			}
		}
		if !anyPresent {
			return nil, ErrInvalidArguments.New(ctx).Field(strings.Join(spec.requireAnyOf, "/"), "at least one of these arguments is required")
		}
	}

	payload := map[string]any{}
	for _, st := range spec.static {
		setTargetPath(payload, st.segs, deepCopyAny(st.value))
	}
	for _, ca := range spec.args {
		raw, provided := values[ca.arg.Name]
		if provided && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			provided = false
		}
		var val any
		if provided {
			var err error
			val, err = validateMCPArgValue(ca.arg, raw)
			if err != nil {
				return nil, ErrInvalidArguments.New(ctx).Field(ca.arg.Name, err.Error())
			}
		} else if ca.arg.Default != nil {
			val = deepCopyAny(ca.arg.Default)
		} else {
			continue
		}
		if len(ca.arg.ValueMap) > 0 {
			var key string
			switch tv := val.(type) {
			case string:
				key = tv
			case bool:
				key = strconv.FormatBool(tv)
			default:
				return nil, ErrInvalidArguments.New(ctx).Field(ca.arg.Name, "invalid mapped value")
			}
			mapped, ok := ca.arg.ValueMap[key]
			if !ok {
				return nil, ErrInvalidArguments.New(ctx).Field(ca.arg.Name, "value is not allowed")
			}
			val = deepCopyAny(mapped)
		}
		setTargetPath(payload, ca.targetSegs, val)
	}
	return payload, nil
}

func validateMCPArgValue(arg MCPArg, raw json.RawMessage) (any, error) {
	switch arg.Type {
	case "string":
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, errors.New("must be a string")
		}
		if arg.Required && strings.TrimSpace(s) == "" {
			return nil, errors.New("must be a non-empty string")
		}
		if len(arg.Enum) > 0 && !slices.Contains(arg.Enum, s) {
			return nil, fmt.Errorf("must be one of: %s", strings.Join(arg.Enum, ", "))
		}
		return s, nil
	case "boolean":
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, errors.New("must be a boolean")
		}
		return b, nil
	case "integer":
		n, err := parseStrictInt64(raw)
		if err != nil {
			return nil, errors.New("must be an integer")
		}
		f := float64(n)
		if arg.Minimum != nil && f < *arg.Minimum {
			return nil, fmt.Errorf("must be >= %v", *arg.Minimum)
		}
		if arg.Maximum != nil && f > *arg.Maximum {
			return nil, fmt.Errorf("must be <= %v", *arg.Maximum)
		}
		return n, nil
	case "number":
		f, err := parseStrictFloat64(raw)
		if err != nil {
			return nil, errors.New("must be a finite number")
		}
		if arg.Minimum != nil && f < *arg.Minimum {
			return nil, fmt.Errorf("must be >= %v", *arg.Minimum)
		}
		if arg.Maximum != nil && f > *arg.Maximum {
			return nil, fmt.Errorf("must be <= %v", *arg.Maximum)
		}
		return f, nil
	case "array":
		var elems []json.RawMessage
		if err := json.Unmarshal(raw, &elems); err != nil {
			return nil, errors.New("must be an array")
		}
		out := make([]any, 0, len(elems))
		itemArg := MCPArg{Type: arg.Items.Type}
		for _, elem := range elems {
			v, err := validateMCPArgValue(itemArg, elem)
			if err != nil {
				return nil, fmt.Errorf("array element %s", err.Error())
			}
			out = append(out, v)
		}
		return out, nil
	default:
		return nil, errors.New("unsupported argument type")
	}
}

func parseStrictInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' || trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == 't' || trimmed[0] == 'f' || trimmed[0] == 'n' {
		return 0, errors.New("not a number")
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err != nil {
		return 0, err
	}
	if i, err := num.Int64(); err == nil {
		return i, nil
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, errors.New("not an integer")
	}
	if f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
		return 0, errors.New("integer out of range")
	}
	return int64(f), nil
}

func parseStrictFloat64(raw json.RawMessage) (float64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' || trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == 't' || trimmed[0] == 'f' || trimmed[0] == 'n' {
		return 0, errors.New("not a number")
	}
	var f float64
	if err := json.Unmarshal(trimmed, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, errors.New("not a finite number")
	}
	return f, nil
}

func setTargetPath(root map[string]any, segs []targetSegment, val any) {
	cur := root
	for i, seg := range segs {
		last := i == len(segs)-1
		if seg.index < 0 {
			if last {
				cur[seg.key] = val
				return
			}
			next, ok := cur[seg.key].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[seg.key] = next
			}
			cur = next
			continue
		}
		list, _ := cur[seg.key].([]any)
		for len(list) <= seg.index {
			list = append(list, nil)
		}
		if last {
			list[seg.index] = val
			cur[seg.key] = list
			return
		}
		next, ok := list[seg.index].(map[string]any)
		if !ok {
			next = map[string]any{}
			list[seg.index] = next
		}
		cur[seg.key] = list
		cur = next
	}
}

func deepCopyAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = deepCopyAny(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = deepCopyAny(val)
		}
		return out
	default:
		return v
	}
}

type jsonRPCRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      int            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type mcpCallResult struct {
	Content           []mcpContent    `json:"content,omitempty"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

func (c *Connector) sendMCP(ctx context.Context, creds Credentials, mcpToolName string, mcpArgs map[string]any) (Result, error) {
	headers := http.Header{}
	query := url.Values{}
	if err := c.authorize(ctx, creds, headers, query); err != nil {
		return Result{}, err
	}
	endpoint := c.base.String() + c.manifest.MCP.Path
	u, err := url.Parse(endpoint)
	if err != nil || u.Host != c.base.Host || u.Scheme != c.base.Scheme || u.User != nil {
		return Result{}, ErrInvalidArguments.New(ctx).Field("path", "does not stay on the app's host")
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	if mcpArgs == nil {
		mcpArgs = map[string]any{}
	}
	reqBody, err := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]any{
			"name":      mcpToolName,
			"arguments": mcpArgs,
		},
	})
	if err != nil {
		return Result{}, ErrInvalidArguments.New(ctx).AddError(err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, u.String(), bytes.NewReader(reqBody))
	if err != nil {
		return Result{}, ErrRequestFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("mcp_tool", mcpToolName))
	}
	for k := range headers {
		httpReq.Header.Set(k, headers.Get(k))
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return Result{}, ErrRequestFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("mcp_tool", mcpToolName))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return Result{}, ErrRequestFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("mcp_tool", mcpToolName))
	}
	truncated := false
	if int64(len(raw)) > c.maxBytes {
		raw = raw[:c.maxBytes]
		truncated = true
	}

	// Blocked redirects (3xx) are returned as results, matching OpenAPI behavior.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		r := c.result(resp.StatusCode, raw)
		r.Truncated = r.Truncated || truncated
		return r, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if classified := c.classifyMCPError(ctx, resp.StatusCode, resp.Header, raw); classified != nil {
			return Result{}, classified
		}
		capBody := raw
		if len(capBody) > upstreamBodyCap {
			capBody = capBody[:upstreamBodyCap]
			truncated = true
		}
		r := c.result(resp.StatusCode, capBody)
		r.Truncated = r.Truncated || truncated
		return r, nil
	}

	if truncated {
		r := c.result(http.StatusOK, raw)
		r.Truncated = true
		return r, nil
	}

	envelope := raw
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if strings.EqualFold(mediaType, "text/event-stream") {
		msg, err := extractSSEResponse(raw)
		if err != nil {
			return Result{}, ErrRequestFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("mcp_tool", mcpToolName))
		}
		envelope = msg
	}

	var rpc jsonRPCResponse
	if err := json.Unmarshal(envelope, &rpc); err != nil {
		return Result{}, ErrRequestFailed.New(ctx).AddPrivateError(err).AddAttrs(errs.String("connector", c.manifest.Slug), errs.String("mcp_tool", mcpToolName))
	}
	if rpc.Error != nil {
		errJSON, _ := json.Marshal(rpc.Error)
		if classified := c.classifyMCPError(ctx, 0, resp.Header, errJSON); classified != nil {
			return Result{}, classified
		}
		r := c.result(inferStatusFromText(rpc.Error.Message+" "+string(rpc.Error.Data)), errJSON)
		return r, nil
	}
	if len(bytes.TrimSpace(rpc.Result)) == 0 {
		return c.result(http.StatusOK, []byte(`{}`)), nil
	}

	var callRes mcpCallResult
	if err := json.Unmarshal(rpc.Result, &callRes); err != nil {
		return c.result(http.StatusOK, rpc.Result), nil
	}
	body := extractMCPToolBody(callRes, rpc.Result)
	if callRes.IsError {
		if classified := c.classifyMCPError(ctx, 0, resp.Header, body); classified != nil {
			return Result{}, classified
		}
		r := c.result(inferStatusFromText(string(body)), body)
		return r, nil
	}
	return c.result(http.StatusOK, body), nil
}

func extractMCPToolBody(res mcpCallResult, fallback json.RawMessage) []byte {
	if sc := bytes.TrimSpace(res.StructuredContent); len(sc) > 0 && !bytes.Equal(sc, []byte("null")) {
		return sc
	}
	var texts []string
	for _, item := range res.Content {
		if item.Type == "text" && strings.TrimSpace(item.Text) != "" {
			texts = append(texts, item.Text)
		}
	}
	if len(texts) == 1 {
		return []byte(texts[0])
	}
	if len(texts) > 1 {
		return []byte(strings.Join(texts, "\n"))
	}
	return fallback
}

func extractSSEResponse(raw []byte) ([]byte, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), len(raw)+1024)
	var dataLines []string
	var lastPayload []byte

	flush := func() ([]byte, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		payload := bytes.TrimSpace([]byte(strings.Join(dataLines, "\n")))
		dataLines = dataLines[:0]
		if len(payload) == 0 {
			return nil, false
		}
		lastPayload = payload
		var probe struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(payload, &probe) == nil {
			id := bytes.TrimSpace(probe.ID)
			if bytes.Equal(id, []byte("1")) || bytes.Equal(id, []byte(`"1"`)) {
				return payload, true
			}
		}
		return nil, false
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if payload, ok := flush(); ok {
				return payload, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			if strings.HasPrefix(after, " ") {
				after = after[1:]
			}
			dataLines = append(dataLines, after)
		}
	}
	if payload, ok := flush(); ok {
		return payload, nil
	}
	if len(lastPayload) > 0 {
		return lastPayload, nil
	}
	return nil, errors.New("SSE stream contained no JSON-RPC message")
}

func (c *Connector) classifyMCPError(ctx context.Context, status int, hdr http.Header, body []byte) error {
	lower := strings.ToLower(string(body))

	// Rate limiting (HTTP 429 or RESOURCE_EXHAUSTED / rate limit errors).
	if status == http.StatusTooManyRequests ||
		strings.Contains(lower, "resource_exhausted") ||
		strings.Contains(lower, "rate_limit") ||
		strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "quota exceeded") {
		e := ErrRateLimited.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug))
		if status > 0 {
			e = e.AddAttrs(errs.Int("status", status))
		}
		if d, ok := parseRetryAfter(hdr.Get("Retry-After")); ok {
			e = e.RetryAfter(d)
		}
		return e
	}

	// Missing subscription (HTTP 402 or Google Home Premium / subscription errors).
	if status == http.StatusPaymentRequired ||
		strings.Contains(lower, "subscription_required") ||
		strings.Contains(lower, "subscription required") ||
		strings.Contains(lower, "missing subscription") ||
		strings.Contains(lower, "no active subscription") ||
		strings.Contains(lower, "google home premium") ||
		(strings.Contains(lower, "subscription") && (strings.Contains(lower, "failed_precondition") || strings.Contains(lower, "permission_denied") || status == http.StatusForbidden)) {
		e := ErrSubscriptionRequired.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug))
		if status > 0 {
			e = e.AddAttrs(errs.Int("status", status))
		}
		return e
	}

	// Revoked or expired authorization.
	isRevokedAuth := status == http.StatusUnauthorized ||
		strings.Contains(lower, "unauthenticated") ||
		strings.Contains(lower, "invalid_token") ||
		strings.Contains(lower, "token_revoked") ||
		strings.Contains(lower, "token has been expired or revoked") ||
		strings.Contains(lower, "invalid_grant") ||
		strings.Contains(lower, "access_token_scope_insufficient") ||
		strings.Contains(lower, "insufficient_scope")
	if isRevokedAuth {
		factory := ErrCredentialsRejected
		if c.manifest.Auth.Type == AuthOAuth2 {
			factory = ErrAuthRevoked
		}
		e := factory.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug))
		if status > 0 {
			e = e.AddAttrs(errs.Int("status", status))
		}
		return e
	}

	return nil
}

func inferStatusFromText(msg string) int {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "not_found") || strings.Contains(lower, "not found"):
		return http.StatusNotFound
	case strings.Contains(lower, "permission_denied") || strings.Contains(lower, "prohibited") || strings.Contains(lower, "forbidden"):
		return http.StatusForbidden
	case strings.Contains(lower, "invalid_argument") || strings.Contains(lower, "out_of_range") || strings.Contains(lower, "bad request"):
		return http.StatusBadRequest
	case strings.Contains(lower, "unavailable") || strings.Contains(lower, "offline"):
		return http.StatusServiceUnavailable
	case strings.Contains(lower, "deadline_exceeded"):
		return http.StatusGatewayTimeout
	default:
		return http.StatusBadRequest
	}
}

func (c *Connector) checkMCP(ctx context.Context, creds Credentials) error {
	chk := c.manifest.Check
	if chk == nil {
		return ErrNoCheck.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug))
	}
	r, err := c.sendMCP(ctx, creds, chk.MCPTool, chk.MCPArguments)
	if err != nil {
		if ErrMissingCredentials.Is(err) ||
			ErrAuthRevoked.Is(err) ||
			ErrCredentialsRejected.Is(err) ||
			ErrSubscriptionRequired.Is(err) ||
			ErrRateLimited.Is(err) {
			return err
		}
		return ErrCheckUnavailable.New(ctx).AddError(err)
	}
	switch {
	case r.OK():
		return nil
	case slices.Contains(chk.RejectedStatus, r.Status):
		if c.manifest.Auth.Type == AuthOAuth2 {
			return ErrAuthRevoked.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", r.Status))
		}
		return ErrCredentialsRejected.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", r.Status))
	default:
		return ErrCheckUnavailable.New(ctx).AddAttrs(errs.String("connector", c.manifest.Slug), errs.Int("status", r.Status))
	}
}
