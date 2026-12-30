package afconnect_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/omniaura/agentflow/runtime/afagent"
	"github.com/omniaura/connectors"
	afconnect "github.com/omniaura/connectors/adapters/agentflow"
	"github.com/omniaura/connectors/manifests"
	"github.com/omniaura/connectors/spec"
)

func TestCatalogRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"id":"`+r.URL.Path+`"}`)
	}))
	defer srv.Close()
	doc, err := spec.Parse([]byte(`{"openapi":"3.1.0","paths":{"/items/{id}":{"get":{"operationId":"getItem","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c, err := connectors.New(connectors.Manifest{Slug: "demo", Spec: "inline", BaseURL: "https://demo.example", Auth: connectors.Auth{Type: connectors.AuthBearer}}, doc, connectors.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	catalog, err := afagent.PrepareTools(ctx, nil, afconnect.Specs(c), nil)
	if err != nil {
		t.Fatalf("agentflow refused the generated schemas: %v", err)
	}
	if len(catalog.Tools) != 1 || catalog.Tools[0].Name != "DEMO_GET_ITEM" {
		t.Fatalf("tools = %+v", catalog.Tools)
	}
	dispatch := afconnect.Dispatcher(c, func(context.Context) (connectors.Credentials, error) {
		return connectors.Credentials{"api_key": "k"}, nil
	})
	out, err := catalog.Dispatch(ctx, afagent.ToolCall{ID: "1", Name: "DEMO_GET_ITEM", Arguments: `{"id":"42"}`}, nil, dispatch)
	if err != nil || out != `{"id":"/items/42"}` {
		t.Fatalf("out = %q err = %v", out, err)
	}
	// A wrong argument comes back as text the model can act on.
	out, err = catalog.Dispatch(ctx, afagent.ToolCall{ID: "2", Name: "DEMO_GET_ITEM", Arguments: `{"id":"1","colour":"red"}`}, nil, dispatch)
	if err != nil || !strings.Contains(out, "colour is not an argument of this tool") {
		t.Fatalf("out = %q err = %v", out, err)
	}
}

func TestGoogleHomeMCPThroughAgentflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"structures":[{"structureId":"s1","displayName":"Home"}]}}}`)
	}))
	defer srv.Close()

	m, err := manifests.Get("google_home")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := connectors.Load(ctx, m, connectors.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := afagent.PrepareTools(ctx, nil, afconnect.Specs(c), nil)
	if err != nil {
		t.Fatalf("agentflow refused Google Home schemas: %v", err)
	}
	dispatch := afconnect.Dispatcher(c, func(context.Context) (connectors.Credentials, error) {
		return connectors.Credentials{"access_token": "gh-tok"}, nil
	})

	// Discovery succeeds through agentflow.
	out, err := catalog.Dispatch(ctx, afagent.ToolCall{ID: "1", Name: "GOOGLE_HOME_LIST_HOMES", Arguments: `{}`}, nil, dispatch)
	if err != nil || !strings.Contains(out, `"structureId":"s1"`) {
		t.Fatalf("list_homes: out=%q err=%v", out, err)
	}

	// Unconfirmed lock action propagates ErrConfirmationRequired to the host (not swallowed).
	_, err = catalog.Dispatch(ctx, afagent.ToolCall{ID: "2", Name: "GOOGLE_HOME_LOCK_DEVICE", Arguments: `{"device_id":"device@lock1","device_type":"DoorLockDevice"}`}, nil, dispatch)
	if !connectors.ErrConfirmationRequired.Is(err) {
		t.Fatalf("unconfirmed lock should return ErrConfirmationRequired, got %v", err)
	}

	// Model-supplied confirm flag returns actionable invalid-argument feedback.
	out, err = catalog.Dispatch(ctx, afagent.ToolCall{ID: "3", Name: "GOOGLE_HOME_LOCK_DEVICE", Arguments: `{"device_id":"device@lock1","device_type":"DoorLockDevice","confirm":true}`}, nil, dispatch)
	if err != nil || !strings.Contains(out, "confirm is not an argument of this tool") {
		t.Fatalf("model confirm flag: out=%q err=%v", out, err)
	}

	// Confirmed lock with host Confirmer succeeds.
	cConfirmed, err := connectors.Load(ctx, m, connectors.WithBaseURL(srv.URL), connectors.WithConfirmer(func(_ context.Context, req connectors.ConfirmationRequest) error {
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	dispatchConfirmed := afconnect.Dispatcher(cConfirmed, func(context.Context) (connectors.Credentials, error) {
		return connectors.Credentials{"access_token": "gh-tok"}, nil
	})
	out, err = catalog.Dispatch(ctx, afagent.ToolCall{ID: "4", Name: "GOOGLE_HOME_LOCK_DEVICE", Arguments: `{"device_id":"device@lock1","device_type":"DoorLockDevice"}`}, nil, dispatchConfirmed)
	if err != nil || out == "" {
		t.Fatalf("confirmed lock: out=%q err=%v", out, err)
	}

	// Revoked credentials propagate ErrAuthRevoked to the host.
	dispatchRevoked := afconnect.Dispatcher(c, func(context.Context) (connectors.Credentials, error) {
		return connectors.Credentials{"access_token": "revoked"}, nil
	})
	if _, err := catalog.Dispatch(ctx, afagent.ToolCall{ID: "5", Name: "GOOGLE_HOME_LIST_HOMES", Arguments: `{}`}, nil, dispatchRevoked); !connectors.ErrAuthRevoked.Is(err) {
		t.Fatalf("revoked token should return ErrAuthRevoked, got %v", err)
	}
}
