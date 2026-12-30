package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/omniaura/connectors"
)

func TestCLIGoogleHomeListToolsCheckAndConfirmCall(t *testing.T) {
	ctx := context.Background()
	if err := run(ctx, []string{"list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := run(ctx, []string{"tools", "google_home"}); err != nil {
		t.Fatalf("tools google_home: %v", err)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer cli-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ok":true}}}`)
	}))
	defer srv.Close()

	// Copy the embedded Google Home manifest pointing base_url at the local mock server.
	raw, err := os.ReadFile(filepath.Join("..", "..", "manifests", "google_home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	localManifest := strings.Replace(string(raw), "base_url: https://home.googleapis.com", "base_url: "+srv.URL, 1)
	if !strings.Contains(localManifest, "base_url: "+srv.URL) {
		t.Fatal("failed to rewrite base_url in test manifest")
	}
	manifestPath := filepath.Join(t.TempDir(), "google_home.yaml")
	if err := os.WriteFile(manifestPath, []byte(localManifest), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CONNECTOR_ACCESS_TOKEN", "cli-tok")
	if err := run(ctx, []string{"check", manifestPath}); err != nil {
		t.Fatalf("check: %v", err)
	}

	// Lock call without --confirm must be rejected before calling upstream.
	before := calls.Load()
	err = run(ctx, []string{"call", manifestPath, "GOOGLE_HOME_LOCK_DEVICE", `{"device_id":"device@lock1","device_type":"DoorLockDevice"}`})
	if !connectors.ErrConfirmationRequired.Is(err) || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("expected ErrConfirmationRequired with --confirm hint, got %v", err)
	}
	if calls.Load() != before {
		t.Fatalf("unconfirmed CLI lock reached upstream")
	}

	// Lock call with --confirm succeeds.
	if err := run(ctx, []string{"call", "--confirm", manifestPath, "GOOGLE_HOME_LOCK_DEVICE", `{"device_id":"device@lock1","device_type":"DoorLockDevice"}`}); err != nil {
		t.Fatalf("confirmed CLI lock failed: %v", err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("expected 1 upstream call for confirmed lock, got %d", calls.Load()-before)
	}
}
