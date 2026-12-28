package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestAuthArchiveDrain(t *testing.T) {
	dir := t.TempDir()
	up := new(upstream.Client)
	if err := up.StartAuthArchive(dir); err != nil {
		t.Fatal(err)
	}
	defer up.CloseAuthArchive()
	started, release, closing := make(chan struct{}), make(chan struct{}), make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		up.ObserveFrame(nil, &upstream.Error{Status: 401, Code: 401})
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	srv.Config.RegisterOnShutdown(func() { close(closing) })
	srv.Start()
	defer srv.Close()
	go func() {
		resp, err := srv.Client().Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := drainProducers(ctx, srv.Config, func() { up.ObserveFrame(nil, &upstream.Error{Status: 401, Code: 12153}) })
		up.CloseAuthArchive()
		done <- err
	}()
	<-closing
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	fresh := new(upstream.Client)
	if err := fresh.StartAuthArchive(dir); err != nil {
		t.Fatal(err)
	}
	defer fresh.CloseAuthArchive()
	rows, _, err := fresh.ReadAuthArchive(5, 0)
	if err != nil || len(rows) != 2 || rows[0].Code != 12153 || rows[1].Code != 401 {
		t.Fatal("shutdown lost late request or background event")
	}
}

func TestAuthArchiveIndependentDefault(t *testing.T) {
	old, err := ParseConfig([]byte(`{"logging":{"request_archive_enabled":false,"diagnostics_history_enabled":false}}`))
	if err != nil || !old.Logging.AuthEventsEnabled || old.Logging.RequestArchiveEnabled || old.Logging.DiagnosticsHistoryEnabled {
		t.Fatal("legacy logging defaults")
	}
	off, err := ParseConfig([]byte(`{"logging":{"auth_events_enabled":false,"request_archive_enabled":false,"diagnostics_history_enabled":false}}`))
	if err != nil || off.Logging.AuthEventsEnabled || !slices.Equal(changedRestartFields(old, off), []string{"logging.auth_events_enabled"}) {
		t.Fatal("restart fields")
	}
}
