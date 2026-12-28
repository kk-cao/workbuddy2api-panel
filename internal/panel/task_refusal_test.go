package panel

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestTaskRefusalStopsRound(t *testing.T) {
	old := reportGap
	reportGap = 0
	defer func() { reportGap = old }()
	for _, tc := range []struct {
		name    string
		status  int
		firstOK bool
	}{
		{"model", 401, false}, {"mp", 429, false}, {"list", 403, false}, {"accept", 401, true}, {"mp-list", 429, true},
		{"batch", 403, true}, {"queue-scan", 429, true}, {"poll", 401, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			client := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				status, body := tc.status, "denied"
				if tc.firstOK && len(paths) == 1 {
					status, body = 200, `{"code":0,"data":{"tasks":[{"task_code":"chat_5","target":5,"accept_status":"not_accepted"}]}}`
					if tc.name == "mp-list" {
						body = `{"code":0,"data":{"tasks":[]}}`
					}
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			const base = "http://127.0.0.1"
			p := &Panel{cfg: Config{Upstream: &upstream.Client{HTTP: client, ChatHTTP: client, ChatBaseCN: base, WebBaseCN: base, BillingBaseCN: base}}}
			a := &auth.Auth{UID: "synthetic", AccessToken: "fake"}
			pl := pool.New("")
			defer pl.Close()
			pl.Add(a)
			p.cfg.Pool = pl
			switch tc.name {
			case "batch":
				req := httptest.NewRequest("POST", "/", nil)
				req.SetPathValue("uid", a.UID)
				w := httptest.NewRecorder()
				p.taskAcceptAll(w, req)
				if w.Code != http.StatusBadGateway {
					t.Fatalf("response %d", w.Code)
				}
			case "queue-scan":
				if started, _, _, _ := p.startGrowthQueue(1, true, false); started {
					t.Fatal("queued after refused MP scan")
				}
			case "poll":
				oldGap := claimPollGap
				claimPollGap = 0
				defer func() { claimPollGap = oldGap }()
				if _, err := p.taskByCodeWaiting(a, "chat_5"); !taskStopped(err) {
					t.Fatal("lost polling refusal")
				}
			case "model":
				runModelChat(p, a)
			case "mp":
				p.acceptWithVerifyMP(a, "test")
			default:
				p.runAutoAll(a)
			}
			want := 1
			if tc.firstOK {
				want++
			}
			if len(paths) != want {
				t.Fatalf("want %d requests, got %d: %v", want, len(paths), paths)
			}
		})
	}
}

func TestTaskRefusalStopsQueue(t *testing.T) {
	pl := pool.New("")
	defer pl.Close()
	calls := 0
	client := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		status, body := 200, `{"code":0,"data":{"tasks":[{"task_code":"chat_5","target":5,"accept_status":"not_accepted"}]}}`
		if calls >= 2 {
			status, body = 429, "denied"
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	p := &Panel{cfg: Config{Pool: pl, Upstream: &upstream.Client{HTTP: client, ChatBaseCN: "http://127.0.0.1"}}}
	var accounts []queueAccount
	q := p.queue()
	for _, uid := range []string{"first", "second"} {
		a := &auth.Auth{UID: uid, AccessToken: "fake"}
		pl.Add(a)
		accounts = append(accounts, queueAccount{a: a})
		q.items = append(q.items, queueItem{UID: uid, Kind: "growth", Code: "chat_5", Status: "pending"})
	}
	p.runQueueItems(accounts, q.items, 1, false)
	if calls != 2 || q.items[0].Status != "skipped" || q.items[1].Status != "skipped" {
		t.Fatalf("calls=%d items=%v", calls, q.items)
	}
}

func TestTaskRefusalPolicy(t *testing.T) {
	for _, e := range []*upstream.Error{{NoRetry: true}, {RetryAfter: time.Second}, {Kind: upstream.ErrAccountFault}, {Kind: upstream.ErrSessionDead}, {Status: 200, Code: 401}} {
		if !taskStopped(fmt.Errorf("wrapped: %w", e)) {
			t.Errorf("continued after %v", e)
		}
	}
	if taskStopped(&upstream.Error{Status: 400, Kind: upstream.ErrClient, Msg: "ordinary business error"}) {
		t.Fatal("unexpected stop")
	}
}
