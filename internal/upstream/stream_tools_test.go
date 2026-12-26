package upstream

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestSystemBeforeFirstToolResult(t *testing.T) {
	head := map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c1"}}}
	result := map[string]any{"role": "tool", "tool_call_id": "c1"}
	for _, role := range []string{"system", "developer", "user", "assistant"} {
		messages := []any{head, map[string]any{"role": role}, result}
		out, changed := repackToolResultBlocks(messages)
		want := role == "system" || role == "developer"
		if changed != want || len(out) != 3 || (out[1].(map[string]any)["role"] == "tool") != want {
			t.Fatalf("%s: %v", role, out)
		}
	}
	messages := []any{head, map[string]any{"role": "system"}, map[string]any{"role": "user"}, result}
	if _, changed := repackToolResultBlocks(messages); changed {
		t.Fatal("crossed a user boundary")
	}
}

func TestDelayedToolNameAndInterleavedArguments(t *testing.T) {
	const raw = `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"aa","index":0,"function":{"arguments":"{"}},{"id":"bb","index":1,"function":{"name":"second","arguments":"["}}]}}]}

data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"aa","function":{"name":"first","arguments":"}"}},{"index":1,"function":{"name":"second","arguments":"]"}}]}}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

data: [DONE]

`
	var report StreamReport
	rec := httptest.NewRecorder()
	if err := StreamHint(rec, strings.NewReader(raw), nil, WithStreamReport(&report)); err != nil {
		t.Fatal(err)
	}
	if report.IncompleteTools || report.MissingTerminal {
		t.Fatalf("false interruption: %+v", report)
	}
	for _, name := range []string{"first", "second"} {
		if strings.Count(rec.Body.String(), `"name":"`+name+`"`) != 1 {
			t.Fatalf("lost or duplicated name: %s", rec.Body.String())
		}
	}
}

func TestGlobalCatalogSnapshotExpires(t *testing.T) {
	var calls atomic.Int32
	c := testClient(func(*http.Request) (*http.Response, error) { calls.Add(1); return jsonResp(500, "temporary"), nil })
	a := &auth.Auth{UID: "p", AccessToken: "test", Domain: "www.workbuddy.ai"}
	a.BackfillRealm()
	c.globalModels.names = []string{"model"}
	c.globalModels.infos = []ModelInfo{{ID: "model"}}
	c.globalModels.fetched = time.Now().Add(-globalModelsTTL - time.Minute)
	c.GlobalEnabled = false
	if names := c.FetchGlobalModels(a); names != nil || calls.Load() != 0 {
		t.Fatal("disabled global routing must not probe or reuse a snapshot")
	}
	c.GlobalEnabled = true
	if names := c.FetchGlobalModels(a); len(names) != 1 || names[0] != "model" {
		t.Fatalf("stale names: %v", names)
	}
	n := calls.Load()
	if infos := c.FetchGlobalModelInfos(a); len(infos) != 1 || infos[0].ID != "model" || n == 0 || calls.Load() != n {
		t.Fatalf("stale infos: %v, calls=%d", infos, calls.Load())
	}
	c.globalModels.fetched = time.Now().Add(-globalModelsMaxAge - time.Minute)
	if names, infos := c.fetchGlobalModelsOnce(a); names != nil || infos != nil {
		t.Fatalf("expired data: %v %v", names, infos)
	}
}
