package pool

import (
	"encoding/json"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestStatusExposesInFlightMaxByRealm(t *testing.T) {
	p := New("")
	p.SetMaxInFlight(4)
	p.SetMaxInFlightGlobal(2)

	cn := &auth.Auth{UID: "cn1", Domain: "www.workbuddy.cn"}
	gl := &auth.Auth{UID: "gl1", Domain: "www.workbuddy.ai"}
	p.Add(cn)
	p.Add(gl)

	stCN, ok := p.Status("cn1")
	if !ok || stCN.InFlightMax != 4 {
		t.Fatalf("cn in_flight_max=%d ok=%v want 4", stCN.InFlightMax, ok)
	}
	stGL, ok := p.Status("gl1")
	if !ok || stGL.InFlightMax != 2 {
		t.Fatalf("global in_flight_max=%d ok=%v want 2", stGL.InFlightMax, ok)
	}

	raw, err := json.Marshal(stCN)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["in_flight_max"] != float64(4) {
		t.Fatalf("in_flight_max JSON=%v want 4: %s", wire["in_flight_max"], raw)
	}

	// 0 表示不限，JSON 必须显式透出 0。
	p.SetMaxInFlight(0)
	p.SetMaxInFlightGlobal(0)
	stZero, _ := p.Status("cn1")
	raw0, _ := json.Marshal(stZero)
	var wire0 map[string]any
	_ = json.Unmarshal(raw0, &wire0)
	if v, exists := wire0["in_flight_max"]; !exists || v != float64(0) {
		t.Fatalf("zero in_flight_max should be present as 0: %s", raw0)
	}
}
