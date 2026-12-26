package upstream

import (
	"net/http"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestMeterDistinguishesMissingFromZero(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		want       int64
		ok         bool
	}{
		{"missing", `{}`, 0, false},
		{"null", `{"Response":{"Data":{"Accounts":null}}}`, 0, false},
		{"explicit-empty", `{"Response":{"Data":{"Accounts":[]}}}`, 0, true},
		{"unknown-cycle", `{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":100}]}}}`, 0, false},
		{"missing-value", `{"Response":{"Data":{"Accounts":[{}]}}}`, 0, false},
		{"size-and-used", `{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":100,"CycleCapacityUsed":10}]}}}`, 90, true},
		{"used-zero", `{"Response":{"Data":{"Accounts":[{"CapacitySize":100,"CapacityUsed":0}]}}}`, 100, true},
		{"explicit-zero", `{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":100,"CycleCapacityRemain":0}]}}}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, left, _, err := decodeCreditPackages([]byte(tc.data))
			if (err == nil) != tc.ok || left != tc.want {
				t.Fatalf("left=%d err=%v", left, err)
			}
		})
	}
}

func TestCheckinRequiresConfirmedSuccess(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{}`, false},
		{`{"error":{"code":"11140","message":"request illegal"}}`, false},
		{`{"data":{"error":{"code":11140,"message":"request illegal"}}}`, false},
		{`{"code":0,"data":{"error":null}}`, true},
		{`{"code":0,"data":{"error":false}}`, true},
		{`{"code":0,"data":{"records":[{"error":{"code":11140}}]}}`, true},
	} {
		var n int
		c := testClient(func(*http.Request) (*http.Response, error) { n++; return jsonResp(200, tc.body), nil })
		err := c.DailyCheckin(&auth.Auth{UID: "a", AccessToken: "local"})
		if (err == nil) != tc.ok || n != 1 {
			t.Fatalf("body=%s ok=%t calls=%d error=%v", tc.body, tc.ok, n, err)
		}
	}
}
