package upstream

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestUSDetailAndExpiryUseSamePackageCaps(t *testing.T) {
	first := time.Now().Add(2 * time.Hour).UnixMilli()
	last := time.Now().Add(48 * time.Hour).UnixMilli()
	for _, tc := range []struct {
		details bool
		want    int64
	}{{true, 30}, {false, 0}} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case billingSummaryPath:
				return jsonResp(200, `{"code":0,"data":{"Packages":[{"PackageCode":"trial","CycleTotalCapacity":500,"CycleRemainCapacity":0},{"PackageCode":"paid","CycleTotalCapacity":"100","CycleRemainCapacity":"45"}]}}`), nil
			case billingFreePath, billingPaidPath:
				if !tc.details {
					return jsonResp(503, "unavailable"), nil
				}
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Accounts":[{"PackageCode":"trial","CapacityRemain":500,"DeductionEndTime":%d},{"PackageCode":"paid","CapacityRemain":30,"DeductionEndTime":%d},{"PackageCode":"paid","CapacityRemain":50,"DeductionEndTime":%d},{"PackageCode":"retired","CapacityRemain":700,"DeductionEndTime":%d}]}}`, first, first, last, first)), nil
			}
			t.Fatalf("unexpected path %s", r.URL.Path)
			return nil, nil
		})
		c.GlobalEnabled = true
		a := &auth.Auth{UID: "user-us", Domain: "www.workbuddy.ai", AccessToken: "test"}
		packs, left, total, err := c.CreditPackages(a)
		if err != nil || left != 45 || total != 600 {
			t.Fatalf("summary mismatch: %v %d %d", err, left, total)
		}
		var count int64
		for _, p := range packs {
			count += p.Remain
			if p.PackageCode == "trial" || p.PackageCode == "retired" {
				t.Fatal("old package leaked")
			}
		}
		if count != left {
			t.Fatalf("details counted %d vs %d", count, left)
		}
		remain, _, ex, _, _, buckets, err := c.UserResourceSnapshot(a, 24*time.Hour)
		if err != nil || remain != left || ex != tc.want {
			t.Fatalf("expiry %d vs %d %v", ex, tc.want, err)
		}
		if tc.details && (len(buckets) != 2 || buckets[0].Remain != 30 || buckets[1].Remain != 15) {
			t.Fatalf("%+v", buckets)
		}
		if !tc.details && len(buckets) > 0 {
			t.Fatal("guessed an expiry")
		}
	}
}
func TestUSCatalogSharedStatus(t *testing.T) {
	var calls atomic.Int32
	c := testClient(func(r *http.Request) (*http.Response, error) { calls.Add(1); return jsonResp(500, "down"), nil })
	a := &auth.Auth{UID: "a", Domain: "www.workbuddy.ai", AccessToken: "fixture"}
	c.globalModels.names = []string{"only-id", "with-fields"}
	c.globalModels.infos = []ModelInfo{{ID: "with-fields", ContextWindow: 123}}
	c.globalModels.fetched = time.Now().Add(-2 * time.Minute)
	c.GlobalEnabled = false
	if m, _ := c.GlobalDirectory(a, false); len(m) != 0 || calls.Load() != 0 {
		t.Fatal("disabled US exposed models")
	}
	c.GlobalEnabled = true
	m, st := c.GlobalDirectory(a, false)
	if len(m) != 2 || m[1].ContextWindow != 123 || m[0].ID != "only-id" || st.Source != "cache" {
		t.Fatalf("%+v %+v", m, st)
	}
	m, st = c.GlobalDirectory(a, true)
	if len(m) != 2 || st.RetryAt == nil || st.Source != "fallback" || calls.Load() == 0 {
		t.Fatal("missing fallback")
	}
	n := calls.Load()
	c.GlobalDirectory(a, true)
	if calls.Load() != n {
		t.Fatal("cooldown bypassed")
	}
	m, st = c.GlobalDirectory(nil, false)
	if len(m) != 2 || st.Source != "busy" {
		t.Fatal("busy pool lost cache")
	}
	c.globalModels.fetched = time.Now().Add(-25 * time.Hour)
	m, st = c.GlobalDirectory(nil, false)
	if len(m) != 0 || !st.Expired {
		t.Fatal("stale cache advertised")
	}
}

func TestUSCycleDoesNotInheritPackageBalance(t *testing.T) {
	now := time.Now()
	expiry := now.Add(time.Hour).UnixMilli()
	for _, tc := range []struct {
		detail string
		want   int64
	}{
		{`"CycleCapacityRemain":0`, 0},
		{`"CycleCapacityRemain":9,"CycleCapacityRemainPrecise":"0"`, 0},
		{`"CycleCapacityRemain":"7"`, 7},
		{`"CycleCapacityRemain":8,"CycleCapacityRemainPrecise":5`, 5},
	} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == billingSummaryPath {
				return jsonResp(200, `{"code":0,"data":{"Packages":[{"PackageCode":"renewal","CycleTotalCapacity":30,"CycleRemainCapacity":20}]}}`), nil
			}
			return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Accounts":[{"PackageCode":"renewal","CapacitySize":500,"CapacityRemain":490,"CycleCapacitySize":30,%s,"DeductionEndTime":%d}]}}`, tc.detail, expiry)), nil
		})
		c.GlobalEnabled = true
		packs, left, total, err := c.globalCreditPackages(&auth.Auth{UID: "test", Domain: "www.workbuddy.ai", AccessToken: "test"}, now)
		if err != nil || left != 20 || total != 30 || len(packs) != 2 || !packs[0].Cycle || packs[0].Size != 30 || packs[0].Remain != tc.want || packs[1].Remain != left-tc.want || packs[1].ExpiresAt != 0 {
			t.Fatalf("%s: wrong balance %+v (%d/%d) %v", tc.detail, packs, left, total, err)
		}
	}
}

func TestUSOneOffPackageWithZeroCycleFields(t *testing.T) {
	left, zero := flexFloat(24), flexFloat(0)
	row := packageDetail{CapacitySize: 50, CapacityRemain: &left, CycleCapacityRemain: &zero}
	size, remain, cycle, known := row.currentAmounts()
	if size != 50 || remain != 24 || cycle || !known {
		t.Fatalf("unexpected one-off package %d/%d cycle=%t known=%t", remain, size, cycle, known)
	}
}
