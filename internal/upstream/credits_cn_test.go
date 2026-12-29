package upstream

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestCNPackageSummaryMatchesOverview(t *testing.T) {
	now := time.Now().In(softRateResetLoc)
	early := now.Add(time.Hour)
	later := now.Add(72 * time.Hour)
	accounts := fmt.Sprintf(`{"code":0,"data":{"Response":{"Data":{"Accounts":[
        {"PackageCode":"TCACA_code_008_cfWoLwvjU4","CapacitySize":500,"CapacityRemain":500,"DeductionEndTime":%d},
        {"PackageCode":"TCACA_code_002_AkiJS3ZHF5","CapacitySize":2000,"CapacityRemain":1400,"DeductionEndTime":%d},
        {"PackageCode":"gift","CapacitySize":20,"CapacityRemain":10,"DeductionEndTime":%d},
        {"PackageCode":"points","CapacityUnit":"point","CapacitySize":100,"CapacityRemain":70}
    ]}}}}`, early.UnixMilli(), later.UnixMilli(), later.UnixMilli())
	for _, tc := range []struct {
		name, summary string
		want          int64
	}{
		{"current", `{"Packages":[{"PackageCode":"TCACA_code_002_AkiJS3ZHF5","CycleRemainCapacity":"1400","CycleTotalCapacity":"2000"},{"PackageCode":"gift","CycleRemainCapacity":10,"CycleTotalCapacity":20}]}`, 1410},
		{"fallback", `{}`, 1410},
		{"suppressed", `{"Packages":[{"PackageCode":"gift","CycleRemainCapacity":10,"CycleTotalCapacity":20}]}`, 10},
		{"no balance", `{"Packages":[]}`, 0},
		{"no codes", `{"Packages":[{"CycleRemainCapacity":1410,"CycleTotalCapacity":2020}]}`, 1410},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case billingMeterPathV2:
					return jsonResp(200, accounts), nil
				case "/v2" + billingSummaryPath:
					return jsonResp(200, `{"code":0,"data":`+tc.summary+"}"), nil
				default:
					t.Fatalf("unexpected endpoint %s", r.URL.Path)
					return nil, nil
				}
			})
			a := &auth.Auth{UID: "test-cn", AccessToken: "fixture", ExpiresAt: 9999999999}
			packs, left, _, err := c.CreditPackages(a)
			if err != nil || left != tc.want {
				t.Fatalf("detail %d %v", left, err)
			}
			for _, p := range packs {
				if p.PackageCode == "TCACA_code_008_cfWoLwvjU4" || p.Remain > left {
					t.Fatalf("unreconciled %v", p)
				}
			}
			left, _, soon, at, n, buckets, err := c.UserResourceSnapshot(a, 24*time.Hour)
			if err != nil || left != tc.want || soon != 0 || n != tc.want {
				t.Fatalf("snapshot %d %d %d err=%v", left, soon, n, err)
			}
			if tc.want == 0 {
				if !at.IsZero() || len(buckets) > 0 {
					t.Fatal("zero balance retained expiry")
				}
			} else if at.UnixMilli() != later.UnixMilli() || len(buckets) != 1 {
				t.Fatalf("unexpected expiry: %v", buckets)
			}
		})
	}
}

func TestCNPackageBalanceBoundsBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 12, 24, 23, 30, 0, 0, softRateResetLoc)
	later := now.Add(7 * 24 * time.Hour)
	early := now.Add(2 * time.Hour)
	packs := []CreditPackage{
		{PackageCode: "later", Remain: 100, Size: 100, ExpiresAt: later.UnixMilli()},
		{PackageCode: "early", Remain: 50, Size: 50, ExpiresAt: early.UnixMilli()},
	}
	summary := decodeCNSummary([]byte(`{"Packages":[{"CycleRemainCapacity":100,"CycleTotalCapacity":150}]}`))
	got, left, _ := selectCNCredits(packs, summary, now)
	if len(got) != 2 || got[0].Remain != 50 || got[1].Remain != 50 || left != 100 {
		t.Fatalf("total cap %+v", got)
	}
	_, _, _, b := creditExpiry(got, left, now, 7*24*time.Hour)
	if len(b) != 2 || b[0].Date != "2026-12-25" || b[1].Date != "2026-12-31" || b[0].Remain != 50 || b[1].Remain != 50 {
		t.Fatalf("bad expiry %+v", b)
	}
	summary = decodeCNSummary([]byte(`{"Packages":[{"PackageCode":"early","CycleRemainCapacity":"0","CycleTotalCapacity":"50"},{"PackageCode":"later","CycleRemainCapacity":"100","CycleTotalCapacity":"100"}]}`))
	got, left, _ = selectCNCredits(packs, summary, now)
	if len(got) != 2 || got[0].Remain != 100 || got[1].Remain != 0 || left != 100 {
		t.Fatalf("per-code cap %+v", got)
	}
	_, _, _, b = creditExpiry(got, left, now, 7*24*time.Hour)
	if len(b) != 1 || b[0].Date != "2026-12-31" || b[0].Remain != 100 {
		t.Fatalf("zeroed package counted %+v", b)
	}
}
