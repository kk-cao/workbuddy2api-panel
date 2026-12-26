package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Exercise the actual handlers against loopback only. 48 iterations model
// nominal half-hour slots, not elapsed time, jitter or a production counter.
func TestMaintenanceNominalDay(t *testing.T) {
	for _, withCode := range []bool{false, true} {
		t.Run(fmt.Sprintf("packageCode=%t", withCode), func(t *testing.T) {
			var hits, resource, summary, checkin, refresh, profile, unexpected atomic.Int32
			h, s, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				path := r.URL.Path
				data := "{}"
				switch {
				case strings.HasSuffix(path, "/get-user-resource"):
					resource.Add(1)
					code := ""
					if withCode {
						code = "paid"
					}
					data = fmt.Sprintf(`{"Response":{"Data":{"Accounts":[{"PackageCode":%q,"CapacitySize":500,"CapacityRemain":400}]}}}`, code)
				case strings.HasSuffix(path, "/get-user-resource-summary"):
					summary.Add(1)
					data = `{"Packages":[{"PackageCode":"paid","CycleTotalCapacity":500,"CycleRemainCapacity":400}]}`
				case strings.HasSuffix(path, "/daily-checkin"):
					checkin.Add(1)
				case strings.HasSuffix(path, "/token/refresh"):
					refresh.Add(1)
					data = `{"accessToken":"updated","expiresIn":3600}`
				case strings.HasSuffix(path, "/console/account"):
					profile.Add(1)
					data = `{"uid":"fixture"}`
				case strings.Contains(path, "/chat/") || strings.Contains(path, "/tasks") ||
					strings.Contains(path, "/report") || strings.Contains(path, "/travel"):
					unexpected.Add(1)
				}
				fmt.Fprintf(w, `{"code":0,"data":%s}`, data)
			})
			for range 48 {
				s.RunBalanceRefreshNow()
			}
			s.RunCheckinNow()
			s.RunKeepaliveNow()
			st, _ := h.cfg.Pool.Status(a.UID)
			var wantSummary int32
			if withCode {
				wantSummary = 49
			}
			t.Logf("one CN account: HTTP=%d meter=%d summary=%d checkin=%d refresh=%d profile=%d forbidden=%d", hits.Load(), resource.Load(), summary.Load(), checkin.Load(), refresh.Load(), profile.Load(), unexpected.Load())
			if hits.Load() != 57+wantSummary || resource.Load() != 49 || summary.Load() != wantSummary ||
				checkin.Load() != 1 || refresh.Load() != 1 || profile.Load() != 1 || unexpected.Load() != 0 || st.Credits != 400 {
				t.Fatalf("unexpected nominal day, credits=%d", st.Credits)
			}
		})
	}
}

func TestMaintenanceGlobalCheckinDoesNotDoubleProbe(t *testing.T) {
	var checks, writes, summaries, other atomic.Int32
	_, s, _ := maintenanceFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		body := "{}"
		switch {
		case strings.HasSuffix(r.URL.Path, "/checkin-activity-status"):
			checks.Add(1)
			body = `{"active":true,"today_checked_in":false}`
		case strings.HasSuffix(r.URL.Path, "/daily-checkin"):
			writes.Add(1)
		case strings.HasSuffix(r.URL.Path, "/get-user-resource-summary"):
			summaries.Add(1)
			body = `{"Packages":[]}`
		default:
			other.Add(1)
		}
		fmt.Fprintf(w, `{"code":0,"data":%s}`, body)
	})
	s.RunCheckinNow()
	s.RunCheckinNow()
	if checks.Load() != 1 || writes.Load() != 1 || summaries.Load() != 2 || other.Load() != 0 {
		t.Fatalf("US checks=%d writes=%d summary=%d unexpected=%d", checks.Load(), writes.Load(), summaries.Load(), other.Load())
	}
}
