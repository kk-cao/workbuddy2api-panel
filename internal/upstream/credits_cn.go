package upstream

import (
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// CN subscription tiers only. One-off rewards and unknown products are additive.
// Identifiers correspond to the plan table in the upstream 7fe42d04 correction.
var cnPlanTier = map[string]int{
	"TCACA_code_008_cfWoLwvjU4": 1,
	"TCACA_code_039_KRcQj7wUat": 2, "TCACA_code_040_mi9rCYg46x": 2,
	"TCACA_code_023_4xbGhMrE6q": 3,
	"TCACA_code_002_AkiJS3ZHF5": 4, "TCACA_code_005_maRGyrHhw1": 4, "TCACA_code_003_FAnt7lcmRT": 4,
	"TCACA_code_026_BaESVICNoi": 5, "TCACA_code_027_0FCGVA6vSa": 6, "TCACA_code_043_6oIkxT7Z0S": 7,
}

func higherCNPlan(a, b CreditPackage) bool {
	if x, y := cnPlanTier[a.PackageCode], cnPlanTier[b.PackageCode]; x != y {
		return x > y
	}
	if (a.Remain > 0) != (b.Remain > 0) {
		return a.Remain > 0
	}
	if a.Size != b.Size {
		return a.Size > b.Size
	}
	return a.ExpiresAt > 0 && (b.ExpiresAt == 0 || a.ExpiresAt < b.ExpiresAt)
}

type cnSummary struct {
	included      map[string]bool
	byCode        map[string]float64
	remain, total int64
	hasTotals     bool
}

func decodeCNSummary(raw []byte) cnSummary {
	var r struct {
		Packages []struct {
			Code string      `json:"PackageCode"`
			Unit string      `json:"CapacityUnit"`
			Left json.Number `json:"CycleRemainCapacity"`
			Size json.Number `json:"CycleTotalCapacity"`
		} `json:"Packages"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Packages == nil {
		return cnSummary{}
	}
	s := cnSummary{included: map[string]bool{}, byCode: map[string]float64{}, hasTotals: true}
	var left, total float64
	count := 0
	for _, p := range r.Packages {
		if !isCreditUnit(p.Unit) {
			continue
		}
		count++
		if code := strings.TrimSpace(p.Code); code != "" {
			s.included[code] = true
		}
		n, e1 := p.Left.Float64()
		m, e2 := p.Size.Float64()
		if e1 != nil || e2 != nil || m < 0 || n < 0 || n > m {
			s.hasTotals = false
			continue
		}
		left += n
		total += m
		if code := strings.TrimSpace(p.Code); code != "" {
			s.byCode[code] += n
		}
	}
	if len(r.Packages) > 0 && count == 0 {
		return cnSummary{}
	}
	s.remain, s.total = int64(math.Round(left)), int64(math.Round(total))
	return s
}

// Fetching a catalog/meter summary is read-only. Errors never initiate
// sign-in, rotate a token or invalidate the successful meter response.
func (c *Client) cnCreditPackages(a *auth.Auth, raw json.RawMessage, now time.Time) ([]CreditPackage, int64, int64, error) {
	packs, _, _, err := decodeCreditPackages(raw)
	if err != nil {
		return nil, 0, 0, err
	}
	var summary cnSummary
	for _, p := range packs {
		if p.PackageCode != "" {
			if data, e := c.billingJSON(a, http.MethodPost, "/v2"+billingSummaryPath, map[string]any{}); e == nil {
				summary = decodeCNSummary(data)
			} else if MaintenanceStopped(e) {
				return nil, 0, 0, e
			}
			break
		}
	}
	active, remain, total := selectCNCredits(packs, summary, now)
	return active, remain, total, nil
}

func selectCNCredits(packs []CreditPackage, s cnSummary, now time.Time) ([]CreditPackage, int64, int64) {
	filtered := make([]CreditPackage, 0, len(packs))
	best := -1
	var remain, total int64
	for _, p := range packs {
		if p.ExpiresAt > 0 && p.ExpiresAt <= now.UnixMilli() {
			continue
		}
		p.Remain = max(p.Remain, 0)
		p.Size = max(p.Size, p.Remain)
		if len(s.included) > 0 {
			if !s.included[p.PackageCode] {
				continue
			}
		} else if cnPlanTier[p.PackageCode] != 0 {
			if best >= 0 {
				if higherCNPlan(p, filtered[best]) {
					filtered[best] = p
				}
				continue
			}
			best = len(filtered)
		}
		filtered = append(filtered, p)
	}
	if s.hasTotals {
		// Enforce both the product-level quota and total once, before projecting
		// the same detail rows into the ledger, expiry chart and warning list.
		// Allocate the known balance to the earliest expiring details first.
		order := make([]int, len(filtered))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(i, j int) bool {
			a, b := filtered[order[i]].ExpiresAt, filtered[order[j]].ExpiresAt
			return a > 0 && (b <= 0 || a < b)
		})
		limits := make(map[string]int64, len(s.byCode))
		for code, amount := range s.byCode {
			limits[code] = int64(math.Round(amount))
		}
		available := s.remain
		for _, i := range order {
			p := &filtered[i]
			p.Remain = min(p.Remain, available)
			if amount, ok := limits[p.PackageCode]; ok {
				p.Remain = min(p.Remain, amount)
				limits[p.PackageCode] -= p.Remain
			}
			available -= p.Remain
		}
		return filtered, s.remain, s.total
	}
	for _, p := range filtered {
		remain += p.Remain
		total += p.Size
	}
	return filtered, remain, total
}

// Aggregate in the same UTC+8 days as the panel. When details lag the authoritative
// balance, never attribute more expiring credits than are actually available.
func creditExpiry(packs []CreditPackage, remain int64, now time.Time, soon time.Duration) (expiring int64, earliest time.Time, first int64, buckets []ExpiryBucket) {
	if remain <= 0 {
		return
	}
	ordered := append([]CreditPackage(nil), packs...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].ExpiresAt < ordered[j].ExpiresAt })
	for _, p := range ordered {
		if remain <= 0 {
			break
		}
		if p.Remain <= 0 || p.ExpiresAt <= now.UnixMilli() {
			continue
		}
		end := time.UnixMilli(p.ExpiresAt).In(softRateResetLoc)
		day := end.Format("2006-01-02")
		n := min(remain, p.Remain)
		remain -= n
		if len(buckets) == 0 || buckets[len(buckets)-1].Date != day {
			buckets = append(buckets, ExpiryBucket{Date: day, ExpireAt: end})
		}
		buckets[len(buckets)-1].Remain += n
		if soon > 0 && !end.After(now.Add(soon)) {
			expiring += n
		}
	}
	if len(buckets) > 0 {
		earliest, first = buckets[0].ExpireAt, buckets[0].Remain
	}
	return
}
