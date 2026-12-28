// billing_summary.go 国际版（global realm）计费口径：summary + paid/free packages。
//
// summary（get-user-resource-summary）提供当前周期权威聚合与 IsPaidUser 付费状态；
// paid/free-packages 仅用于补齐各批次的到期时刻与余量。明细失败时仍保留总额。
package upstream

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
)

var estimatedExpiryWarnEvery = time.Hour

var estimatedExpiryWarned sync.Map // uid -> time.Time

func estimatedExpiryWarnDue(uid string, now time.Time) bool {
	for {
		v, loaded := estimatedExpiryWarned.LoadOrStore(uid, now)
		if !loaded {
			return true
		}
		if now.Sub(v.(time.Time)) < estimatedExpiryWarnEvery {
			return false
		}
		if estimatedExpiryWarned.CompareAndSwap(uid, v, now) {
			return true
		}
	}
}

const (
	billingSummaryPath = "/billing/meter/get-user-resource-summary"
	billingPaidPath    = "/billing/meter/get-user-resource-paid-packages"
	billingFreePath    = "/billing/meter/get-user-resource-free-packages"
	// CheckinBonusPackageCodeGlobal 国际版签到奖励积分包码（Buddy AI Check-in Bonus Credits，免费/一次性包）。
	CheckinBonusPackageCodeGlobal = "TCACA_code_053_E7ena9i4Ov"
)

// globalFreePackageCodes 已知的国际版免费/一次性积分包码表。
var globalFreePackageCodes = map[string]bool{
	CheckinBonusPackageCodeGlobal: true,
}

// flexFloat 解析「可能是 JSON 数字也可能是字符串」的容量字段；脏值按 0 兜底。
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	if s == "null" || s == `""` {
		*f = 0
		return nil
	}
	s = strings.Trim(s, `"`)
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexFloat(v)
	return nil
}

type summaryPackage struct {
	PackageCode         string      `json:"PackageCode"`
	CycleTotalCapacity  flexFloat   `json:"CycleTotalCapacity"`
	CycleRemainCapacity json.Number `json:"CycleRemainCapacity"`
	CycleUsedCapacity   json.Number `json:"CycleUsedCapacity"`
	CapacityUnit        string      `json:"CapacityUnit"`
}

type packageDetail struct {
	PackageCode                string     `json:"PackageCode"`
	PackageName                string     `json:"PackageName"`
	DeductionEndTime           int64      `json:"DeductionEndTime"`
	ExpiredTime                string     `json:"ExpiredTime"`
	CycleEndTime               string     `json:"CycleEndTime"`
	CapacitySize               flexFloat  `json:"CapacitySize"`
	CapacityRemain             *flexFloat `json:"CapacityRemain"`
	CapacityUsed               flexFloat  `json:"CapacityUsed"`
	CycleCapacitySize          flexFloat  `json:"CycleCapacitySize"`
	CycleCapacityRemain        *flexFloat `json:"CycleCapacityRemain"`
	CycleCapacityUsed          flexFloat  `json:"CycleCapacityUsed"`
	CapacitySizePrecise        flexFloat  `json:"CapacitySizePrecise"`
	CapacityRemainPrecise      *flexFloat `json:"CapacityRemainPrecise"`
	CycleCapacitySizePrecise   flexFloat  `json:"CycleCapacitySizePrecise"`
	CycleCapacityRemainPrecise *flexFloat `json:"CycleCapacityRemainPrecise"`
	CapacityUnit               string     `json:"CapacityUnit"`
}

type summaryReply struct {
	Packages                []summaryPackage `json:"Packages"`
	SubscriptionPackageName string           `json:"SubscriptionPackageName"`
	IsPaidUser              *bool            `json:"IsPaidUser"`
}

type packagesReply struct {
	Accounts   []packageDetail `json:"Accounts"`
	TotalCount int             `json:"TotalCount"`
}

// packageEndAtEx 返回套餐失效时刻并报告是否只能由 CycleEndTime 推算。
func packageEndAtEx(deductionMS int64, expired, cycleEnd string) (end time.Time, fromCycle, ok bool) {
	if deductionMS > 0 {
		return time.UnixMilli(deductionMS).In(softRateResetLoc), false, true
	}
	if t, ok := parsePackageEndTime(expired); ok {
		return t, false, true
	}
	t, ok := parsePackageEndTime(cycleEnd)
	return t, ok, ok
}

// The overview and detail screen must use the same US summary and package limits.
// Never apply the CN subscription ranking to the US catalog.
func (c *Client) globalUserResource(a *auth.Auth, soon time.Duration) (remain, total, expiring int64, earliestAt time.Time, earliestRemaining int64, buckets []ExpiryBucket, err error) {
	now := time.Now()
	packs, remain, total, err := c.globalCreditPackages(a, now)
	if err != nil {
		return
	}
	expiring, earliestAt, earliestRemaining, buckets = creditExpiry(packs, remain, now, soon)
	c.notifyCredits(a, remain, nil)
	return
}

func (c *Client) globalCreditPackages(a *auth.Auth, now time.Time) ([]CreditPackage, int64, int64, error) {
	raw, err := c.billingJSON(a, "POST", billingSummaryPath, map[string]any{})
	if err != nil {
		return nil, 0, 0, err
	}
	var sum summaryReply
	if err := json.Unmarshal(raw, &sum); err != nil || sum.Packages == nil {
		return nil, 0, 0, fmt.Errorf("missing or invalid US resource summary")
	}
	if a != nil && sum.IsPaidUser != nil {
		c.NotePaidUser(a.UID, *sum.IsPaidUser)
	}
	var remain, total int64
	budgets := map[string]int64{}
	codes := []string{}
	for _, p := range sum.Packages {
		if !isCreditUnit(p.CapacityUnit) {
			continue
		}
		value, err := p.CycleRemainCapacity.Float64()
		if p.CycleRemainCapacity == "" && p.CycleTotalCapacity > 0 {
			if used, parseErr := p.CycleUsedCapacity.Float64(); parseErr == nil && used >= 0 && used <= float64(p.CycleTotalCapacity) {
				value, err = float64(p.CycleTotalCapacity)-used, nil
			}
		}
		if err != nil || value < 0 {
			return nil, 0, 0, fmt.Errorf("invalid US remaining balance")
		}
		available, capacity := int64(value), max(int64(p.CycleTotalCapacity), 0)
		if capacity > 0 {
			available = min(available, capacity)
		}
		total += max(capacity, available)
		remain += available
		if code := strings.TrimSpace(p.PackageCode); code != "" {
			if _, ok := budgets[code]; !ok {
				codes = append(codes, code)
			}
			budgets[code] += available
		}
	}
	type cycle struct {
		code string
		end  int64
	}
	unique := map[cycle]CreditPackage{}
	missing := map[cycle]bool{}
	if len(codes) > 0 && remain > 0 {
		for _, d := range c.globalPackageDetails(a, codes) {
			if budgets[d.PackageCode] <= 0 {
				continue
			}
			end, estimated, ok := packageEndAtEx(d.DeductionEndTime, d.ExpiredTime, d.CycleEndTime)
			if !ok || !end.After(now) {
				continue
			}
			if estimated && estimatedExpiryWarnDue(a.UID, now) {
				log.Printf("WARN: [billing] US expiry based on billing cycle (acct=%s)", logfmt.Label(a.UID, nicknameOf(a)))
			}
			k := cycle{d.PackageCode, end.UnixMilli()}
			size, n, cyclic, known := d.currentAmounts()
			if prev, ok := unique[k]; ok && prev.Remain >= n && (!missing[k] || !known) {
				continue
			}
			missing[k] = !known
			unique[k] = CreditPackage{Name: d.PackageName, PackageCode: d.PackageCode, Size: size, Remain: n, ExpiresAt: k.end, EndTime: end.In(softRateResetLoc).Format(time.RFC3339), Cycle: cyclic}
		}
	}
	packs := make([]CreditPackage, 0, len(unique)+len(codes))
	count := map[string]int{}
	for _, p := range unique {
		packs = append(packs, p)
		count[p.PackageCode]++
	}
	sort.Slice(packs, func(i, j int) bool {
		if packs[i].ExpiresAt == packs[j].ExpiresAt {
			return packs[i].PackageCode < packs[j].PackageCode
		}
		return packs[i].ExpiresAt < packs[j].ExpiresAt
	})
	pending := remain
	for i := range packs {
		p := &packs[i]
		if missing[cycle{p.PackageCode, p.ExpiresAt}] && count[p.PackageCode] == 1 {
			p.Remain = budgets[p.PackageCode]
		}
		p.Remain = min(p.Remain, budgets[p.PackageCode])
		budgets[p.PackageCode] -= p.Remain
		pending -= p.Remain
		p.Size = max(p.Size, p.Remain)
		p.Used = p.Size - p.Remain
	}
	// Preserve authoritative balances when the detail endpoint is unavailable.
	if pending > 0 {
		packs = append(packs, CreditPackage{Name: "汇总余额（到期时间未确认）", Remain: pending, Size: pending})
	}
	return packs, remain, total, nil
}

func (c *Client) globalPackageDetails(a *auth.Auth, codes []string) []packageDetail {
	day := time.Now().In(softRateResetLoc).Format("2006-01-02")
	var paidCodes, freeCodes []string
	for _, code := range codes {
		if globalFreePackageCodes[code] {
			freeCodes = append(freeCodes, code)
		} else {
			paidCodes = append(paidCodes, code)
		}
	}
	paidBody := map[string]any{
		"PageNumber":    1,
		"PageSize":      200,
		"PackageCodes":  codes,
		"Status":        []int{0, 3},
		"NeedRenewInfo": true,
	}
	if len(paidCodes) > 0 && len(freeCodes) > 0 {
		paidBody["PackageCodes"] = paidCodes
	}
	freeBody := map[string]any{
		"PageNumber":           1,
		"PageSize":             200,
		"PackageCodes":         codes,
		"Status":               []int{0, 3},
		"SlicePeriodStartTime": day + " 00:00:00",
		"SlicePeriodEndTime":   day + " 23:59:59",
	}
	var out []packageDetail
	for _, req := range []struct {
		path string
		body map[string]any
	}{
		{billingPaidPath, paidBody},
		{billingFreePath, freeBody},
	} {
		raw, err := c.billingJSON(a, "POST", req.path, req.body)
		if MaintenanceStopped(err) || IsAuthRejected(err) {
			break
		}
		if err != nil {
			continue
		}
		var rep packagesReply
		if json.Unmarshal(raw, &rep) != nil {
			continue
		}
		for _, d := range rep.Accounts {
			if !isCreditUnit(d.CapacityUnit) {
				continue
			}
			out = append(out, d)
		}
	}
	return out
}

// Keep capacity and balance on the same period. A zero balance must not
// fall back to a positive whole-package balance or acquire an expiry by guess.
func (d packageDetail) currentAmounts() (size, remain int64, cyclic, known bool) {
	capacity, precise := d.CapacitySize, d.CapacitySizePrecise
	balance, exact := d.CapacityRemain, d.CapacityRemainPrecise
	// Single-use packages can carry blank (zero) cycle placeholders.
	cyclic = d.CycleCapacitySize > 0 || d.CycleCapacitySizePrecise > 0
	if !cyclic && capacity <= 0 && precise <= 0 {
		cyclic = d.CycleCapacityRemain != nil || d.CycleCapacityRemainPrecise != nil
	}
	if cyclic {
		capacity, precise = d.CycleCapacitySize, d.CycleCapacitySizePrecise
		balance, exact = d.CycleCapacityRemain, d.CycleCapacityRemainPrecise
	}
	if precise > 0 {
		capacity = precise
	}
	if exact != nil {
		balance = exact
	}
	if balance != nil {
		remain = max(0, int64(*balance))
	}
	return max(remain, int64(capacity)), remain, cyclic, balance != nil
}
