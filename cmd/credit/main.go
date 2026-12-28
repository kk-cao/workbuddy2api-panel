// credit.go — WorkBuddy 积分查询（全部账号 + 总计），JSON 输出到 stdout。
//
// 用法:
//
//	go run ./cmd/credit        # 或编译后 ./credit
//
// 输出结构:
//
//	{"service":"workbuddy","ts":N,
//	 "total":{"remain":N,"used":N,"size":N,"accounts":N,"ok":N,"failed":N},
//	 "accounts":[{"uid","nickname","remain","used","size","packages","ok","error?"}]}
//
// 接口与聚合逻辑：POST codebuddy.cn/v2/billing/meter/get-user-resource，聚合所有 package 的
// Cycle* 字段，TotalDosage 作 size 下限。
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

const billingBaseCN = "https://www.codebuddy.cn"

// billingBaseGlobal 国际版计费域。global 账号打 CN 域会得到 401：
// www.codebuddy.cn 不认 workbuddy.ai 的 token（实测 401，workbuddy.ai 同 token 为 code=0）。
const billingBaseGlobal = "https://www.workbuddy.ai"

type accountResult struct {
	UID      string `json:"uid"`
	Nickname string `json:"nickname"`
	Remain   *int64 `json:"remain"`
	Used     *int64 `json:"used"`
	Size     *int64 `json:"size"`
	Packages int    `json:"packages,omitempty"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
}

type resourcePackage struct {
	CapacityRemain      int64  `json:"CapacityRemain"`
	CapacityUsed        int64  `json:"CapacityUsed"`
	CapacitySize        int64  `json:"CapacitySize"`
	CycleCapacityRemain int64  `json:"CycleCapacityRemain"`
	CycleCapacityUsed   int64  `json:"CycleCapacityUsed"`
	CycleCapacitySize   int64  `json:"CycleCapacitySize"`
	CapacityUnit        string `json:"CapacityUnit"`
}

func isCreditUnit(unit string) bool {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "credits", "credit":
		return true
	default:
		return false
	}
}

// packageRemainUsed 与 billing.go:203-258 一致
func packageRemainUsed(a resourcePackage) (remain, used, size int64) {
	if a.CycleCapacitySize > 0 {
		remain = a.CycleCapacityRemain
		size = a.CycleCapacitySize
		if remain < 0 {
			remain = 0
		}
		if remain > size {
			remain = size
		}
		used = size - remain
		if a.CycleCapacityUsed > used {
			used = a.CycleCapacityUsed
			if size >= used {
				remain = size - used
			}
		}
		return remain, used, size
	}
	remain = a.CapacityRemain
	used = a.CapacityUsed
	size = a.CapacitySize
	if used == 0 && size > remain {
		used = size - remain
	}
	return remain, used, size
}

func fetchUserResource(a *auth.Auth) (remain, used, size int64, packs int, err error) {
	now := time.Now()
	body, _ := json.Marshal(map[string]any{
		"PageNumber":               1,
		"PageSize":                 100,
		"ProductCode":              "p_tcaca",
		"Status":                   []int{0, 3},
		"PackageEndTimeRangeBegin": now.Format("2006-01-02 15:04:05"),
		"PackageEndTimeRangeEnd":   now.Add(365 * 101 * 24 * time.Hour).Format("2006-01-02 15:04:05"),
	})
	base := billingBaseCN
	if a.IsGlobal() {
		base = billingBaseGlobal
	}
	// global 域无 /v2 前缀（与 internal/upstream 的 billingMeterPaths 同口径）。
	path := "/v2/billing/meter/get-user-resource"
	if base == billingBaseGlobal {
		path = "/billing/meter/get-user-resource"
	}
	headers := map[string]string{
		"Authorization":   "Bearer " + a.AccessToken,
		"Accept":          "application/json",
		"Content-Type":    "application/json",
		"X-User-Id":       a.UID,
		"X-Enterprise-Id": a.EnterpriseID,
		"X-Tenant-Id":     a.EnterpriseID,
		"X-Domain":        a.Domain,
	}
	blocked, checkErr := auth.RefreshBlocked(a, a.RefreshToken)
	if blocked || checkErr != nil || a.CheckRefreshSource() != nil || a.Realm() != auth.ResolveRealm(a.RealmStored(), a.Domain) {
		return 0, 0, 0, 0, errors.New("credential unavailable")
	}
	// 复用单次 JSON 请求的拒绝、等待和禁止重定向处理，不输出响应原文。
	raw, _, err := loginsite.DoJSON(&http.Client{Timeout: 20 * time.Second}, http.MethodPost, base+path, headers, body)
	if err != nil {
		return 0, 0, 0, 0, errors.New("balance request failed")
	}
	var data struct {
		Response struct {
			Data struct {
				TotalDosage int64             `json:"TotalDosage"`
				Accounts    []resourcePackage `json:"Accounts"`
			} `json:"Data"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || string(raw) == "null" {
		return 0, 0, 0, 0, errors.New("invalid balance response")
	}
	remain, used, size, packs = aggregateResourceAccounts(data.Response.Data.TotalDosage, data.Response.Data.Accounts)
	return remain, used, size, packs, nil
}

func aggregateResourceAccounts(totalDosage int64, accounts []resourcePackage) (remain, used, size int64, packs int) {
	filteredNonCredit := false
	for _, a := range accounts {
		if !isCreditUnit(a.CapacityUnit) {
			filteredNonCredit = true
			continue
		}
		r, u, s := packageRemainUsed(a)
		remain += r
		used += u
		size += s
		packs++
	}
	if size > 0 {
		if derived := size - remain; derived > used {
			used = derived
		}
	}
	if packs > 0 && !filteredNonCredit {
		if totalDosage > size {
			size = totalDosage
			if derived := size - remain; derived > used {
				used = derived
			}
		}
	}
	return remain, used, size, packs
}

func main() {
	pretty := len(os.Args) > 1 && os.Args[1] == "-pretty"
	authDir := "./auths"
	if v := os.Getenv("WB2A_AUTH_DIR"); v != "" {
		authDir = v
	}
	files, err := auth.CredentialFiles(authDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "credential directory unavailable")
		os.Exit(1)
	}

	accounts := make([]accountResult, 0, len(files))
	set, loadErr := auth.LoadBatch(files)
	for _, f := range files {
		if !auth.BatchAccountFile(f) {
			continue
		}

		a := set[f]
		if loadErr != nil || a == nil || a.LoginBlocked() {
			accounts = append(accounts, accountResult{Error: "invalid credential"})
			if loadErr != nil {
				break
			}
			continue
		}
		res := accountResult{UID: a.UID, Nickname: a.Nickname}
		remain, used, size, packs, err := fetchUserResource(a)
		if err != nil {
			res.Error = err.Error()
			accounts = append(accounts, res)
			break
		}
		res.Remain = &remain
		res.Used = &used
		res.Size = &size
		res.Packages = packs
		res.OK = true
		accounts = append(accounts, res)
		time.Sleep(200 * time.Millisecond)
	}

	var totalRemain, totalUsed, totalSize int64
	okCount := 0
	for _, a := range accounts {
		if a.OK {
			okCount++
			if a.Remain != nil {
				totalRemain += *a.Remain
			}
			if a.Used != nil {
				totalUsed += *a.Used
			}
			if a.Size != nil {
				totalSize += *a.Size
			}
		}
	}
	out := map[string]any{
		"service": "workbuddy",
		"ts":      time.Now().Unix(),
		"total": map[string]any{
			"remain":   totalRemain,
			"used":     totalUsed,
			"size":     totalSize,
			"accounts": len(accounts),
			"ok":       okCount,
			"failed":   len(accounts) - okCount,
		},
		"accounts": accounts,
	}
	if pretty {
		printPretty(accounts, totalRemain, totalUsed, totalSize, okCount)
		return
	}
	raw, _ := json.Marshal(out)
	fmt.Println(string(raw))
}

// printPretty 人类可读日报：四行汇总，无账号明细。
func printPretty(accounts []accountResult, totalRemain, totalUsed, totalSize int64, okCount int) {
	withBalance := 0
	var failed []string
	for _, a := range accounts {
		if a.OK && a.Remain != nil && *a.Remain > 0 {
			withBalance++
		}
		if !a.OK {
			name := a.Nickname
			if name == "" && len(a.UID) >= 8 {
				name = a.UID[:8]
			}
			failed = append(failed, name+" "+a.Error)
		}
	}
	pct := int64(0)
	if totalSize > 0 {
		pct = totalRemain * 100 / totalSize
	}
	fmt.Printf("📊 WorkBuddy 积分日报\n")
	fmt.Printf("账号: %d/%d\n", withBalance, len(accounts))
	fmt.Printf("总计: %d/%d\n", totalRemain, totalSize)
	fmt.Printf("剩余: %d%%\n", pct)
	for _, f := range failed {
		fmt.Printf("⚠️ %s\n", f)
	}
}
