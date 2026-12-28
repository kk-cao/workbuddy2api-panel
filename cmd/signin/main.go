// signin 一次性批量签到工具：遍历 ./auths/workbuddy-*.json 全部账号，
// 自动 RefreshToken（过期时），逐个调 daily-checkin，顺手查余额。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type row struct {
	file     string
	uid      string
	nick     string
	status   string // OK | ALREADY | FAIL | AUTH_INVALID | LOAD_ERR
	detail   string
	remain   int64
	hasQuota bool
}

func main() {
	dir := "auths"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	files, err := auth.CredentialFiles(dir)
	if err != nil || len(files) == 0 {
		fmt.Fprintf(os.Stderr, "no auth files in %s\n", dir)
		os.Exit(1)
	}
	up := upstream.New()
	reportSignin(signinBatch(up, files))
}

// DailyCheckin 和 UserResource 可能包含多次独立请求，逐次复核磁盘来源。
// 续期本身由 RefreshToken 在持有自己的租约时校验。
type signinPolicy struct {
	upstream.MaintenancePolicy
	global  bool
	refused bool
}

func (p *signinPolicy) AllowMaintenance(a *auth.Auth) bool {
	if p.refused || p.MaintenancePolicy != nil && !p.MaintenancePolicy.AllowMaintenance(a) {
		return false
	}
	blocked, err := auth.RefreshBlocked(a, a.RefreshTokenValue())
	realm := auth.ResolveRealm(a.RealmStored(), a.DomainValue())
	p.refused = blocked || err != nil || a.CheckRefreshSource() != nil || a.Realm() != realm || realm == "global" && !p.global
	return !p.refused
}

func (p *signinPolicy) OperationWait(a *auth.Auth, op string) time.Duration {
	if p.MaintenancePolicy != nil {
		return p.MaintenancePolicy.OperationWait(a, op)
	}
	return 0
}

func (p *signinPolicy) MaintenanceRefused(a *auth.Auth, e *upstream.Error, restricted bool) {
	p.refused = true
	if p.MaintenancePolicy != nil {
		p.MaintenancePolicy.MaintenanceRefused(a, e, restricted)
	}
}

func signinBatch(up *upstream.Client, files []string) ([]row, int, int, int) {
	policy := up.Maintenance
	guard := &signinPolicy{MaintenancePolicy: policy, global: up.GlobalEnabled}
	up.Maintenance = guard
	// 保留调用方已有的派发和撤销保护。
	type dispatch interface {
		BeforeSend(*auth.Auth, string) *upstream.Error
		RevokeRefresh(*auth.Auth, string)
	}
	if d, ok := policy.(dispatch); ok {
		up.Maintenance = struct {
			*signinPolicy
			dispatch
		}{guard, d}
	}
	defer func() { up.Maintenance = policy }()
	var rows []row
	okN, alreadyN, failN := 0, 0, 0
	set, loadErr := auth.LoadBatch(files)
	for _, f := range files {
		if !auth.BatchAccountFile(f) {
			continue
		}
		r := row{file: filepath.Base(f)}
		a := set[f]
		if loadErr != nil || a == nil || a.LoginBlocked() {
			r.status, r.detail = "LOAD_ERR", "credential unavailable"
			rows = append(rows, r)
			failN++
			if loadErr != nil {
				break
			}
			continue
		}
		r.uid, r.nick = a.UID, a.Nickname
		if a.IsEnterprise() {
			r.status, r.detail = "SKIP", "enterprise account"
			rows = append(rows, r)
			continue
		}

		if !guard.AllowMaintenance(a) {
			r.status, r.detail = "AUTH_INVALID", "credential unavailable"
			rows = append(rows, r)
			failN++
			break
		}
		// refresh 过期 token
		if a.NeedsRefresh(2 * time.Hour) {
			if err := up.RefreshToken(a); err != nil {
				if ue, ok := err.(*upstream.Error); ok && ue.Kind == upstream.ErrSessionDead {
					r.status = "AUTH_INVALID"
				} else {
					r.status = "FAIL"
				}
				r.detail = "refresh failed"
				rows = append(rows, r)
				failN++
				if upstream.StopFollowups(err) {
					break
				}
				continue
			}
		}

		err := up.DailyCheckin(a)
		switch {
		case err == nil:
			r.status = "OK"
			okN++
		default:
			// DailyCheckin 已签到返回 code!=0 错误
			if !upstream.StopFollowups(err) && upstream.IsAlreadyCheckin(err) {
				r.status = "ALREADY"
				r.detail = "already checked in"
				alreadyN++
			} else {
				r.status = "FAIL"
				r.detail = "check-in failed"
				failN++
				if upstream.StopFollowups(err) {
					return append(rows, r), okN, alreadyN, failN
				}
			}
		}
		// 顺手查余额
		if remain, _, qerr := up.UserResource(a); qerr == nil && !guard.refused {
			r.remain, r.hasQuota = remain, true
		} else if guard.refused || upstream.StopFollowups(qerr) {
			r.detail = "余额查询被拒，本轮停止"
			rows = append(rows, r)
			break
		}
		rows = append(rows, r)
	}
	return rows, okN, alreadyN, failN
}

func reportSignin(rows []row, okN, alreadyN, failN int) {
	// 报告
	fmt.Printf("uid                                  | nick        | status       | remain | detail\n")
	fmt.Printf("-------------------------------------+-------------+--------------+--------+------------------------------\n")
	for _, r := range rows {
		remain := "-"
		if r.hasQuota {
			remain = fmt.Sprintf("%d", r.remain)
		}
		fmt.Printf("%-36s | %-11s | %-12s | %-6s | %s\n",
			trunc(r.uid, 36), trunc(r.nick, 11), r.status, remain, r.detail)
	}
	fmt.Printf("\ntotal=%d ok=%d already=%d fail=%d\n", len(rows), okN, alreadyN, failN)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
