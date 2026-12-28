package panel

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// cockpitAccount 映射 cockpit tools 导出格式的单个账号。
type cockpitAccount struct {
	ID             string `json:"id"`
	Email          string `json:"email"`
	UID            string `json:"uid"`
	Nickname       string `json:"nickname"`
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token"`
	TokenType      string `json:"token_type"`
	ExpiresAt      int64  `json:"expires_at"`
	Domain         string `json:"domain"`
	Realm          string `json:"realm"`
	DosageNotify   string `json:"dosage_notify_code"`
	PaymentType    string `json:"payment_type"`
	Status         string `json:"status"`
	UsageUpdatedAt int64  `json:"usage_updated_at"`
	LastCheckin    int64  `json:"last_checkin_time"`
	CheckinStreak  int    `json:"checkin_streak"`
	CreatedAt      int64  `json:"created_at"`
	LastUsed       int64  `json:"last_used"`
}

// importCockpit 接收 cockpit tools 导出的 JSON 文件，批量导入账号到池中。
//
//	POST /panel/api/import/cockpit
//	Content-Type: multipart/form-data
//	Body: file=<json>
//
// 返回 {ok, total, imported, skipped, errors}。
func (p *Panel) importCockpit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "parse form")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer file.Close()

	raw, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read file")
		return
	}

	var accounts []cockpitAccount
	if err := json.Unmarshal(raw, &accounts); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(accounts) == 0 {
		writeErr(w, http.StatusBadRequest, "empty accounts array")
		return
	}

	var total, imported, skipped int
	var errs []string
	maintenanceStopped := false
	// Detect conflicts before publishing anything. Neither order in the file
	// nor a longer expiry can establish the owner of a shared credential.
	first := make(map[string]int)
	owners := make(map[string]string)
	conflict := make(map[string]bool)
	for i, row := range accounts {
		uid := strings.TrimSpace(row.UID)
		if !validUID(uid) {
			continue
		}
		if j, ok := first[uid]; ok {
			prev := accounts[j]
			if row.AccessToken != prev.AccessToken || row.RefreshToken != prev.RefreshToken || row.Realm != prev.Realm || row.Domain != prev.Domain || row.ExpiresAt != prev.ExpiresAt {
				conflict[uid] = true
			}
		} else {
			first[uid] = i
		}
		for _, value := range []string{row.AccessToken, row.RefreshToken} {
			if value == "" {
				continue
			}
			if owner := owners[value]; owner != "" && owner != uid {
				conflict[owner] = true
				conflict[uid] = true
			} else {
				owners[value] = uid
			}
		}
	}

	for i, acc := range accounts {
		uid := strings.TrimSpace(acc.UID)
		at := strings.TrimSpace(acc.AccessToken)
		rt := strings.TrimSpace(acc.RefreshToken)
		if uid == "" || at == "" || rt == "" {
			skipped++
			errs = append(errs, fmt.Sprintf("account %d: missing required fields", i+1))
			continue
		}
		if !validUID(uid) {
			skipped++
			errs = append(errs, fmt.Sprintf("account %d: invalid uid", i+1))
			continue
		}

		// Accept seconds and milliseconds. Never invent an access lifetime.
		expiresAt := acc.ExpiresAt
		if expiresAt >= 100_000_000_000 {
			expiresAt /= 1000
		}
		realm := auth.ResolveRealm(acc.Realm, acc.Domain)
		if conflict[uid] || uid != acc.UID || at != acc.AccessToken || rt != acc.RefreshToken ||
			realm != "cn" && realm != "global" || acc.Domain != "" && realm != auth.ResolveRealm("", acc.Domain) {
			skipped++
			errs = append(errs, fmt.Sprintf("account %d: conflicting identity or credential", i+1))
			continue
		}
		if expiresAt <= time.Now().Unix() || expiresAt > 253402300799 {
			skipped++
			errs = append(errs, fmt.Sprintf("account %d: missing or invalid expiration", i+1))
			continue
		}

		nickname := acc.Nickname
		if strings.TrimSpace(nickname) == "" {
			nickname = acc.Email
		}

		a := &auth.Auth{
			AccessToken:  at,
			RefreshToken: rt,
			ExpiresAt:    expiresAt,
			Domain:       acc.Domain,
			UID:          uid,
			Nickname:     nickname,
			FilePath:     filepath.Join(p.cfg.AuthDir, fmt.Sprintf("workbuddy-%s.json", uid)),
		}

		_, _ = auth.BackfillRealmFor(a, realm)
		if err := p.saveCredential(a, time.Time{}); err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("account %d: credential save failed", i+1))
			continue
		}
		if p.cfg.Pool.AuthByUID(uid) != a {
			// 重复或已换发的旧凭据不重新发布，也不触发维护。
			skipped++
			continue
		}
		imported++
		// Keep importing local records, but never move refused work to another account.
		if !maintenanceStopped {
			maintenanceStopped = p.maintainLogin(a).stopped
		}
	}
	total = len(accounts)
	log.Printf("panel: cockpit import finished total=%d imported=%d skipped=%d", total, imported, skipped)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"total":    total,
		"imported": imported,
		"skipped":  skipped,
		"errors":   errs,
	})
}
