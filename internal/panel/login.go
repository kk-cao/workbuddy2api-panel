// login.go 面板内嵌的 WorkBuddy OAuth 设备授权流程（基于 internal/loginsite 桌面端真机协议）。
package panel

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const clientUA = loginsite.ClientUA

type loginSite = loginsite.Site

const (
	siteCN        = loginsite.SiteCN
	siteIntl      = loginsite.SiteIntl
	siteWorkBuddy = loginsite.SiteWorkBuddy
)

var siteResolver = loginsite.For

func siteOrDefault(id string) loginSite { return siteResolver(id) }

func siteForRealm(realm string) loginSite { return siteResolver(loginsite.ForRealm(realm).ID) }

func loginEndpointsFor(s loginSite) (state, token, account, origin string) { return s.Endpoints() }

func loginEndpoints(realm string) (state, token, account, origin string) {
	return loginEndpointsFor(siteForRealm(realm))
}

// loginHTTP 设备授权专用 client：禁 HTTP/2（避免半死 h2 流卡死到总超时）+ 分档连接/握手/响应头超时。
var loginHTTP = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
	},
}

func validUID(uid string) bool {
	if uid == "" || len(uid) > 64 {
		return false
	}
	for _, c := range uid {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// Only the OAuth protocol's explicit pending or retry response permits a
// further poll. A transport error alone cannot prove a state is reusable.
func (p *Panel) doJSON(method, fullURL string, extra map[string]string, body []byte, site loginSite) (json.RawMessage, int, error) {
	if extra == nil {
		extra = site.EndpointHeaders()
	}
	if up := p.cfg.Upstream; up != nil {
		if gate, ok := up.Maintenance.(interface{ FirewallWait() time.Duration }); ok && gate.FirewallWait() > 0 {
			return nil, http.StatusServiceUnavailable, errors.New("upstream firewall hold is active")
		}
	}
	return loginsite.DoJSON(loginHTTP, method, fullURL, extra, body)
}

func loginDeviceNonce() string {
	return strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_NONCE"))
}

func loginDeviceToken(up *upstream.Client) string {
	if v := strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_TOKEN")); v != "" {
		return v
	}
	if p := strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_TOKEN_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			if tok := strings.TrimSpace(string(b)); tok != "" {
				return tok
			}
		}
	}
	if up != nil {
		return up.ResolveGlobalDeviceToken()
	}
	return ""
}

// loginStart 发起设备授权：POST auth/state 拿授权 URL。
// body 支持 {"site":"cn"|"intl"|"workbuddy"}（优先）或 {"realm":"cn"|"global"}（兼容老前端）。
func (p *Panel) loginStart(w http.ResponseWriter, r *http.Request) {
	created := time.Now()
	site := siteOrDefault("")
	if r.Body != nil {
		var reqBody struct {
			Realm string
			Site  string
		}
		err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&reqBody)
		id, realm := strings.ToLower(strings.TrimSpace(reqBody.Site)), strings.ToLower(strings.TrimSpace(reqBody.Realm))
		if err != nil && !errors.Is(err, io.EOF) || id != "" && !loginsite.ValidID(id) || realm != "" && realm != "cn" && realm != "global" {
			writeErr(w, http.StatusBadRequest, "invalid login region or site")
			return
		}
		if id != "" {
			site = siteOrDefault(id)
		} else if realm != "" {
			site = siteForRealm(realm)
		}
		if realm != "" && realm != site.Realm {
			writeErr(w, http.StatusBadRequest, "login site and region conflict")
			return
		}
	}
	epState, _, _, _ := loginEndpointsFor(site)
	data, status, err := p.doJSON(http.MethodPost, epState, site.HeadersForState(loginDeviceToken(p.cfg.Upstream)), []byte("{}"), site)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("login state unavailable (HTTP %d)", status))
		return
	}
	var st struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if err := json.Unmarshal(data, &st); err != nil || st.State == "" || st.AuthURL == "" {
		writeErr(w, http.StatusBadGateway, "auth state: missing state or authUrl")
		return
	}
	st.AuthURL = loginsite.DecorateAuthURL(st.AuthURL, site, loginDeviceNonce(), loginsite.NewLoginSessionID())
	p.loginMu.Lock()
	for s, sess := range p.logins {
		if !time.Now().Before(sess.deadline()) {
			if sess.expiry != nil {
				sess.expiry.Stop()
			}
			delete(p.logins, s)
		}
	}
	if _, exists := p.logins[st.State]; exists {
		p.loginMu.Unlock()
		writeErr(w, http.StatusBadGateway, "duplicate login state")
		return
	}
	p.logins[st.State] = loginSession{created: created, realm: site.Realm, site: site.ID}
	p.loginMu.Unlock()
	log.Printf("panel: 发起 OAuth 添加账号 realm=%s site=%s", site.Realm, site.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "url": st.AuthURL, "state": st.State, "realm": site.Realm, "site": site.ID})
}

// A successful exchange consumes state. Keep the token only while waiting
// for the account, never beyond either original deadline.
type loginAccount struct {
	UID          string `json:"uid"`
	EnterpriseID string `json:"enterpriseId"`
	Nickname     string `json:"nickname"`
}

type loginToken struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int64  `json:"expiresIn"`
	Domain       string `json:"domain"`
	expiresAt    time.Time
}

func (s loginSession) deadline() time.Time {
	end := s.created.Add(loginTTL)
	if s.token != nil && s.token.expiresAt.Before(end) {
		return s.token.expiresAt
	}
	return end
}

// Abandoned browser sessions must release credentials even without another poll.
// The callback captures no credentials and cannot delete a replacement session.
func (p *Panel) expirePending(state string, created, deadline time.Time) *time.Timer {
	return time.AfterFunc(time.Until(deadline), func() {
		p.loginMu.Lock()
		defer p.loginMu.Unlock()
		if current, ok := p.logins[state]; ok && current.created == created && !current.processing && !time.Now().Before(current.deadline()) {
			delete(p.logins, state)
		}
	})
}

func writePollFailure(w http.ResponseWriter, sess *loginSession, err error) bool {
	result := map[string]any{"done": false}
	var failure *loginsite.ResponseError
	restart := true
	if errors.As(err, &failure) {
		if failure.Code != 0 {
			result["code"] = failure.Code
		}
		restart = failure.Fatal || (failure.RetryAt.IsZero() && !loginsite.CodePending(failure.Code))
		if !failure.RetryAt.IsZero() {
			sess.retryAt = failure.RetryAt
			result["retry_at"] = failure.RetryAt
			if sess.token != nil && !sess.retryAt.Before(sess.deadline()) {
				restart = true
			}
		}
	}
	if restart {
		result["fatal"] = true
		result["message"] = "本次登录无法继续，请关闭后重新添加账号"
	} else {
		result["message"] = "等待登录确认"
	}
	writeJSON(w, http.StatusOK, result)
	return restart
}

var errLoginExpired = errors.New("login session 已过期，请关闭后重新添加账号")
var errLoginSuperseded = errors.New("该账号的登录已更新或被移除，旧窗口结果已丢弃")

// p.credentialMu is held. Old OAuth windows cannot replace a completed
// login or recreate an account just removed by the administrator.
func (p *Panel) noteCredentialChange(uid string) {
	now := time.Now()
	if p.credentialChanged == nil {
		p.credentialChanged = make(map[string]time.Time)
	}
	for key, at := range p.credentialChanged {
		if now.Sub(at) >= loginTTL {
			delete(p.credentialChanged, key)
		}
	}
	p.credentialChanged[uid] = now
}

func pendingLocalSave(w http.ResponseWriter, sess *loginSession) {
	writeJSON(w, http.StatusOK, map[string]any{"done": false, "save_pending": true, "retry_at": sess.retryAt, "message": "授权已完成，等待重试本地保存"})
}

// saveCredential 只接收尚未发布的凭据。导入不绑定 OAuth 会话。
func (p *Panel) saveCredential(a *auth.Auth, created time.Time) error {
	p.credentialMu.Lock()
	defer p.credentialMu.Unlock()
	if !created.IsZero() && time.Since(created) >= loginTTL {
		return errLoginExpired
	}
	if !created.IsZero() && created.Before(p.credentialChanged[a.UID]) {
		return errLoginSuperseded
	}
	if strings.TrimSpace(a.AccessToken) == "" || a.AccessToken != strings.TrimSpace(a.AccessToken) ||
		strings.TrimSpace(a.RefreshToken) == "" || a.RefreshToken != strings.TrimSpace(a.RefreshToken) || a.NeedsRefresh(0) {
		return errors.New("incomplete or expired login")
	}
	if p.cfg.Pool.CredentialConflict(a) {
		return errors.New("credential belongs to another account")
	}
	old := p.cfg.Pool.AuthByUID(a.UID)
	if old == nil || old.FilePath == "" {
		// 池外同名文件可能属于其他账号，或因无法解密而未加载。
		if _, err := os.Lstat(a.FilePath); err == nil {
			return errors.New("credential file already exists outside pool")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if old != nil {
		if err := old.ReplaceWith(a); errors.Is(err, auth.ErrSameCredential) || (created.IsZero() && errors.Is(err, auth.ErrSuperseded)) {
			// 不发布副本，也不为重复登录再发一轮维护请求。
			return nil
		} else if err != nil {
			return err
		}
	} else {
		if blocked, err := auth.RefreshBlocked(a, a.RefreshToken); err != nil || blocked {
			return errors.New("refresh credential blocked or unverifiable")
		}
		if err := a.SaveAtomic(); err != nil {
			return err
		}
	}
	p.cfg.Pool.AddLogin(a)
	p.noteCredentialChange(a.UID)
	return nil
}

// 每步维护前重新检查，上一轮网络请求期间可能已过期、被移除或重新登录。
func (p *Panel) canMaintainLogin(a *auth.Auth) bool {
	return p.cfg.Pool.CanMaintain(a) && a.ActiveLogin() && p.cfg.Upstream.AllowMaintenance(a)
}

// loginPoll 轮询登录态。未完成 → {done:false}；终态拒登 → {done:false,fatal:true}；完成 → 建凭证、落盘、热加载、签到。
func (p *Panel) loginPoll(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		writeErr(w, http.StatusBadRequest, "missing state")
		return
	}
	p.loginMu.Lock()
	sess, known := p.logins[state]
	if known && !time.Now().Before(sess.deadline()) {
		if sess.expiry != nil {
			sess.expiry.Stop()
		}
		delete(p.logins, state)
		known = false
	}
	if known && time.Now().Before(sess.retryAt) {
		p.loginMu.Unlock()
		if sess.account != nil {
			pendingLocalSave(w, &sess)
		} else {
			writePollFailure(w, &sess, &loginsite.ResponseError{RetryAt: sess.retryAt})
		}
		return
	}
	if known && sess.processing {
		p.loginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"done": false, "message": "正在写入凭据…"})
		return
	}
	if !known {
		p.loginMu.Unlock()
		writeErr(w, http.StatusGone, errLoginExpired.Error())
		return
	}
	if sess.expiry != nil {
		sess.expiry.Stop()
		sess.expiry = nil
	}
	sess.retryAt = time.Time{}
	// While the handler owns the token the shared map retains only a busy marker.
	busy := sess
	busy.processing = true
	busy.token = nil
	busy.account = nil
	p.logins[state] = busy
	p.loginMu.Unlock()

	// Only a confirmed pending response or explicit wait may keep this state.
	finished := true
	defer func() {
		p.loginMu.Lock()
		defer p.loginMu.Unlock()
		if current, ok := p.logins[state]; ok && current.created == sess.created {
			if finished || !time.Now().Before(sess.deadline()) {
				delete(p.logins, state)
				return
			}
			if sess.token != nil {
				sess.expiry = p.expirePending(state, sess.created, sess.deadline())
			}
			p.logins[state] = sess
		}
	}()

	pollSite := siteOrDefault(sess.site)
	if sess.site == "" && sess.realm == "global" {
		pollSite = siteForRealm("global")
	}
	if pollSite.Realm != sess.realm {
		writeErr(w, http.StatusBadRequest, "login site and realm mismatch")
		return
	}
	_, epToken, epAcct, _ := loginEndpointsFor(pollSite)

	if sess.token == nil {
		issued := time.Now().Unix()
		tokRaw, _, err := p.doJSON(http.MethodGet, epToken+url.QueryEscape(state), pollSite.HeadersForToken(), nil, pollSite)
		if !time.Now().Before(sess.deadline()) {
			writeErr(w, http.StatusGone, errLoginExpired.Error())
			return
		}
		if err != nil {
			finished = writePollFailure(w, &sess, err)
			return
		}
		var tok loginToken
		if len(tokRaw) > 0 && json.Unmarshal(tokRaw, &tok) != nil {
			writePollFailure(w, &sess, nil)
			return
		}
		if strings.TrimSpace(tok.AccessToken) == "" && strings.TrimSpace(tok.RefreshToken) == "" {
			finished = false
			writeJSON(w, http.StatusOK, map[string]any{"done": false, "message": "waiting for login"})
			return
		}
		if strings.TrimSpace(tok.Domain) == "" {
			tok.Domain = pollSite.Domain
		}
		if auth.ResolveRealm("", tok.Domain) != sess.realm || strings.TrimSpace(tok.AccessToken) == "" || strings.TrimSpace(tok.RefreshToken) == "" || tok.ExpiresIn <= 0 || tok.ExpiresIn > int64((1<<63-1)/time.Second) {
			writeErr(w, http.StatusBadGateway, "invalid login token or realm mismatch, restart login")
			return
		}
		tok.expiresAt = time.Unix(issued+tok.ExpiresIn, 0)
		sess.token = &tok
	}
	tok := sess.token
	if sess.account == nil {
		if !time.Now().Before(sess.deadline()) {
			writeErr(w, http.StatusGone, errLoginExpired.Error())
			return
		}
		acctRaw, _, errAcct := p.doJSON(http.MethodGet, epAcct+url.QueryEscape(state), pollSite.HeadersForAccount(tok.AccessToken), nil, pollSite)
		if !time.Now().Before(sess.deadline()) {
			writeErr(w, http.StatusGone, errLoginExpired.Error())
			return
		}
		if errAcct != nil {
			finished = writePollFailure(w, &sess, errAcct)
			return
		}
		var account loginAccount
		if err := json.Unmarshal(acctRaw, &account); err != nil || !validUID(account.UID) {
			writePollFailure(w, &sess, nil)
			return
		}
		sess.account = &account
	}
	acct := sess.account
	a := &auth.Auth{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAt:    tok.expiresAt.Unix(),
		Domain:       tok.Domain,
		UID:          acct.UID,
		EnterpriseID: acct.EnterpriseID,
		Nickname:     acct.Nickname,
		FilePath:     filepath.Join(p.cfg.AuthDir, fmt.Sprintf("workbuddy-%s.json", acct.UID)),
	}
	a.SetIssuedAt(time.Unix(tok.expiresAt.Unix()-tok.ExpiresIn, 0))
	_, _ = a.BackfillRealm()
	err := os.MkdirAll(p.cfg.AuthDir, 0700)
	if err == nil {
		err = p.saveCredential(a, sess.created)
	}
	if err != nil {
		var fileErr *os.PathError
		switch {
		case errors.Is(err, errLoginExpired):
			writeErr(w, http.StatusGone, errLoginExpired.Error())
		case errors.Is(err, errLoginSuperseded), errors.Is(err, auth.ErrCredentialChanged), errors.Is(err, auth.ErrRetired):
			writeErr(w, http.StatusConflict, errLoginSuperseded.Error())
		case (errors.As(err, &fileErr) || errors.Is(err, auth.ErrRefreshBusy)) && sess.saveTries < 3:
			sess.retryAt = time.Now().Add([]time.Duration{5 * time.Second, 15 * time.Second, time.Minute}[sess.saveTries])
			if !sess.retryAt.Before(sess.deadline()) {
				writeErr(w, http.StatusGone, errLoginExpired.Error())
				return
			}
			sess.saveTries++
			finished = false
			pendingLocalSave(w, &sess)
		default:
			writeErr(w, http.StatusInternalServerError, "credential save failed, verify the account directory")
		}
		return
	}
	sess.token = nil
	result := p.maintainLogin(a)
	log.Printf("panel: login completed realm=%s", sess.realm)
	if a.IsEnterpriseSession() && !a.IsEnterprise() {
		log.Print("panel: enterprise switch session, personal tasks unavailable")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"done":            true,
		"uid":             acct.UID,
		"nickname":        acct.Nickname,
		"realm":           sess.realm,
		"credits":         result.remain,
		"credits_total":   result.total,
		"checkin_message": result.message,
		"balance_error":   result.balanceError,
	})
}

type loginMaintenance struct {
	remain, total         int64
	message, balanceError string
	stopped               bool
}

// Both OAuth and import publish first. A rejected maintenance request stops
// this chain, without undoing the completed login or logging upstream text.
func (p *Panel) maintainLogin(a *auth.Auth) loginMaintenance {
	result := loginMaintenance{remain: -1}
	if !p.canMaintainLogin(a) {
		result.message = "凭据已处理，本次未发起维护请求。"
		return result
	}
	failed := func(label string, err error) bool {
		result.stopped = taskStopped(err)
		log.Printf("panel: login maintenance step=%s stopped=%t", label, result.stopped)
		return result.stopped
	}
	login := p.cfg.Pool.LoginAttempt(a)
	if a.Realm() == "global" {
		if _, err := p.cfg.Upstream.GlobalCompleteRegistration(a); err != nil {
			result.message = "注册激活失败"
			if failed("register", err) {
				return result
			}
		}
		if !p.canMaintainLogin(a) {
			return result
		}
		if _, err := p.cfg.Upstream.ClaimTrial(a); err != nil {
			result.message = joinMsg(result.message, "trial 领取失败")
			if failed("trial", err) {
				return result
			}
		}
	}
	if !a.IsEnterprise() && p.canMaintainLogin(a) {
		err := p.cfg.Upstream.DailyCheckin(a)
		if err == nil || (upstream.IsAlreadyCheckin(err) && !taskStopped(err)) {
			if !p.cfg.Pool.NoteLoginCheckin(login) {
				result.stopped = true
				return result
			}
		} else {
			result.message = joinMsg(result.message, "签到失败")
			if failed("checkin", err) {
				return result
			}
		}
	}
	if p.canMaintainLogin(a) {
		if rm, tt, err := p.cfg.Upstream.UserResource(a); err == nil {
			if p.cfg.Pool.RecordBalance(login, pool.CreditsSnapshot{Remain: rm, Total: tt}, true) {
				result.remain, result.total = rm, tt
			}
		} else {
			result.balanceError = "余额校验失败"
			failed("balance", err)
		}
	}
	return result
}

func joinMsg(parts ...string) string {
	out := ""
	for _, s := range parts {
		if s == "" {
			continue
		}
		if out != "" {
			out += "；"
		}
		out += s
	}
	return out
}

func (p *Panel) loginRegions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"regions": []map[string]string{
			{"code": "HK", "name": "Hong Kong"},
			{"code": "MO", "name": "Macao"},
			{"code": "SG", "name": "Singapore"},
			{"code": "TH", "name": "Thailand"},
			{"code": "PH", "name": "Philippines"},
			{"code": "MY", "name": "Malaysia"},
			{"code": "ID", "name": "Indonesia"},
		},
	})
}
