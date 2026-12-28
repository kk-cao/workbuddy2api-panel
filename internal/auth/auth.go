// Package auth 解析 WorkBuddy auth 文件（嵌套形/扁平形双形态），
// 提供 refresh 后的原子写回。
package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Auth 是归一化后的账号凭证（来源可以是插件 OAuth 嵌套形或手写扁平形）。
type Auth struct {
	// mu 串行化 RefreshToken 写与 SaveAtomic 读，防止并发写回半更新 token。
	mu        sync.Mutex
	blocked   atomic.Bool
	duplicate bool
	version   credentialVersion
	seenRT    map[[sha256.Size]byte]struct{} // 仅保留本次账号生命周期内见过的 RT 摘要，防止旧导入回退。
	retired   bool                           // 已被新登录替换或移除，禁止在途刷新再次落盘。

	AccessToken  string
	RefreshToken string
	ExpiresAt    int64 // Unix 秒
	issuedAt     int64 // conservative start of a known lifetime, never a substitute for expiry
	Domain       string
	// realm 账号域（"cn" / "global"），落盘于 auth.realm（嵌套形）或顶层 realm（扁平形）。
	// 空 = 缺省：Realm() 按 domain 后缀回落，最终恒非空。
	//
	// 命名注记：Go 不允许字段与方法同名，持久化字段用未导出 realm，计算访问器用
	// 导出的 Realm()（跨包调用全部走方法）。Parse/SaveAtomic/login 在包内读写字段。
	realm        string
	UID          string
	EnterpriseID string
	Nickname     string
	FilePath     string // 来源文件；refresh 后原子写回此处

	// DeviceToken 设备风控 Token（X-Device-Token 头），来源 auth 文件的 device_token 键。
	// 缺省为空 = 不注入该头（容器内无桌面端 Turing SDK 的常见部署）。
	// 手写扁平形 auth 文件可直接写 "device_token": "..."；插件 OAuth 嵌套形
	// 顶层 device_token 也会被解析（与桌面端共用状态文件的部署方式）。
	DeviceToken string

	// 来源文件是新版桌面端的 $wbEncrypted 加密形态（见 wbencrypted.go）时才非零。
	wbSealed        map[string]bool
	wbDoc           map[string]any
	expiresAtMillis bool
}

// Lock 供同进程内其他包（upstream.RefreshToken）在改写 Auth 字段期间加锁。
func (a *Auth) Lock() { a.mu.Lock() }

// Unlock 释放 a.Lock 获取的锁。
func (a *Auth) Unlock() { a.mu.Unlock() }

// AccessTokenValue 加锁读取 AccessToken（出站请求头一律经此取值，勿直读字段）。
//
// 为什么必须加锁：RefreshToken 在 a.mu 内改写 AccessToken/RefreshToken/Domain/ExpiresAt
// （client.go「第 2 段（锁内）：校验快照一致后写回」），而所有出站请求头构造
// （ChatHeaders / BillingHeaders / fetchEnterpriseModels / fetchV3Models /
// global_models）与调度器的 token 检查都在锁外直读这些字段。生产上两侧真会并发：
// Scheduler.RunKeepaliveNow 定时对**每个**非禁用账号刷新（与是否有在途请求无关），
// 而 handler 正基于**同一个** *auth.Auth 指针构造请求头（Pool.AuthByUID/List 返回的
// 就是池内同一个对象）。无同步直读构成数据竞争（go test -race 实证）。
func (a *Auth) AccessTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.AccessToken
}

// NicknameValue protects readers from profile updates during token rotation.
func (a *Auth) NicknameValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Nickname
}

// DomainValue 加锁读取 Domain（同 AccessTokenValue：RefreshToken 在锁内改写它）。
func (a *Auth) DomainValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Domain
}

// ExpiresAtValue 加锁读取 ExpiresAt（RefreshToken 在锁内改写它）。
func (a *Auth) ExpiresAtValue() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ExpiresAt
}

// RefreshTokenValue 加锁读取 RefreshToken（同 AccessTokenValue：RefreshToken 在锁内
// 改写它）。调度器的「有无凭证」前置守卫（checkin/keepalive/travel 的
// `a.RefreshToken == ""`）必须经此取值，勿直读字段。
func (a *Auth) RefreshTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.RefreshToken
}

// globalEnabled 全局开关：global realm 是否路由（D5 双保险）。
// 默认开启（与 config global.enabled 缺省 true 一致）：Realm() 正常按显式 realm/
// domain 判定 global/cn。显式 SetGlobalEnabled(false)（config "enabled": false）关闭
// → 逃生门：纯 CN 部署，即便 auth 文件写了 realm=global 或 domain 为国际站域名
// 也恒判 cn——「关了才锁死」的单一闸口集中收敛在 Realm()/IsGlobal() 里。
var globalEnabled atomic.Bool

func init() { globalEnabled.Store(true) }

// SetGlobalEnabled 注入 global realm 路由开关（false = 锁死纯 CN，逃生门）。
func SetGlobalEnabled(enabled bool) { globalEnabled.Store(enabled) }

// GlobalEnabled 报告 global realm 路由开关当前状态（测试/运维观测）。
func GlobalEnabled() bool { return globalEnabled.Load() }

// Realm 返回账号的归一化域：显式 Realm=="global" 或 domain 为国际站域名 → "global"，
// 否则 "cn"。显式 global 优先于 domain 回落（D1）。
// 全局开关 SetGlobalEnabled(false) 时恒 "cn"（逃生门：纯 CN 锁定，不影响默认行为）。
// 空 realm + 空 domain → "cn"（老 CN 凭证零回归）。
func (a *Auth) Realm() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realmLocked()
}

// realmLocked Realm 的无锁内部实现：仅限**已持 a.mu** 的调用方使用（sync.Mutex 不可重入，
// 锁内再调 Realm() 会自锁）。realm 由 BackfillRealm 改写、Domain 由 RefreshToken 在锁内
// 改写，故读取必须与写方同锁（理由见 AccessTokenValue 注释）。
func (a *Auth) realmLocked() string {
	if !globalEnabled.Load() {
		return "cn"
	}
	if strings.TrimSpace(a.realm) == "global" || isGlobalDomain(a.Domain) {
		return "global"
	}
	return "cn"
}

// ResolveRealm 归一化 realm（cn/global）：显式非空优先，否则按原始 domain 推断
// （isGlobalDomain）。不受逃生门影响（逃生门是路由锁，不应影响标识判定）；
// domain 也为空 → "cn"（老 CN 凭证零回归）。
func ResolveRealm(explicit, domain string) string {
	if r := strings.TrimSpace(explicit); r != "" {
		return r
	}
	if isGlobalDomain(domain) {
		return "global"
	}
	return "cn"
}

// BackfillRealm 为缺省 realm 标识的账号持久化补标识：a.realm 为空时按「原始 domain 推断」
// 写回（cn/global），返回 (是否有变更, 归一化后的 realm)。已有标识不动（幂等）。
//
// 注意用 isGlobalDomain(a.Domain) 直接推断，而非 Realm()——Realm() 在逃生门
// （SetGlobalEnabled(false)）下恒降级 cn，把 global 账号写死成 cn 会永久污染凭证
// （逃生门是纯 CN 部署的临时锁，不应改写落盘数据）。domain 也为空时写 "cn"（老 CN 凭证）。
func (a *Auth) BackfillRealm() (bool, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.TrimSpace(a.realm) != "" {
		return false, a.realm
	}
	r := ResolveRealm("", a.Domain)
	a.realm = r
	return true, r
}

// RealmStored 直读持久化的 realm 标识（可能为空 = 未 backfill 的旧文件，Realm() 会 fallback）。
func (a *Auth) RealmStored() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realm
}

// BackfillRealmFor 显式写入 realm 标识（包外登录路径使用：panel login 已知用户选了
// global，直接落盘 realm=global，不依赖 domain 后缀推断）。realm 需为 cn/global，
// 非法值报错（防写脏）。返回是否发生变更。
func BackfillRealmFor(a *Auth, realm string) (bool, error) {
	if a == nil {
		return false, fmt.Errorf("nil auth")
	}
	realm = strings.TrimSpace(realm)
	switch realm {
	case "cn", "global":
	default:
		return false, fmt.Errorf("realm must be cn/global, got %q", realm)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.realm == realm {
		return false, nil
	}
	a.realm = realm
	return true, nil
}

// IsGlobal 报告账号是否属于 global realm（= Realm() == "global"）。
func (a *Auth) IsGlobal() bool { return a.Realm() == "global" }

// IsEnterprise 报告账号是否为企业版（auth 文件带非空 enterpriseId）。
//
// 企业版**没有个人成长体系**：签到 / 成长任务 / 连登管家 / 猫猫旅行 / 夜猫子
// 在上游一律被拒——实测（2026-10-07，同一时刻 A/B 对照）：
//   - POST /v2/billing/meter/daily-checkin                → 400 code 10001「企业账号不支持该操作」
//   - POST /billing/meter/claim-gift / claim-compensation → 400 code 10001 同上
//   - GET  /activity/growth/{streak,buddy/info,heatmap,lottery/summary}
//     与 GET /v2/activity/growth/tasks                    → 403「growth system is only available for personal users」
//
// 因此引用处（scheduler 五类任务 + panel 成长任务/签到入口）必须与 IsGlobal 门控
// 并列跳过，避免每日对注定失败的端点空发请求、面板按钮必然报错。
//
// 不受影响的能力：选号派发、保活（token 刷新）、额度查询（企业额度改走
// /v2/billing/meter/get-enterprise-user-usage，见 upstream.enterpriseResource）。
//
// 直读字段（EnterpriseID 自 Parse 后不再改写，与 upstream 读取方式一致），
// 无需加锁——Realm() 加锁是因为 realm/Domain 会被 RefreshToken 在锁内改写。
func (a *Auth) IsEnterprise() bool { return strings.TrimSpace(a.EnterpriseID) != "" }

// IsEnterpriseSession 报告当前凭证是否处于「企业上下文」：
// 账号本身是企业版（IsEnterprise），或 AccessToken 签发自**企业切换会话**
// （JWT payload 带 token_source=enterprise_switch——浏览器在企业空间状态下
// 完成 OAuth 授权时签发）。
//
// 为什么单独一站：企业切换会话与真企业版的上游表现**不同**（实测 2026-10-12，
// 同一时刻与个人号 A/B 对照）——成长任务列表 / 额度查询 / 领养 Buddy 等**读端点
// 与直连 API 照常**，但 /v2/report 行为事件**返回 200 却被静默丢弃**（15 个成长
// 任务全部 0/x，重跑并 90s 内逐 15s 回读进度从不跳动），连登 / 签到同样无效。
// 即「读得见、记不上账」：不跳过则队列每轮白跑全部任务（含真实对话配额）且
// 无任何报错。因此行为类任务（活跃上报 / 连登 / 旅行 / 夜猫子 / 成长任务执行）
// 的门控应使用本方法；签到与任务列表扫描不在此列（签到失败是显式报错，
// 列表扫描实测可用）。额度查询 / 选号 / 保活照常（按 IsEnterprise 口径）。
//
// 每次现解码 JWT 而非 Parse 时缓存：RefreshToken 会整体换发 token，
// 企业切换状态可能随重新授权翻转，缓存会读到过期形态。解码成本仅一次
// base64 + 小 JSON（每调度轮每账号数次），可忽略。
func (a *Auth) IsEnterpriseSession() bool {
	if a.IsEnterprise() {
		return true
	}
	return jwtTokenSource(a.AccessTokenValue()) == "enterprise_switch"
}

// TokenSource 从 AccessToken JWT payload 读取 token_source 声明。
func (a *Auth) TokenSource() string {
	if a == nil {
		return ""
	}
	return jwtClaim(a.AccessTokenValue(), "token_source")
}

// IdSource 从 AccessToken JWT payload 读取 id_source 声明。
func (a *Auth) IdSource() string {
	if a == nil {
		return ""
	}
	return jwtClaim(a.AccessTokenValue(), "id_source")
}

// jwtTokenSource 解出 JWT payload 中的 token_source 声明；非 JWT / 解码失败一律返回 ""。
func jwtTokenSource(token string) string { return jwtClaim(token, "token_source") }

// jwtClaim 解出 JWT payload 中的指定字符串声明；非 JWT / 解码失败返回空。
func jwtClaim(token, name string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		if raw, err = base64.URLEncoding.DecodeString(parts[1]); err != nil {
			return ""
		}
	}
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return ""
	}
	v, _ := payload[name].(string)
	return strings.TrimSpace(v)
}

// isGlobalDomain 与登录站点表共用 workbuddy.ai 和 codebuddy.ai 的域名规则。
func isGlobalDomain(d string) bool {
	return loginsite.BaseForDomain(d) != ""
}

// ActiveLogin 在同一锁内检查退役与有效期，覆盖换盘后尚未更新账号池的窗口。
func (a *Auth) ActiveLogin() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.LoginBlocked() && a.ExpiresAt > time.Now().Unix()
}

const DefaultRefreshSkew = 10 * time.Minute

// NeedsRefresh 报告 token 是否将在 within 内过期（或已过期/无 expiry）。
func (a *Auth) NeedsRefresh(within time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ExpiresAt <= 0 {
		return true
	}
	now := time.Now()
	// A fixed ten-minute skew would immediately renew a two-minute login.
	// For known lifetimes, use at most the last fifth as the lead time.
	if within > 0 && a.issuedAt > 0 && a.issuedAt <= now.Unix() && a.issuedAt < a.ExpiresAt {
		leadSeconds := (a.ExpiresAt - a.issuedAt) / 5
		if leadSeconds < int64(within/time.Second) {
			within = time.Duration(leadSeconds) * time.Second
		}
	}
	return now.Add(within).Unix() >= a.ExpiresAt
}

// Parse 兼容两种磁盘形态：
//
//	嵌套形 {"auth":{...},"account":{...}}  （插件 OAuth 输出）
//	扁平形 {"accessToken":...,"uid":...}   （手写/旧版）
func Parse(raw []byte) (*Auth, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty auth storage")
	}
	digest := sha256.Sum256(raw)
	dec, sealed, wbDoc, err := decryptWBEncrypted(raw)
	if err != nil {
		return nil, err
	}
	raw = dec
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("storage_parse_error: %w", err)
	}
	var a Auth
	if _, nested := probe["auth"]; nested {
		var n struct {
			Auth struct {
				AccessToken  string `json:"accessToken"`
				RefreshToken string `json:"refreshToken"`
				ExpiresAt    int64  `json:"expiresAt"`
				Domain       string `json:"domain"`
				Realm        string `json:"realm"`
			} `json:"auth"`
			Account struct {
				UID          string `json:"uid"`
				EnterpriseID string `json:"enterpriseId"`
				Nickname     string `json:"nickname"`
			} `json:"account"`
			// DeviceToken 顶层 device_token（嵌套形与扁平形共用；手写时无需嵌进 auth 对象）。
			DeviceToken string `json:"device_token"`
		}
		if err := json.Unmarshal(raw, &n); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		a = Auth{
			AccessToken:  n.Auth.AccessToken,
			RefreshToken: n.Auth.RefreshToken,
			ExpiresAt:    n.Auth.ExpiresAt,
			Domain:       n.Auth.Domain,
			realm:        n.Auth.Realm,
			UID:          n.Account.UID,
			EnterpriseID: n.Account.EnterpriseID,
			Nickname:     n.Account.Nickname,
			DeviceToken:  n.DeviceToken,
		}
	} else {
		var f struct {
			AccessToken  string `json:"accessToken"`
			RefreshToken string `json:"refreshToken"`
			ExpiresAt    int64  `json:"expiresAt"`
			Domain       string `json:"domain"`
			Realm        string `json:"realm"`
			UID          string `json:"uid"`
			EnterpriseID string `json:"enterpriseId"`
			Nickname     string `json:"nickname"`
			DeviceToken  string `json:"device_token"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		a = Auth{
			AccessToken:  f.AccessToken,
			RefreshToken: f.RefreshToken,
			ExpiresAt:    f.ExpiresAt,
			Domain:       f.Domain,
			realm:        f.Realm,
			UID:          f.UID,
			EnterpriseID: f.EnterpriseID,
			Nickname:     f.Nickname,
			DeviceToken:  f.DeviceToken,
		}
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return nil, fmt.Errorf("parse_error: missing accessToken")
	}
	// Normalize both wire formats before any region gate sees the stored value.
	a.realm = strings.TrimSpace(a.realm)
	rawExpires := a.ExpiresAt
	a.ExpiresAt = normalizeExpiresAt(a.ExpiresAt)
	if len(sealed) > 0 {
		a.wbSealed, a.wbDoc, a.expiresAtMillis = sealed, wbDoc, a.ExpiresAt != rawExpires
	}
	_ = json.Unmarshal(probe["wb_issued_at"], &a.issuedAt)
	a.version.digest = digest
	a.rememberRefreshLocked()
	return &a, nil
}

const expiresAtMillisThreshold = 100_000_000_000

// normalizeExpiresAt 把毫秒时间戳的 expiresAt 归一到 Unix 秒。
func normalizeExpiresAt(v int64) int64 {
	if v > expiresAtMillisThreshold {
		return v / 1000
	}
	return v
}

var ErrRetired = errors.New("credential retired")
var ErrSameCredential = errors.New("credential already active")
var ErrSuperseded = errors.New("superseded refresh token")

func (a *Auth) rememberRefreshLocked() {
	if a.RefreshToken == "" {
		return
	}
	if a.seenRT == nil {
		a.seenRT = make(map[[sha256.Size]byte]struct{})
	}
	a.seenRT[sha256.Sum256([]byte(a.RefreshToken))] = struct{}{}
}

// ReplaceWith 在旧对象的写锁下保存尚未发布的新登录。调用者负责串行化池变更，
// 返回后才可取池锁。沿用原路径，避免非标准文件名遗留第二份同 UID 凭据。
func (a *Auth) ReplaceWith(next *Auth) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retired {
		return ErrRetired
	}
	if a.duplicate || next == nil || next == a || next.LoginBlocked() || next.UID != a.UID || strings.TrimSpace(next.RefreshToken) == "" || !next.validCredentialRealm() {
		return errors.New("invalid replacement credential")
	}
	if ResolveRealm(a.realm, a.Domain) != ResolveRealm(next.realm, next.Domain) {
		return errors.New("same uid belongs to another realm")
	}
	// 必须与刷新修改令牌共用锁。相同登录保留池中对象，让在途换发继续写回。
	if a.RefreshToken == next.RefreshToken {
		next.retireLocked()
		if a.AccessToken == next.AccessToken {
			return ErrSameCredential
		}
		return errors.New("different access token for active refresh token")
	}
	if _, seen := a.seenRT[sha256.Sum256([]byte(next.RefreshToken))]; seen {
		next.retireLocked()
		return ErrSuperseded
	}
	if a.FilePath != "" {
		next.FilePath = a.FilePath
	}
	if a.LoginBlocked() && next.ExpiresAt <= time.Now().Unix() {
		return errors.New("replacement login expired")
	}
	if next.DeviceToken == "" {
		next.DeviceToken = a.savedDeviceLocked()
	}
	// wbOverlayLocked 在副本上更新管理字段，原始底稿和封装路径只读。
	next.wbDoc, next.wbSealed, next.expiresAtMillis = a.wbDoc, a.wbSealed, a.expiresAtMillis
	marker, err := a.reserveRetirementLocked()
	if err != nil {
		return err
	}
	if err := next.saveCredentialLocked(a); err != nil {
		return errors.Join(err, marker.Finish(true))
	}
	// The marker was synced before replacing the file.
	_ = marker.Finish(false)
	a.rememberRefreshLocked()
	next.seenRT, a.seenRT = a.seenRT, nil
	next.rememberRefreshLocked()
	a.retireLocked()
	return nil
}

// RemoveFile 与 SaveAtomic 互斥。先移除备份，失败时保留主文件和旧对象。
func (a *Auth) RemoveFile() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retired {
		return ErrRetired
	}
	if a.duplicate {
		return ErrCredentialChanged
	}
	if a.FilePath != "" {
		unlock, err := a.lockCredentialWrite()
		if err != nil {
			return err
		}
		defer unlock()
		if err = a.verifyCredentialLocked(false); err != nil {
			return err
		}
		marker, err := a.reserveRetirementLocked()
		if err != nil {
			return err
		}
		defer func() { _ = marker.Finish(!a.retired) }()
		for _, path := range []string{safefile.Bak(a.FilePath), a.FilePath} {
			info, err := os.Lstat(path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refuse to remove non-regular file %s", path)
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	a.retireLocked()
	return nil
}

// SaveAtomic 以嵌套形原子写回 FilePath（fsync + rename），对 $wbEncrypted 来源自动重封。
// 全程持 a.mu：防止与 RefreshToken 修改 token 字段并发，杜绝写回半更新。
// 防御：accessToken 为空时拒绝写回，避免误用空凭证覆盖有效文件。
func (a *Auth) SaveAtomic() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.LoginBlocked() {
		return ErrRetired
	}
	return a.saveCredentialLocked(a)
}

// owner 持锁，a 为 owner 或未发布的替换对象。
func (a *Auth) saveCredentialLocked(owner *Auth) error {
	a.rememberRefreshLocked()
	if strings.TrimSpace(a.AccessToken) == "" {
		return fmt.Errorf("save refused: empty accessToken (uid=%s)", a.UID)
	}
	if a.FilePath == "" {
		return fmt.Errorf("no FilePath set")
	}
	var doc map[string]any
	if len(a.wbSealed) > 0 {
		doc = a.wbOverlayLocked()
		if err := sealForSave(doc, a.wbSealed); err != nil {
			return err
		}
	} else {
		doc = map[string]any{
			"auth": map[string]any{
				"accessToken":  a.AccessToken,
				"refreshToken": a.RefreshToken,
				"expiresAt":    a.ExpiresAt,
				"domain":       a.Domain,
				"realm":        a.realm,
			},
			"account": map[string]any{
				"uid":          a.UID,
				"enterpriseId": a.EnterpriseID,
				"nickname":     a.Nickname,
			},
		}
		// DeviceToken 非空才写回顶层 device_token：避免在无该字段的旧文件里引入空键
		// （保持与插件 OAuth 输出形状一致，插件读取忽略未知键）。
		if device := a.savedDeviceLocked(); device != "" {
			doc["device_token"] = device
		}
	}
	if a.issuedAt > 0 {
		doc["wb_issued_at"] = a.issuedAt
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := a.writeCredentialLocked(owner, raw); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("凭据目录不可写。请核对容器运行用户与挂载目录所有者（默认 UID 10001），确认需要时由管理员用 chown 修正对应目录的所有权: %w", err)
		}
		return err
	}
	return nil
}

// wbOverlayLocked 在解密底稿上覆盖管理字段并按原有单位写回 expiresAt。调用方须持 a.mu。
func (a *Auth) wbOverlayLocked() map[string]any {
	doc := cloneJSON(a.wbDoc).(map[string]any)
	authObj, nested := doc["auth"].(map[string]any)
	accObj := doc
	if nested {
		if accObj, _ = doc["account"].(map[string]any); accObj == nil {
			accObj = map[string]any{}
			doc["account"] = accObj
		}
	} else {
		authObj = doc
	}
	set := func(m map[string]any, k string, v any, empty bool) {
		if _, has := m[k]; has || !empty {
			m[k] = v
		}
	}
	exp := a.ExpiresAt
	if a.expiresAtMillis {
		exp *= 1000
	}
	set(authObj, "accessToken", a.AccessToken, false)
	set(authObj, "refreshToken", a.RefreshToken, a.RefreshToken == "")
	set(authObj, "expiresAt", exp, a.ExpiresAt == 0)
	set(authObj, "domain", a.Domain, a.Domain == "")
	set(authObj, "realm", a.realm, a.realm == "")
	set(accObj, "uid", a.UID, a.UID == "")
	set(accObj, "enterpriseId", a.EnterpriseID, a.EnterpriseID == "")
	set(accObj, "nickname", a.Nickname, a.Nickname == "")
	device := a.savedDeviceLocked()
	set(doc, "device_token", device, device == "")
	return doc
}

func cloneJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = cloneJSON(x)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, x := range t {
			s[i] = cloneJSON(x)
		}
		return s
	}
	return v
}

// CredentialFiles reads a literal directory and returns entries in lexical
// order. The CLI processes only workbuddy-*.json, matching its existing scope.
func CredentialFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasPrefix(name, "workbuddy") && strings.HasSuffix(name, ".json") {
			files = append(files, filepath.Join(dir, name))
		}
	}
	return files, nil
}

// LoadBatch performs the same ownership and quarantine checks as the server.
// No migration, network or credential update may precede this complete scan.
func LoadBatch(files []string) (map[string]*Auth, error) {
	seen := make(map[string]*Auth)
	access, refresh := make(map[string]*Auth), make(map[string]*Auth)
	mark := func(index map[string]*Auth, token string, a *Auth) {
		token = strings.TrimSpace(token)
		if token == "" {
			return
		}
		if prev := index[token]; prev != nil {
			prev.duplicate, a.duplicate = true, true
			log.Print("WARN: credential token duplicated，全部隔离")
		}
		index[token] = a
	}
	out := make(map[string]*Auth, len(files))
	for _, path := range files {
		a := loadCredential(path)
		if a == nil {
			continue
		}
		uid := strings.TrimSpace(a.UID)
		if prev := seen[uid]; prev != nil {
			log.Print("WARN: uid duplicated，全部隔离")
			prev.duplicate, a.duplicate = true, true
		}
		seen[uid] = a
		out[path] = a
		// 已拒绝的主文件也可能与另一 UID 共用令牌。只复核同一版本，
		// 不从备份恢复令牌，也不把令牌写回已隔离对象。
		source := a
		if a.LoginBlocked() && a.version.backup == [sha256.Size]byte{} {
			raw, err := regularCredential(path)
			if err != nil || sha256.Sum256(raw) != a.version.digest {
				return nil, ErrCredentialChanged
			}
			source, err = Parse(raw)
			if err != nil {
				return nil, ErrCredentialChanged
			}
		}
		mark(access, source.AccessToken, a)
		mark(refresh, source.RefreshToken, a)
	}
	for _, a := range out {
		if a.duplicate {
			a.quarantine()
		}
	}
	return out, nil
}

// LoadDir only migrates credentials after all identity conflicts are known.
func LoadDir(dir string) ([]*Auth, error) {
	files, err := CredentialFiles(dir)
	if err != nil {
		return nil, err
	}
	set, err := LoadBatch(files)
	if err != nil {
		return nil, err
	}
	var out []*Auth
	for _, path := range files {
		a := set[path]
		if a == nil {
			continue
		}
		out = append(out, a)
		if a.LoginBlocked() {
			continue
		}
		if changed, _ := a.BackfillRealm(); changed {
			if err := a.SaveAtomic(); err != nil {
				if errors.Is(err, ErrCredentialChanged) {
					a.quarantine()
				}
				log.Print("WARN: auth realm backfill save failed")
			}
		}
	}
	return out, nil
}
