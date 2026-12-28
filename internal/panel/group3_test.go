package panel

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestPackagesSkipsDisabledKeepsPaused(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		seen[tok]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"Response": map[string]any{
					"Data": map[string]any{
						"Accounts": []map[string]any{
							{
								"PackageName":    "测试包",
								"CapacityRemain": 100,
								"CapacitySize":   200,
								"PackageEndTime": "2099-01-01 00:00:00",
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	pl := pool.New("")
	pl.Add(&auth.Auth{UID: "u-ok", Nickname: "ok", AccessToken: "tok-ok"})
	pl.Add(&auth.Auth{UID: "u-paused", Nickname: "paused", AccessToken: "tok-paused"})
	pl.Add(&auth.Auth{UID: "u-dis", Nickname: "dis", AccessToken: "tok-dis"})
	pl.Pause("u-paused")
	pl.Disable("u-dis", "manual")

	p := New(Config{
		AdminKey: "fixture",
		Pool:     pl,
		Upstream: &upstream.Client{
			HTTP:          srv.Client(),
			BillingBaseCN: srv.URL,
			ChatBaseCN:    srv.URL,
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/panel/api/packages", nil)
	req.Header.Set("Authorization", "Bearer fixture")
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("packages status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Accounts []struct {
			UID    string `json:"uid"`
			Paused bool   `json:"paused"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Accounts) != 2 {
		t.Fatalf("accounts=%+v want 2 (skip disabled, keep paused)", resp.Accounts)
	}
	pausedMap := map[string]bool{}
	for _, a := range resp.Accounts {
		pausedMap[a.UID] = a.Paused
	}
	if pausedMap["u-ok"] || !pausedMap["u-paused"] {
		t.Errorf("paused flags mismatch: %+v (want u-ok=false, u-paused=true)", pausedMap)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["tok-dis"] != 0 {
		t.Errorf("disabled account should not hit upstream, got %d", seen["tok-dis"])
	}
	if seen["tok-ok"] != 1 || seen["tok-paused"] != 1 {
		t.Errorf("expected ok=1 paused=1, got %v", seen)
	}
}

func TestLoginGlobalPersonalCheckinAndEnterpriseSkip(t *testing.T) {
	prevGlobal := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(prevGlobal) })

	var checkinCalls atomic.Int32
	var enterpriseResp atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/plugin/auth/token":
			suffix := "-personal"
			if enterpriseResp.Load() {
				suffix = "-enterprise"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"accessToken":  "at-gl" + suffix,
					"refreshToken": "rt-gl" + suffix,
					"expiresIn":    3600,
					"domain":       "www.workbuddy.ai",
				},
			})
		case "/v2/plugin/login/account":
			ent := ""
			uid := "gl-personal"
			if enterpriseResp.Load() {
				ent = "ent-1"
				uid = "gl-ent"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"uid": uid, "nickname": uid, "enterpriseId": ent},
			})
		case "/billing/meter/daily-checkin", "/v2/billing/meter/daily-checkin":
			checkinCalls.Add(1)
			// 返回「今日已签」业务错误，验证 IsAlreadyCheckin 分支。
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 10001, "msg": "already checked in today"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		}
	}))
	defer srv.Close()

	origResolver := siteResolver
	siteResolver = func(id string) loginsite.Site {
		s := loginsite.For(id)
		s.API = srv.URL
		return s
	}
	t.Cleanup(func() { siteResolver = origResolver })

	pl := pool.New(t.TempDir())
	p := New(Config{
		Pool:    pl,
		AuthDir: t.TempDir(),
		Upstream: &upstream.Client{
			HTTP:              srv.Client(),
			GlobalEnabled:     true,
			BillingBaseGlobal: srv.URL,
			ChatBaseGlobal:    srv.URL,
		},
	})

	// 个人号：执行 DailyCheckin，已签识别后不报错且标记 checkin_done。
	p.loginMu.Lock()
	p.logins["st-p"] = loginSession{created: time.Now(), realm: "global", site: "workbuddy"}
	p.loginMu.Unlock()
	w1 := httptest.NewRecorder()
	p.loginPoll(w1, httptest.NewRequest(http.MethodGet, "/panel/api/login/poll?state=st-p", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("personal poll status=%d body=%s", w1.Code, w1.Body.String())
	}
	var r1 map[string]any
	_ = json.Unmarshal(w1.Body.Bytes(), &r1)
	if r1["done"] != true {
		t.Fatalf("personal poll resp=%v", r1)
	}
	if got := checkinCalls.Load(); got != 1 {
		t.Fatalf("global personal checkinCalls=%d want 1", got)
	}
	if msg, _ := r1["checkin_message"].(string); strings.Contains(msg, "签到失败") {
		t.Fatalf("already-checkin should not report failure, got %q", msg)
	}
	st, ok := pl.Status("gl-personal")
	if !ok || !st.CheckinDone {
		t.Fatalf("expected gl-personal CheckinDone=true, got ok=%v st=%+v", ok, st)
	}

	// 企业号：跳过 DailyCheckin。
	enterpriseResp.Store(true)
	p.loginMu.Lock()
	p.logins["st-e"] = loginSession{created: time.Now(), realm: "global", site: "workbuddy"}
	p.loginMu.Unlock()
	w2 := httptest.NewRecorder()
	p.loginPoll(w2, httptest.NewRequest(http.MethodGet, "/panel/api/login/poll?state=st-e", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("enterprise poll status=%d body=%s", w2.Code, w2.Body.String())
	}
	if got := checkinCalls.Load(); got != 1 {
		t.Fatalf("global enterprise should skip DailyCheckin, got calls=%d want 1", got)
	}
}

func TestImportGlobalPersonalCheckin(t *testing.T) {
	prevGlobal := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(prevGlobal) })

	var checkinCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/billing/meter/daily-checkin", "/v2/billing/meter/daily-checkin":
			checkinCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 10001, "msg": "今天已签到"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		}
	}))
	defer srv.Close()

	pl := pool.New(t.TempDir())
	p := New(Config{
		Pool:    pl,
		AuthDir: t.TempDir(),
		Upstream: &upstream.Client{
			HTTP:              srv.Client(),
			GlobalEnabled:     true,
			BillingBaseGlobal: srv.URL,
			ChatBaseGlobal:    srv.URL,
		},
	})

	payload := `[{"id":"1","uid":"imp-gl-1","nickname":"gl1","expires_at":1950000000000,"access_token":"at","refresh_token":"rt","domain":"www.workbuddy.ai"}]`
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "accounts.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(fw, payload)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/panel/api/import/cockpit", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	p.importCockpit(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := checkinCalls.Load(); got != 1 {
		t.Fatalf("import global checkinCalls=%d want 1", got)
	}
	st, ok := pl.Status("imp-gl-1")
	if !ok || !st.CheckinDone {
		t.Fatalf("expected imp-gl-1 CheckinDone=true, got ok=%v st=%+v", ok, st)
	}
}

func runPanelNode(t *testing.T, name, script string, args ...string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	fp := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(fp, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{fp}, args...)
	out, err := exec.Command(node, cmdArgs...).CombinedOutput()
	if err != nil {
		t.Fatalf("node %s failed: %v\n%s", name, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestGroup3ConfigFormPlaceholdersAndFields(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		`placeholder="留空 = 5.13.2"`,
		`placeholder="留空 = 5.12.5"`,
		`placeholder="留空 = 2.185.0"`,
		`placeholder="留空 = 2.181.0"`,
		`WorkBuddy/5.13.2 WorkBuddy/5.13.2 CLI/2.185.0`,
		`WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0`,
		`name="credit_floor_soft"`,
		`name="redact_enabled"`,
		`name="redact_words"`,
		`name="redact_allow"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	got := runPanelNode(t, "g3-cfg.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');
const start = src.indexOf('const CFG_MAP');
const end = src.indexOf('/* Go 时长字段即时校验');
const elements = {
  credit_floor_soft: { type: 'number', value: '300' },
  redact_enabled: { type: 'checkbox', checked: true },
  redact_words: { type: 'textarea', value: 'Acme Corp, 秘钥词，Acme Corp\n internal key ' },
  redact_allow: { type: 'textarea', value: '   ' },
};
const ctx = { Set, Array, Object, Number, String, $: () => ({ elements }) };
vm.createContext(ctx);
vm.runInContext(src.slice(start, end) + '\nthis.collectConfig=collectConfig;', ctx);
const out = ctx.collectConfig();
assert.strictEqual(out.pool.credit_floor_soft, 300);
assert.strictEqual(out.features.redact_enabled, true);
assert.strictEqual(JSON.stringify(out.features.redact_words), JSON.stringify(['Acme Corp', '秘钥词', 'internal key']));
assert.strictEqual(JSON.stringify(out.features.redact_allow), '[]');
process.stdout.write('ok');
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}

func TestGroup3AccountsUIEnhancements(t *testing.T) {
	got := runPanelNode(t, "g3-acc.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');
const els = {
  accBody: { innerHTML: '', addEventListener() {} },
  accSelAll: { checked: false, indeterminate: false, disabled: false },
  accSelBar: { hidden: true },
  accSelCount: { textContent: '' },
};
const inert = new Proxy(function () {}, {
  get(t, k) { if (k === Symbol.toPrimitive) return () => ''; return inert; },
  set() { return true; },
  apply() { return inert; },
  construct() { return inert; },
  has() { return true; },
});
const sandbox = new Proxy({
  location: { hash: '#accounts' },
  history: { replaceState() {} },
  localStorage: { getItem: () => null, setItem() {} },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  document: {
    querySelectorAll: () => [],
    querySelector: () => inert,
    getElementById: id => (els[id] || inert),
    addEventListener() {}, documentElement: inert, head: inert, body: inert, createElement: () => inert, cookie: '',
  },
  fetch: () => new Promise(() => {}),
  addEventListener() {}, removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  setInterval() { return 0; }, clearInterval() {}, setTimeout() { return 0; }, clearTimeout() {},
  console, JSON, Math, Date, Number, String, Boolean, Object, Array, Promise, Map, Set, RegExp, Error, TypeError, isNaN, parseInt, parseFloat, encodeURIComponent, decodeURIComponent, URL, Symbol, Proxy, Reflect,
}, { get(t, k) { return t[k]; }, has() { return true; } });
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(src + '\nthis.__api={inFlightCell,calcCreditsSummary,renderAccounts,syncAccSelBar,planOnlySelected,accSel};', sandbox, { filename: 'app.js' });
const api = sandbox.__api;

// inFlightCell
assert.strictEqual(api.inFlightCell({ in_flight: 2, in_flight_max: 0 }), '<td class="num">2</td>');
const active = api.inFlightCell({ in_flight: 1, in_flight_max: 3 });
assert(active.includes('var(--ok)') && active.includes('/'));
assert(!active.includes('满载'));
const full = api.inFlightCell({ in_flight: 3, in_flight_max: 3 });
assert(full.includes('var(--bad)') && full.includes('满载'));

// calcCreditsSummary skips disabled and clamps negative
const cs = api.calcCreditsSummary([
  { credits: 100, credits_total: 200 },
  { credits: 50, credits_total: -1 },
  { credits: 999, credits_total: 999, disabled: true },
  { credits: -10, credits_total: 100 },
]);
assert.strictEqual(JSON.stringify(cs), JSON.stringify({ remSum: 150, totSum: 300, disabledCount: 1 }));

// renderAccounts renew_dead_kind + empty snapshot guard + colspan=10
api.accSel.add('u1');
api.renderAccounts([
  { uid: 'u1', nickname: 'n1', renew_dead: true, renew_dead_kind: 'invalid_grant', in_flight: 2, in_flight_max: 2 },
  { uid: 'u2', nickname: 'n2', credits: 10, credits_total: 10 },
]);
assert(els.accBody.innerHTML.includes('不可续期 · invalid_grant'));
assert(els.accBody.innerHTML.includes('data-sel="u1" checked'));
assert.strictEqual(els.accSelAll.indeterminate, true);
assert.strictEqual(els.accSelAll.checked, false);
assert.strictEqual(els.accSelBar.hidden, false);
assert.strictEqual(els.accSelCount.textContent, '已选 1 个');

// empty snapshot does NOT clear accSel
api.renderAccounts([]);
assert(els.accBody.innerHTML.includes('colspan="10"'));
assert.strictEqual(api.accSel.has('u1'), true);

// planOnlySelected blocks when remaining healthy usable would drop to 0 (disabled, paused, or cooling)
const all = [
  { uid: 'a', disabled: false, paused: false, cooling: false },
  { uid: 'b', disabled: false, paused: true, cooling: false },
  { uid: 'c', disabled: true, paused: false, cooling: false },
  { uid: 'd', disabled: false, paused: false, cooling: true },
];
assert.strictEqual(api.planOnlySelected(all, new Set(['b', 'c'])).blocked, true);
assert.strictEqual(api.planOnlySelected(all, new Set(['d'])).blocked, true);
const okPlan = api.planOnlySelected(
  [{ uid: 'a', disabled: false, paused: false, cooling: false }, { uid: 'b', disabled: false, paused: false, cooling: false }],
  new Set(['a'])
);
assert.strictEqual(okPlan.blocked, false);
assert.strictEqual(JSON.stringify(okPlan.toPause), JSON.stringify(['b']));
process.stdout.write('ok');
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}

func TestGroup3TokenUnitToggle(t *testing.T) {
	got := runPanelNode(t, "g3-unit.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');
const fmtCountStart = src.indexOf('function formatTokenCount(');
const fmtCountEnd = src.indexOf('function syncTokenUnitBtn(');
const fmtTokStart = src.indexOf('function fmtTok(');
const fmtTokEnd = src.indexOf('function fmtMs(');
const snippet = src.slice(fmtCountStart, fmtCountEnd) + src.slice(fmtTokStart, fmtTokEnd);

// 无 tokenUnitStyle 时安全回落英文单位（兼容切片测试）
const ctxNoVar = { Number, String, Math, isFinite };
vm.createContext(ctxNoVar);
vm.runInContext(snippet + '\nthis.f1=formatTokenCount; this.f2=fmtTok;', ctxNoVar);
assert.strictEqual(ctxNoVar.f1(12500), '12.5k');
assert.strictEqual(ctxNoVar.f2(1500000), '1.50M');

// 中文单位模式：万 / 亿 / 万亿 / 亿亿
const ctxZh = { tokenUnitStyle: 'chinese', Number, String, Math, isFinite };
vm.createContext(ctxZh);
vm.runInContext(snippet + '\nthis.f1=formatTokenCount; this.f2=fmtTok;', ctxZh);
assert.strictEqual(ctxZh.f1(9999), '9999');
assert.strictEqual(ctxZh.f1(12345), '1.2万');
assert.strictEqual(ctxZh.f1(99999999), '1亿');
assert.strictEqual(ctxZh.f1(1.5e12), '1.5万亿');
assert.strictEqual(ctxZh.f1(2e16), '2亿亿');
assert.strictEqual(ctxZh.f2(12345), '1.2万');
assert.strictEqual(ctxZh.f2(123456789), '1.23亿');
assert.strictEqual(ctxZh.f2(2e12), '2万亿');
assert.strictEqual(ctxZh.f2(3e16), '3亿亿');
process.stdout.write('ok');
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}

func TestGroup3UsageCharts(t *testing.T) {
	got := runPanelNode(t, "g3-charts.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');
const escStart = src.indexOf('function esc(');
const escEnd = src.indexOf('function ago(');
const fmtStart = src.indexOf('function fmtTok(');
const fmtEnd = src.indexOf('function usStat(');
const mixStart = src.indexOf('function usMixBar(');
const mixEnd = src.indexOf('function usPct(');
const chartStart = src.indexOf('function parsePointTime');
const chartEnd = src.indexOf('function fmtTokTip');
const sinks = {};
const mk = id => (sinks[id] = { innerHTML: '', textContent: '' });
const ctx = {
  Date, Number, String, Math, RegExp, isNaN, Set, Array, Object, Infinity, isFinite,
  $: id => (sinks[id] || mk(id)),
};
vm.createContext(ctx);
vm.runInContext(
  src.slice(escStart, escEnd) + src.slice(fmtStart, fmtEnd) + src.slice(mixStart, mixEnd) + src.slice(chartStart, chartEnd) +
  '\nthis.renderUsageChart=renderUsageChart; this.smoothPath=smoothPath; this.renderUsageSpeedChart=renderUsageSpeedChart; this.usMixBar=usMixBar;',
  ctx
);

// 中文括注 + 缓存命中率曲线（50%~100% 截断轴、低于 50% 钳底边、缺失点断线）
const mix = ctx.usMixBar(80, 20, 100);
assert(mix.includes('prompt（输入）') && mix.includes('completion（输出）'));

const series = [
  { t: '2026-10-01T08', scope: 'hour', prompt_tokens: 100, completion_tokens: 20, total_tokens: 120, requests: 1, cache_hit_tokens: 30, cache_miss_tokens: 70, avg_tokens_per_second: 12.5 },
  { t: '2026-10-01T09', scope: 'hour', prompt_tokens: 200, completion_tokens: 30, total_tokens: 230, requests: 2, cache_hit_tokens: 80, cache_miss_tokens: 20, avg_tokens_per_second: 0 },
  { t: '2026-10-01T10', scope: 'hour', prompt_tokens: 300, completion_tokens: 50, total_tokens: 350, requests: 3, cache_hit_tokens: 0, cache_miss_tokens: 0, avg_tokens_per_second: 25 },
  { t: '2026-10-01T11', scope: 'hour', prompt_tokens: 400, completion_tokens: 60, total_tokens: 460, requests: 4, cache_hit_tokens: 95, cache_miss_tokens: 5, avg_tokens_per_second: 30 },
  { t: '2026-10-01T12', scope: 'hour', prompt_tokens: 500, completion_tokens: 70, total_tokens: 570, requests: 5, cache_hit_rate: 0, avg_tokens_per_second: 35 },
];
ctx.renderUsageChart(series);
const svg = sinks.usChart.innerHTML;
assert(svg.includes('prompt（输入）') && svg.includes('completion（输出）'));
assert(svg.includes('>50%</text>') && svg.includes('>75%</text>') && svg.includes('>100%</text>'));
assert(svg.includes('class="cache-dot"') && svg.includes('r="1.4"'));
assert(svg.includes('class="cache-line"'));
// 4 个有效缓存点（第 3 点缺样本断线，第 5 点显式 cache_hit_rate:0 正常绘制并钳底边）
assert.strictEqual((svg.match(/class="cache-dot"/g) || []).length, 4);
assert.strictEqual((svg.match(/cy="170\.0"/g) || []).length, 2);
assert(svg.includes('缓存命中 0.0%'));

// smoothPath 单调保形 + 无 NaN
assert.strictEqual(ctx.smoothPath([{ x: 0, y: 10 }]), '');
assert.strictEqual(ctx.smoothPath([{ x: 0, y: 10 }, { x: 10, y: 20 }]), 'M0.0,10.0L10.0,20.0');
const sp = ctx.smoothPath([{ x: 0, y: 100 }, { x: 50, y: 20 }, { x: 100, y: 20 }, { x: 150, y: 80 }]);
assert(sp.startsWith('M') && sp.includes('C') && !sp.includes('NaN'));

// renderUsageSpeedChart：<=0 断线（前 1 点孤立 + 后 3 点成一段平滑路径）、均值虚线、峰值标注
ctx.renderUsageSpeedChart(series);
const spd = sinks.usSpeedChart.innerHTML;
assert((spd.match(/class="spd-dot"/g) || []).length === 4);
assert((spd.match(/class="spd-line"/g) || []).length === 1);
assert(spd.includes('class="avg"') && spd.includes('均值'));
assert(spd.includes('class="tk-peak"') && spd.includes('峰值'));
assert(sinks.usSpeedNote.textContent.includes('4 个样本点'));

// 无样本空态
ctx.renderUsageSpeedChart([{ t: '2026-10-01T08', scope: 'hour', avg_tokens_per_second: 0 }]);
assert(sinks.usSpeedChart.innerHTML.includes('us-empty'));
process.stdout.write('ok');
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}

func TestGroup3ExpiryThreeTiers(t *testing.T) {
	got := runPanelNode(t, "g3-exp.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');
const start = src.indexOf('function expBatches');
const end = src.indexOf('async function loadExpiry');
const sinks = {};
const mk = id => (sinks[id] = { innerHTML: '', textContent: '', hidden: true });
const ctx = {
  esc: s => String(s == null ? '' : s),
  fmtTok: v => String(v == null ? 0 : v),
  $: id => (sinks[id] || mk(id)),
  Date, Math, Number, String, Map, Array, Object, isNaN,
  lastPackages: null, lastPackagesAt: 0,
};
vm.createContext(ctx);
vm.runInContext(src.slice(start, end) + '\nthis.renderExpiry=renderExpiry; this.renderExpirySnapshot=renderExpirySnapshot;', ctx);

const iso = n => {
  const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + n);
  const p = x => String(x).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
};
const snap = {
  accounts: [
    { uid: 'd1', nickname: '禁用号', disabled: true, credits_expiry_buckets: [{ date: iso(1), remain: 900 }] },
    { uid: 'p1', nickname: '暂停号', paused: true, credits_expiry_buckets: [{ date: iso(2), remain: 400 }] },
    { uid: 'a1', nickname: '可用号', credits_expiry_buckets: [{ date: iso(5), remain: 500 }] },
  ],
};
ctx.renderExpirySnapshot(snap);
const html = sinks.expList.innerHTML;
const names = [...html.matchAll(/<span class="exp-nm">([^<]*)<\/span>/g)].map(m => m[1]);
assert.deepStrictEqual(names, ['可用号', '暂停号', '禁用号']);
assert(html.includes('已暂停 · 暂不消耗'));
assert(html.includes('已禁用 · 不计入合计'));
assert(html.includes('到期前日均需耗 <b>—</b>'));
assert(sinks.expNote.textContent.includes('2 个账号（不含 1 个已禁用）'));
// 暂停号照常计入合计（400），禁用号（900）不计入合计
assert(html.includes('已暂停账号（1 · 照常计入合计） · 7 天内合计 400'));
assert(!html.includes('900</b> 积分 · 到期前日均需耗 ≥'));

// 旧 state 兜底（无 buckets）同样三档分流，且已过期批次（days < 0）显示无近期到期批次而非今天到期
const dayIso = n => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + n); return d.toISOString(); };
ctx.renderExpirySnapshot({
  accounts: [
    { uid: 'd1', nickname: '禁用旧', disabled: true, credits_earliest_expiry: dayIso(1), credits_earliest_remaining: 800 },
    { uid: 'p1', nickname: '暂停旧', paused: true, credits_earliest_expiry: dayIso(2), credits_earliest_remaining: 300 },
    { uid: 'a1', nickname: '可用旧', credits_earliest_expiry: dayIso(3), credits_earliest_remaining: 600 },
    { uid: 'a0', nickname: '已过期旧', credits_earliest_expiry: dayIso(-2), credits_earliest_remaining: 150 },
  ],
});
const legHtml = sinks.expList.innerHTML;
const legNames = [...legHtml.matchAll(/<span class="exp-nm">([^<]*)<\/span>/g)].map(m => m[1]);
assert.deepStrictEqual(legNames, ['可用旧', '已过期旧', '暂停旧', '禁用旧']);
assert(!legHtml.includes('今天到期'));
assert(legHtml.includes('无近期到期批次'));
assert(legHtml.includes('已暂停 · 暂不消耗') && legHtml.includes('已禁用 · 不计入合计'));
assert(legHtml.includes('到期前日均需耗 <b>—</b>'));
assert(sinks.expNote.textContent.includes('3 个账号（不含 1 个已禁用）'));
process.stdout.write('ok');
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}

func TestGroup3BatchLockAndOverviewOrderAndLiveMerge(t *testing.T) {
	got := runPanelNode(t, "g3-review.cjs", `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[2], 'utf8');

const barBtns = [{ disabled: false }, { disabled: false }];
const els = {
  accBody: { innerHTML: '', addEventListener() {} },
  accSelAll: { checked: false, indeterminate: false, disabled: false },
  accSelBar: { hidden: true, querySelectorAll: () => barBtns },
  accSelCount: { textContent: '' },
  sTotal: {}, sHealthy: {}, sCooling: {}, sDisabled: {}, sPaused: {},
  sCredits: { title: '', textContent: '', closest: () => ({ querySelector: () => ({ textContent: '' }) }) },
  sSticky: {}, navSub: {}, navVer: {}, navRedis: {}, navState: {}, navPulse: {}, accNote: {}, subMeta: {},
  expBox: { hidden: true }, expList: { innerHTML: '' }, expNote: { textContent: '' },
};
const toasts = [];
let apiImpl = () => Promise.resolve({});
const inert = new Proxy(function () {}, {
  get(t, k) { if (k === Symbol.toPrimitive) return () => ''; return inert; },
  set() { return true; },
  apply() { return inert; },
  construct() { return inert; },
  has() { return true; },
});
const sandbox = new Proxy({
  location: { hash: '#accounts' },
  history: { replaceState() {} },
  localStorage: { getItem: () => null, setItem() {} },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  document: {
    querySelectorAll: () => [],
    querySelector: () => inert,
    getElementById: id => (els[id] || inert),
    addEventListener() {}, documentElement: inert, head: inert, body: inert,
    createElement: () => ({ className: '', textContent: '', remove() {} }), cookie: '',
  },
  fetch: () => new Promise(() => {}),
  addEventListener() {}, removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  setInterval() { return 0; }, clearInterval() {}, setTimeout() { return 0; }, clearTimeout() {},
  console, JSON, Math, Date, Number, String, Boolean, Object, Array, Promise, Map, Set, RegExp, Error, TypeError, isNaN, parseInt, parseFloat, encodeURIComponent, decodeURIComponent, URL, Symbol, Proxy, Reflect,
}, { get(t, k) { return t[k]; }, has() { return true; } });
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(src +
  '\nthis.__setApi=fn=>{api=fn};' +
  '\nthis.__setToast=fn=>{toast=fn};' +
  '\nthis.__state=()=>({overviewData,lastPackages,lastPackagesAt});' +
  '\nthis.__setPk=(p,at)=>{lastPackages=p;lastPackagesAt=at;};' +
  '\nthis.__api={batchTogglePause,loadOverview,renderExpiry,accSel};',
  sandbox, { filename: 'app.js' });

sandbox.__setToast((m, c) => toasts.push({ m, c }));
const { batchTogglePause, loadOverview, renderExpiry, accSel } = sandbox.__api;

(async () => {
  // 1. batchTogglePause 重入锁 + 禁用按钮 + finally 释放并刷新 overview
  let releasePause;
  const calls = [];
  sandbox.__setApi((path) => {
    calls.push(path);
    if (path.endsWith('/pause')) {
      return new Promise(res => { releasePause = () => res({ ok: true }); });
    }
    return Promise.resolve({ accounts: [{ uid: 'a' }], total: 1, healthy: 1, cooling: 0, disabled: 0, paused: 0, uptime_sec: 10 });
  });
  const p1 = batchTogglePause(['a'], 'pause');
  const p2 = batchTogglePause(['b'], 'pause'); // 并发重入应被拦截
  assert(barBtns.every(b => b.disabled === true), 'buttons should be disabled while busy');
  assert.strictEqual(JSON.stringify(calls), JSON.stringify(['accounts/a/pause']));
  releasePause();
  await Promise.all([p1, p2]);
  assert(barBtns.every(b => b.disabled === false), 'buttons should re-enable after finish');
  assert.strictEqual(calls.filter(c => c === 'overview').length, 1, 'should refresh overview in finally');

  // 2. loadOverview 乱序防覆盖 accSel & 丢弃旧错误
  let resSlow, rejSlow;
  let reqIdx = 0;
  sandbox.__setApi(() => {
    reqIdx++;
    if (reqIdx === 1) return new Promise((res, rej) => { resSlow = res; rejSlow = rej; });
    return Promise.resolve({ accounts: [{ uid: 'u1' }, { uid: 'u2' }], total: 2, healthy: 2, cooling: 0, disabled: 0, paused: 0, uptime_sec: 10 });
  });
  const slowReq = loadOverview(false);
  await loadOverview(false);
  accSel.add('u2');
  resSlow({ accounts: [{ uid: 'u1' }], total: 1, healthy: 1, cooling: 0, disabled: 0, paused: 0, uptime_sec: 5 });
  await slowReq;
  assert.strictEqual(accSel.has('u2'), true, 'stale overview must not drop u2 from accSel');
  assert.strictEqual(sandbox.__state().overviewData.accounts.length, 2);

  // 迟到失败请求不弹 toast
  const toastBefore = toasts.length;
  let rejOld;
  reqIdx = 0;
  sandbox.__setApi(() => {
    reqIdx++;
    if (reqIdx === 1) return new Promise((_, rej) => { rejOld = rej; });
    return Promise.resolve({ accounts: [{ uid: 'u1' }, { uid: 'u2' }], total: 2, healthy: 2, cooling: 0, disabled: 0, paused: 0, uptime_sec: 10 });
  });
  const oldErrReq = loadOverview(false);
  await loadOverview(false);
  rejOld(new Error('stale boom'));
  await oldErrReq;
  assert.strictEqual(toasts.length, toastBefore, 'stale overview error must not toast');

  // 3. renderExpiry 合并 overviewData 三档 + loadOverview 感知禁用/暂停变更时即时刷新新鲜实时缓存
  const iso = n => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + n); const p = x => String(x).padStart(2, '0'); return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()); };
  const livePk = {
    accounts: [
      { uid: 'u1', nickname: '号一', paused: false, packages: [{ end_time: iso(2) + ' 00:00:00', remain: 500 }] },
      { uid: 'u2', nickname: '号二', paused: true, packages: [{ end_time: iso(3) + ' 00:00:00', remain: 300 }] },
    ],
  };
  sandbox.__setPk(livePk, Date.now());
  sandbox.__setApi(() => Promise.resolve({
    accounts: [
      { uid: 'u1', nickname: '号一', paused: false, disabled: false, credits: 500, credits_total: 500 },
      { uid: 'u2', nickname: '号二', paused: true, disabled: false, credits: 300, credits_total: 300 },
      { uid: 'u3', nickname: '禁用号三', paused: false, disabled: true, credits: 900, credits_total: 900,
        credits_expiry_buckets: [{ date: iso(1), remain: 900 }] },
    ],
    total: 3, healthy: 1, cooling: 0, disabled: 1, paused: 1, uptime_sec: 10,
  }));
  await loadOverview(true);
  let h = els.expList.innerHTML;
  assert(h.includes('可用账号（1）') && h.includes('已暂停账号（1 · 照常计入合计）') && h.includes('已禁用账号（1 · 不计入合计）'), h);
  assert(h.includes('禁用号三') && h.includes('到期前日均需耗 <b>—</b>'));
  assert(els.expNote.textContent.includes('2 个账号（不含 1 个已禁用）'), els.expNote.textContent);

  // 实时缓存未过期，但 u1 变为 disabled：loadOverview 必须立即同步刷新到期卡片
  sandbox.__setApi(() => Promise.resolve({
    accounts: [
      { uid: 'u1', nickname: '号一', paused: false, disabled: true, credits: 500, credits_total: 500 },
      { uid: 'u2', nickname: '号二', paused: true, disabled: false, credits: 300, credits_total: 300 },
      { uid: 'u3', nickname: '禁用号三', paused: false, disabled: true, credits: 900, credits_total: 900,
        credits_expiry_buckets: [{ date: iso(1), remain: 900 }] },
    ],
    total: 3, healthy: 0, cooling: 0, disabled: 2, paused: 1, uptime_sec: 15,
  }));
  await loadOverview(true);
  h = els.expList.innerHTML;
  assert(h.includes('已禁用账号（2 · 不计入合计）'), h);
  assert(els.expNote.textContent.includes('1 个账号（不含 2 个已禁用）'), els.expNote.textContent);

  // 直接调 renderExpiry 也能合并最新 overviewData 三档
  renderExpiry(livePk);
  assert(els.expList.innerHTML.includes('已禁用账号（2 · 不计入合计）'));
  process.stdout.write('ok');
})().catch(e => { console.error(e); process.exitCode = 1; });
`, "app.js")
	if got != "ok" {
		t.Fatalf("got %s", got)
	}
}
