package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestGroup1HeadersAndFingerprints(t *testing.T) {
	if codeBuddyCLIUA != "CLI/2.191.3 CodeBuddy/2.191.3" {
		t.Fatalf("codeBuddyCLIUA=%q", codeBuddyCLIUA)
	}
	if sdkClientVer != "7.39.0" {
		t.Fatalf("sdkClientVer=%q want 7.39.0", sdkClientVer)
	}
	if desktopCommitCN != "396a5079cb16c7d9d49ab5d5883f41eebff8c92c" || desktopReleaseDateCN != 1797426483995 {
		t.Fatalf("CN desktop fingerprint mismatch: %s %d", desktopCommitCN, desktopReleaseDateCN)
	}
	if desktopCommitGlobal != "fa32a818e8923b79bf4e17240ef9391f9ed128cb" || desktopReleaseDateIntl != 1797266420316 {
		t.Fatalf("Global desktop fingerprint mismatch: %s %d", desktopCommitGlobal, desktopReleaseDateIntl)
	}

	c := New()
	cn := &auth.Auth{UID: "u1", AccessToken: "at", Domain: "www.codebuddy.cn"}
	gl := &auth.Auth{UID: "u2", AccessToken: "at", Domain: "www.workbuddy.ai"}

	reqCN, _ := http.NewRequest(http.MethodPost, "https://copilot.tencent.com/v2/chat/completions", nil)
	c.ChatHeaders(reqCN, cn, "", ChatMeta{})
	if got := reqCN.Header.Get("X-Agent-Core"); got != "agent-cli" {
		t.Errorf("CN ChatHeaders X-Agent-Core=%q want agent-cli", got)
	}
	reqNil, _ := http.NewRequest(http.MethodPost, "https://copilot.tencent.com/v2/chat/completions", nil)
	c.ChatHeaders(reqNil, nil, "", ChatMeta{})
	if got := reqNil.Header.Get("X-Agent-Core"); got != "agent-cli" {
		t.Errorf("nil auth ChatHeaders X-Agent-Core=%q want agent-cli", got)
	}
	reqGL, _ := http.NewRequest(http.MethodPost, "https://www.workbuddy.ai/v2/chat/completions", nil)
	c.ChatHeaders(reqGL, gl, "", ChatMeta{})
	if got := reqGL.Header.Get("X-Agent-Core"); got != "" {
		t.Errorf("Global ChatHeaders must omit X-Agent-Core, got %q", got)
	}

	reqSearchCN, _ := http.NewRequest(http.MethodPost, "https://copilot.tencent.com/agenttool/v1/search", nil)
	c.SearchHeaders(reqSearchCN, cn, "", ChatMeta{})
	if got := reqSearchCN.Header.Get("X-Agent-Core"); got != "agent-cli" {
		t.Errorf("CN SearchHeaders X-Agent-Core=%q want agent-cli", got)
	}
	reqSearchGL, _ := http.NewRequest(http.MethodPost, "https://www.workbuddy.ai/agenttool/v1/search", nil)
	c.SearchHeaders(reqSearchGL, gl, "", ChatMeta{})
	if got := reqSearchGL.Header.Get("X-Agent-Core"); got != "" {
		t.Errorf("Global SearchHeaders must omit X-Agent-Core, got %q", got)
	}

	wantCheckinCN := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) WorkBuddy/5.13.2 Chrome/138.0.7204.251 Electron/37.10.3 Safari/537.36"
	wantCheckinGL := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5 Chrome/138.0.7204.251 Electron/37.10.3 Safari/537.36"
	for _, tc := range []struct {
		url, lang, ua string
		a             *auth.Auth
	}{
		{"https://www.codebuddy.cn/v2/billing/meter/daily-checkin", "", wantCheckinCN, cn},
		{"https://www.workbuddy.ai/billing/meter/checkin-activity-status", "", wantCheckinGL, gl},
		{"https://www.codebuddy.cn/billing/meter/get-user-resource-summary", "zh", "axios/1.16.1", cn},
		{"https://www.workbuddy.ai/billing/meter/get-user-resource-paid-packages", "en", "axios/1.16.1", gl},
		{"https://www.workbuddy.ai/billing/meter/get-user-resource-free-packages", "en", "axios/1.16.1", gl},
	} {
		req, _ := http.NewRequest(http.MethodPost, tc.url, nil)
		c.BillingHeaders(req, tc.a)
		if got := req.Header.Get("User-Agent"); got != tc.ua {
			t.Errorf("%s UA=%q want %q", tc.url, got, tc.ua)
		}
		if got := req.Header.Get("Accept-Language"); got != tc.lang {
			t.Errorf("%s Accept-Language=%q want %q", tc.url, got, tc.lang)
		}
	}
	cSaaS := &Client{ClientName: "SaaS"}
	reqSaaS, _ := http.NewRequest(http.MethodPost, "https://www.codebuddy.cn/v2/billing/meter/daily-checkin", nil)
	cSaaS.BillingHeaders(reqSaaS, cn)
	if reqSaaS.Header.Get("User-Agent") != "" {
		t.Errorf("SaaS checkin must not set UA, got %q", reqSaaS.Header.Get("User-Agent"))
	}

	var gotV3UA, gotV3XRW string
	cProbe := testClient(func(r *http.Request) (*http.Response, error) {
		gotV3UA = r.Header.Get("User-Agent")
		gotV3XRW = r.Header.Get("X-Requested-With")
		return jsonResp(200, `{"code":0,"data":{"models":[{"id":"m1"}]}}`), nil
	})
	cProbe.GlobalEnabled = true
	if _, err := cProbe.fetchV3ConfigModelMap(gl, cProbe.modelsProbeUA(gl)); err != nil {
		t.Fatal(err)
	}
	if gotV3UA != "workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0" || gotV3XRW != "XMLHttpRequest" {
		t.Errorf("global /v3/config ua=%q xrw=%q", gotV3UA, gotV3XRW)
	}
	if got := cProbe.modelsProbeUA(cn); got != codeBuddyIDEUA {
		t.Errorf("CN /v3/config probe UA must remain IDE UA, got %q", got)
	}
	blk := reorderHeadBlock([]byte("POST /v2/chat/completions HTTP/1.1\r\nX-Client-Version: 5.13.2\r\nX-Agent-Core: agent-cli\r\nX-Agent-Runtime: local-agent\r\n\r\n"))
	if !strings.Contains(string(blk), "X-Agent-Runtime: local-agent\r\nX-Agent-Core: agent-cli\r\nX-Client-Version: 5.13.2") {
		t.Errorf("X-Agent-Core headorder mismatch:\n%s", blk)
	}
}

func TestIsAlreadyCheckinStructuredAndGlobalDailyCheckin(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"local sentinel", errAlreadyCheckedIn, true},
		{"upstream code 1001 alone is not already checked in", &Error{Code: 1001, Msg: "upstream error"}, false},
		{"14001 今日已签到", &Error{Code: 14001, businessMsg: "今日已签到"}, true},
		{"10001 今天已签到。", &Error{Code: 10001, businessMsg: "今天已签到。"}, true},
		{"10001 已签到啦", &Error{Code: 10001, businessMsg: "已签到啦"}, true},
		{"0 already checked in!", &Error{Code: 0, Msg: "Already checked in!"}, true},
		{"10001 已签到失败", &Error{Code: 10001, businessMsg: "已签到失败"}, false},
		{"10001 已签到 失败", &Error{Code: 10001, businessMsg: "已签到 失败"}, false},
		{"10001 企业账号不支持", &Error{Code: 10001, businessMsg: "企业账号不支持该操作"}, false},
		{"other code", &Error{Code: 500, businessMsg: "今日已签到"}, false},
		{"non-upstream error", errors.New("今日已签到"), false},
	}
	for _, tc := range cases {
		if got := IsAlreadyCheckin(tc.err); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}

	cAct := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, `{"code":0,"data":{"today_checked_in":true,"daily_credit":50,"bonus_credit":25}}`), nil
	})
	cAct.GlobalEnabled = true
	gl := &auth.Auth{UID: "g1", AccessToken: "at", Domain: "www.workbuddy.ai"}
	st, err := cAct.GetCheckinActivityStatus(gl)
	if err != nil || !st.Active || st.EffectiveCredit() != 75 {
		t.Fatalf("activity=%+v err=%v", st, err)
	}
	err = cAct.DailyCheckin(gl)
	if !errors.Is(err, errAlreadyCheckedIn) || !IsAlreadyCheckin(err) {
		t.Fatalf("global already-checked-in want errAlreadyCheckedIn, got %#v", err)
	}

	cInactive := testClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "daily-checkin") {
			t.Fatal("must not POST daily-checkin when active=false")
		}
		return jsonResp(200, `{"code":0,"data":{"active":false,"today_checked_in":false}}`), nil
	})
	cInactive.GlobalEnabled = true
	if err := cInactive.DailyCheckin(gl); err == nil || IsAlreadyCheckin(err) {
		t.Fatalf("inactive want non-already error, got %v", err)
	}
}

func TestCreditUnitFilteringAndBonusCode(t *testing.T) {
	if CheckinBonusPackageCodeGlobal != "TCACA_code_053_E7ena9i4Ov" {
		t.Fatalf("bonus code=%q", CheckinBonusPackageCodeGlobal)
	}
	payload := `{"code":0,"data":{"Response":{"Data":{"Accounts":[` +
		`{"PackageName":"credits","CapacityUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":80},` +
		`{"PackageName":"legacy","CapacityUnit":"","CapacitySize":20,"CapacityRemain":20},` +
		`{"PackageName":"points","CapacityUnit":"point","CapacitySize":999,"CapacityRemain":999}` +
		`]}}}}`
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, payload), nil
	})
	cn := &auth.Auth{UID: "u1", AccessToken: "at"}
	packs, sumR, sumS, err := c.CreditPackages(cn)
	if err != nil || len(packs) != 2 || sumR != 100 || sumS != 120 {
		t.Fatalf("CreditPackages len=%d remain=%d size=%d err=%v", len(packs), sumR, sumS, err)
	}
	rm, tot, _, _, _, _, err := c.UserResourceSnapshot(cn, 0)
	if err != nil || rm != 100 || tot != 120 {
		t.Fatalf("UserResourceSnapshot remain=%d total=%d err=%v", rm, tot, err)
	}

	var gotFreeCodes []string
	cGL := testClient(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case billingSummaryPath:
			return jsonResp(200, `{"code":0,"data":{"Packages":[`+
				`{"PackageCode":"`+CheckinBonusPackageCodeGlobal+`","CapacityUnit":"credits","CycleTotalCapacity":50,"CycleRemainCapacity":30},`+
				`{"PackageCode":"pt_pkg","CapacityUnit":"point","CycleTotalCapacity":500,"CycleRemainCapacity":500}`+
				`]}}`), nil
		case billingFreePath:
			var body struct{ PackageCodes []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotFreeCodes = body.PackageCodes
			return jsonResp(200, `{"code":0,"data":{"Accounts":[`+
				`{"PackageCode":"`+CheckinBonusPackageCodeGlobal+`","CapacityUnit":"credits","CapacityRemain":30,"ExpiredTime":"2030-01-01 00:00:00"},`+
				`{"PackageCode":"pt_pkg","CapacityUnit":"point","CapacityRemain":500,"ExpiredTime":"2026-12-20 00:00:00"}`+
				`]}}`), nil
		default:
			return jsonResp(200, `{"code":0,"data":{"Accounts":[]}}`), nil
		}
	})
	cGL.GlobalEnabled = true
	gl := &auth.Auth{UID: "g1", AccessToken: "at", Domain: "www.workbuddy.ai"}
	grm, gtot, _, _, _, _, err := cGL.globalUserResource(gl, 0)
	if err != nil || grm != 30 || gtot != 50 {
		t.Fatalf("globalUserResource remain=%d total=%d err=%v", grm, gtot, err)
	}
	if len(gotFreeCodes) != 1 || gotFreeCodes[0] != CheckinBonusPackageCodeGlobal {
		t.Fatalf("free package codes=%v want [%s]", gotFreeCodes, CheckinBonusPackageCodeGlobal)
	}
}

func TestModelPoolLimit14024AndModelParamInvalid(t *testing.T) {
	body := `{"code":14024,"msg":"model pool quota exceeded"}`
	if !IsModelPoolLimit(body) || !IsModelRateLimit(body) {
		t.Fatalf("14024 should match IsModelPoolLimit and IsModelRateLimit")
	}
	if got := Classify(http.StatusOK, body); got != ErrSoftRate {
		t.Fatalf("Classify(200, 14024)=%v want ErrSoftRate", got)
	}
	if got := Classify(http.StatusBadRequest, `{"code":14024,"msg":"额度不足"}`); got != ErrSoftRate {
		t.Fatalf("Classify(400, 14024)=%v want ErrSoftRate", got)
	}
	if hint := GatewayHint(ErrSoftRate, body, HintContext{}); !strings.Contains(hint, "14024") {
		t.Fatalf("hint=%q want mention 14024", hint)
	}
	if !IsModelParamInvalid(`{"code":11133,"msg":"model_param_invalid"}`) {
		t.Fatal("IsModelParamInvalid should match 11133")
	}
	if IsModelParamInvalid(`{"code":11101,"msg":"bad json"}`) {
		t.Fatal("IsModelParamInvalid false positive")
	}
}

func TestOrphanDSMLStripAndStreamReject(t *testing.T) {
	r := NewMarkupRepair(nil, true)
	o1, _ := r.Feed("</||DS")
	o2, _ := r.Feed("ML|| calls>")
	o3 := r.Flush()
	if o1+o2+o3 != "" || r.Orphan() != 1 || !r.OrphanOnly() {
		t.Fatalf("orphan half-pipe failed: out=%q orphan=%d only=%v", o1+o2+o3, r.Orphan(), r.OrphanOnly())
	}

	raw := upstreamSSEWithContent([]string{"  " + markupInvokeClose, markupClose + "  "}, "stop")
	rec := httptest.NewRecorder()
	err := StreamHint(rec, strings.NewReader(raw), nil, WithMarkupRepair(NewMarkupRepair(nil, true)))
	if !IsOrphanMarkupError(err) {
		t.Fatalf("want IsOrphanMarkupError, got %v", err)
	}
	if strings.Contains(rec.Body.String(), `"finish_reason":"stop"`) {
		t.Fatalf("stop frame must be withheld on orphan-only stream: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"error":`) {
		t.Fatalf("expected error SSE frame: %s", rec.Body.String())
	}

	rawOK := upstreamSSEWithContent([]string{"hello " + markupParamClose}, "stop")
	recOK := httptest.NewRecorder()
	if err := StreamHint(recOK, strings.NewReader(rawOK), nil, WithMarkupRepair(NewMarkupRepair(nil, true))); err != nil {
		t.Fatalf("mixed prose+orphan should succeed: %v", err)
	}
	if strings.Contains(recOK.Body.String(), "parameter>") || !strings.Contains(recOK.Body.String(), `"finish_reason":"stop"`) {
		t.Fatalf("unexpected mixed output: %s", recOK.Body.String())
	}

	// 上游已发真实 error 帧 → 不再补发本地 upstream_parse，不返回 errOrphanMarkupStream
	rawErr := strings.Join([]string{
		`data: {"id":"1","model":"m","choices":[{"index":0,"delta":{"content":` + mustJSON(markupClose) + `}}]}`,
		`data: {"error":{"code":6004,"message":"rate limited"}}`,
		`data: [DONE]`,
		``,
	}, "\n\n")
	recErr := httptest.NewRecorder()
	if err := StreamHint(recErr, strings.NewReader(rawErr), nil, WithMarkupRepair(NewMarkupRepair(nil, true))); err != nil {
		t.Fatalf("real upstream error must suppress orphan error, got %v", err)
	}
	if strings.Contains(recErr.Body.String(), "upstream_parse") {
		t.Fatalf("unexpected local upstream_parse frame: %s", recErr.Body.String())
	}

	// finish_reason=length 直接放行，不丢终止帧
	rawLen := upstreamSSEWithContent([]string{markupClose}, "length")
	recLen := httptest.NewRecorder()
	_ = StreamHint(recLen, strings.NewReader(rawLen), nil, WithMarkupRepair(NewMarkupRepair(nil, true)))
	if !strings.Contains(recLen.Body.String(), `"finish_reason":"length"`) {
		t.Fatalf("length finish_reason must pass through: %s", recLen.Body.String())
	}

	// 暂扣 stop 帧时保留同帧 usage，后续出现可见正文时一并放出
	rawUsage := strings.Join([]string{
		`data: {"id":"1","model":"m","choices":[{"index":0,"delta":{"content":` + mustJSON(markupClose) + `},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}`,
		`data: {"id":"1","model":"m","choices":[{"index":0,"delta":{"content":"recovered"}}]}`,
		`data: [DONE]`,
		``,
	}, "\n\n")
	recUsage := httptest.NewRecorder()
	if err := StreamHint(recUsage, strings.NewReader(rawUsage), nil, WithMarkupRepair(NewMarkupRepair(nil, true))); err != nil {
		t.Fatalf("recovered stream error: %v", err)
	}
	if !strings.Contains(recUsage.Body.String(), `"total_tokens":7`) || !strings.Contains(recUsage.Body.String(), `"finish_reason":"stop"`) {
		t.Fatalf("held stop frame lost usage/stop: %s", recUsage.Body.String())
	}

	// 非流式 RepairAggregatedResponse：纯半角闭标签在 Converted()==0 时仍写回清理后的 content
	halfResp := aggregatedResponse("hi </||DSML|| calls>", "stop")
	rep := RepairAggregatedResponse(halfResp, nil, true)
	if rep.Orphan() != 1 || rep.Converted() != 0 {
		t.Fatalf("half-pipe orphan=%d converted=%d", rep.Orphan(), rep.Converted())
	}
	if got := halfResp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"]; got != "hi " {
		t.Fatalf("cleaned content=%q want %q", got, "hi ")
	}
	// 已有 []map[string]any 真实 tool_calls 时不覆盖、不误报 OrphanOnly
	withNative := map[string]any{
		"choices": []any{map[string]any{
			"finish_reason": "stop",
			"message": map[string]any{
				"content":    markupClose,
				"tool_calls": []map[string]any{{"id": "t1", "type": "function"}},
			},
		}},
	}
	repNative := RepairAggregatedResponse(withNative, nil, true)
	if repNative.OrphanOnly() || withNative["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"] != markupClose {
		t.Fatalf("must leave message with native []map[string]any tool_calls untouched: orphanOnly=%v", repNative.OrphanOnly())
	}
}

func TestSchemaPatternNULDropped(t *testing.T) {
	for _, pat := range []string{`\x00`, `\x{0}`, `\x{0000}`, `\u0000`, `\u{00}`, "a\x00b", `\0`, `\00`, `\000`} {
		body := `{"model":"glm-5.2","messages":[],"tools":[{"type":"function","function":{"name":"t","parameters":{"type":"object","properties":{"s":{"type":"string","pattern":` + mustJSON(pat) + `}}}}}]}`
		out := PrepareBodyOpt([]byte(body), false)
		var obj map[string]any
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatal(err)
		}
		prop := obj["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["parameters"].(map[string]any)["properties"].(map[string]any)["s"].(map[string]any)
		if _, has := prop["pattern"]; has {
			t.Errorf("NUL pattern %q should be dropped, got %v", pat, prop["pattern"])
		}
	}
	// 偶数个反斜杠是字面量，保留不改写
	for _, lit := range []string{`\\u0000`, `\\u1234`, `\\0`, `\\000`, `\\x00`} {
		if hasNULPatternEscape(lit) {
			t.Errorf("escaped literal %q should not be flagged as NUL", lit)
		}
		fixed, ok := re2Pattern(lit)
		if !ok || fixed != lit {
			t.Errorf("re2Pattern(%q)=(%q,%v), want (%q,true)", lit, fixed, ok, lit)
		}
	}
}

func TestRefreshHardeningSafetyAndTwoStep(t *testing.T) {
	if !IsSafeRefreshRetry(&preSendRefreshError{err: errors.New("dial tcp timeout")}) {
		t.Fatal("pre-send error should be safe to retry")
	}
	if !IsSafeRefreshRetry(&Error{Kind: ErrSoftRate, Status: http.StatusTooManyRequests}) {
		t.Fatal("refresh 429 ErrSoftRate should be safe to retry")
	}
	for _, err := range []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		&preSendRefreshError{err: context.Canceled},
		&Error{Kind: ErrSessionDead, Status: 401},
		&Error{Kind: ErrServer, Status: 500},
		&Error{Kind: ErrSoftRate, Status: 500},
		&Error{Kind: ErrSoftRate, Status: 503},
		&Error{Kind: ErrChannelRefused, Status: 400},
	} {
		if IsSafeRefreshRetry(err) {
			t.Errorf("error %v must NOT be safe to retry", err)
		}
	}

	cPre := testClient(func(r *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Err: errors.New("dial failed")}
	})
	reqPre, _ := http.NewRequest(http.MethodPost, "https://chat.example/v2/plugin/auth/token/refresh", nil)
	_, errPre := cPre.doJSONAttempt(reqPre, new(int))
	if !IsSafeRefreshRetry(errPre) {
		t.Fatalf("expected pre-send error retryable, got %v", errPre)
	}
	cPost := testClient(func(r *http.Request) (*http.Response, error) {
		if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.WroteRequest != nil {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}
		return nil, context.DeadlineExceeded
	})
	reqPost, _ := http.NewRequest(http.MethodPost, "https://chat.example/v2/plugin/auth/token/refresh", nil)
	_, errPost := cPost.doJSONAttempt(reqPost, new(int))
	if IsSafeRefreshRetry(errPost) {
		t.Fatalf("post-send timeout must NOT be retryable, got %v", errPost)
	}

	// 写包后失败，文件变化不可引发旧对象盲用新 RT。显式重载新凭据后才允许换发。
	dir := t.TempDir()
	fpUnc := filepath.Join(dir, "workbuddy-unc.json")
	au := &auth.Auth{UID: "u-unc", AccessToken: "at0", RefreshToken: "rt0", ExpiresAt: 1, FilePath: fpUnc}
	if err := au.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	var uncCalls int32
	cUnc := testClient(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/v2/plugin/auth/token/refresh") {
			if atomic.AddInt32(&uncCalls, 1) == 1 {
				if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.WroteRequest != nil {
					tr.WroteRequest(httptrace.WroteRequestInfo{})
				}
				return nil, context.DeadlineExceeded
			}
			return jsonResp(200, `{"code":0,"data":{"accessToken":"at2","refreshToken":"rt2","expiresIn":3600}}`), nil
		}
		return jsonResp(200, `{"code":0,"data":{"uid":"u-unc","nickname":"n"}}`), nil
	})
	if err := cUnc.RefreshToken(au); err == nil {
		t.Fatal("expected post-send timeout error")
	}
	if err := cUnc.RefreshToken(au); err == nil || atomic.LoadInt32(&uncCalls) != 1 {
		t.Fatalf("must pause replay of uncertain old RT: err=%v calls=%d", err, atomic.LoadInt32(&uncCalls))
	}
	// 模拟另一进程已更新磁盘 RT
	if err := os.WriteFile(fpUnc, []byte(`{"auth":{"accessToken":"at-disk","refreshToken":"rt-disk","expiresAt":1999999999,"domain":"copilot.tencent.com","realm":"cn"},"account":{"uid":"u-unc"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cUnc.RefreshToken(au); err == nil || atomic.LoadInt32(&uncCalls) != 1 {
		t.Fatal("stale source must not exchange either token")
	}
	loaded, err := auth.LoadDir(dir)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("reload after rotation: %v", err)
	}
	if err := cUnc.RefreshToken(loaded[0]); err != nil || loaded[0].RefreshToken != "rt2" || atomic.LoadInt32(&uncCalls) != 2 {
		t.Fatalf("new login should release pause: err=%v calls=%d", err, atomic.LoadInt32(&uncCalls))
	}

	// 同 UID 两个不同对象并发单飞：等待方同步新 token；HasSavedRefresh 按 FilePath 区分
	dir = t.TempDir()
	fp1 := filepath.Join(dir, "a1.json")
	fp2 := filepath.Join(dir, "a2.json")
	a1 := &auth.Auth{UID: "u-rt", AccessToken: "at0", RefreshToken: "rt0", ExpiresAt: 1, FilePath: fp1}
	a2 := &auth.Auth{UID: "u-rt", AccessToken: "at0", RefreshToken: "rt0", ExpiresAt: 1, FilePath: fp2}
	if err := a1.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	var refreshCalls, profileCalls int32
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/v2/plugin/auth/token/refresh") {
			atomic.AddInt32(&refreshCalls, 1)
			time.Sleep(30 * time.Millisecond)
			return jsonResp(200, `{"code":0,"data":{"accessToken":"at1","refreshToken":"rt1","expiresIn":3600}}`), nil
		}
		atomic.AddInt32(&profileCalls, 1)
		return &http.Response{StatusCode: 500, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"code":500,"msg":"boom"}`))}, nil
	})
	var wg sync.WaitGroup
	for _, target := range []*auth.Auth{a1, a2, a1, a2} {
		wg.Add(1)
		go func(a *auth.Auth) {
			defer wg.Done()
			if _, err := c.RefreshTokenIfNeeded(a, 5*time.Minute); err != nil {
				t.Errorf("RefreshTokenIfNeeded: %v", err)
			}
		}(target)
	}
	wg.Wait()
	if atomic.LoadInt32(&refreshCalls) != 1 {
		t.Fatalf("refreshCalls=%d want 1", refreshCalls)
	}
	if atomic.LoadInt32(&profileCalls) != 2 {
		t.Fatalf("profileCalls=%d want 2 (1 + 1 transient retry)", profileCalls)
	}
	if a1.RefreshToken != "rt1" || a2.RefreshToken != "rt1" || a2.AccessToken != "at1" {
		t.Fatalf("follower auth did not receive rotated tokens: a1=%q a2=%q/%q", a1.RefreshToken, a2.AccessToken, a2.RefreshToken)
	}
	if c.HasSavedRefresh(a1) == c.HasSavedRefresh(a2) {
		t.Fatalf("HasSavedRefresh must be scoped by FilePath (only leader saved): a1=%v a2=%v", c.HasSavedRefresh(a1), c.HasSavedRefresh(a2))
	}
	if refreshed, err := c.RefreshTokenIfNeeded(a1, 5*time.Minute); err != nil || refreshed {
		t.Fatalf("second RefreshTokenIfNeeded want (false,nil), got (%v,%v)", refreshed, err)
	}

	staleDisk := `{"auth":{"accessToken":"at-old","refreshToken":"rt-old","expiresAt":100,"domain":"copilot.tencent.com","realm":"cn"},"account":{"uid":"u-rt"}}`
	if err := os.WriteFile(fp1, []byte(staleDisk), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a1.CheckRefreshSource(); err == nil {
		t.Fatal("must not adopt older ExpiresAt from disk")
	}
	if a1.RefreshToken != "rt1" {
		t.Fatalf("RT regressed to %q", a1.RefreshToken)
	}
}
