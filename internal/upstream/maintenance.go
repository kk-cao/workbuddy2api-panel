package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

// MaintenancePolicy is installed once at startup. Unlike foreground chat,
// maintenance must never select another account or probe a cooldown.
type MaintenancePolicy interface {
	AllowMaintenance(*auth.Auth) bool
	OperationWait(*auth.Auth, string) time.Duration
	MaintenanceRefused(*auth.Auth, *Error, bool)
}

// Implemented by the gateway. Standalone clients may have no account pool.
type dispatchPolicy interface {
	BeforeSend(*auth.Auth, string) *Error
	RevokeRefresh(*auth.Auth, string)
}

func (c *Client) beforeSend(a *auth.Auth, op string) *Error {
	if a != nil && (a.LoginBlocked() || c.wrongRegion(a) || op != OpRefresh && a.CheckDispatchSource() != nil) {
		return credentialChanged()
	}
	if guard, ok := c.Maintenance.(dispatchPolicy); ok {
		return guard.BeforeSend(a, op)
	}
	return nil
}

// Never record a locally stale request as a remote denial or silently
// reissue it using another credential. Public requests have no account.
func (c *Client) checkAccessRequest(a *auth.Auth, req *http.Request) *Error {
	if a == nil {
		return nil
	}
	if c.RefreshInProgress(a) && req.Context().Value(renewalProfileKey{}) != true {
		return credentialChanged()
	}
	if !a.MatchesAccess(req.Header.Get("Authorization"), c.Maintenance != nil) {
		return &Error{Status: http.StatusConflict, Kind: ErrClient, LocalStop: true, NoRetry: true, Msg: "access credential unavailable or changed before dispatch"}
	}
	return nil
}

// Store only stable endpoint families. User-controlled path components never
// become state keys. A v2 alias must not bypass the original endpoint's wait.
const (
	OpCatalog      = "models"
	OpCatalogExtra = "models_extra"
	OpBalance      = "balance"
	OpRefresh      = "refresh"
	OpSearch       = "search"
)

func maintenanceOperation(path string) string {
	switch strings.TrimPrefix(path, "/v2") {
	case "/v3/config":
		return OpCatalog
	case "/enterprises/personal/models", "/console/enterprises/personal/models":
		return OpCatalogExtra
	case billingMeterPath, billingSummaryPath, "/billing/meter/get-enterprise-user-usage":
		return OpBalance
	case billingPaidPath, billingFreePath:
		return "package_details"
	case dailyCheckinPath, checkinActivityPath:
		return "checkin"
	case "/billing/meter/claim-gift":
		return "gift"
	case "/billing/meter/compensation-status", "/billing/meter/claim-compensation":
		return "compensation"
	case "/console/account":
		return "profile"
	case "/report":
		return "activity"
	}
	return "tasks"
}

func (c *Client) OperationWait(a *auth.Auth, op string) time.Duration {
	if c.Maintenance == nil {
		return 0
	}
	return c.Maintenance.OperationWait(a, op)
}

func (c *Client) CanFetchCatalog(a *auth.Auth) bool {
	return a != nil && c.AllowMaintenance(a) && c.OperationWait(a, OpCatalog) == 0
}

func (c *Client) wrongRegion(a *auth.Auth) bool {
	return (!c.GlobalEnabled || !auth.GlobalEnabled()) && (a.RealmStored() == "global" || auth.ResolveRealm("", a.DomainValue()) == "global")
}

func (c *Client) AllowMaintenance(a *auth.Auth) bool {
	return (a == nil || !a.LoginBlocked() && !c.wrongRegion(a)) && (c.Maintenance == nil || c.Maintenance.AllowMaintenance(a))
}

var ErrMaintenancePaused = errors.New("account maintenance paused")

func maintenancePaused() *Error {
	return &Error{Kind: ErrClient, NoRetry: true, Msg: ErrMaintenancePaused.Error(), err: ErrMaintenancePaused}
}

// Keep token exchange transport failures distinct from a complete response.
// A truncated body must not make an uncertain token safe to replay.
type interruptedResponse struct {
	cause  error
	policy *Error
}

func (e *interruptedResponse) Error() string { return e.cause.Error() }
func (e *interruptedResponse) Unwrap() error { return e.cause }

// An HTML gateway page gives no evidence that exchanging a still-valid
// refresh token would help. Never infer a platform action from this page.
func IsGatewayPage401(err error) bool {
	var e *Error
	return errors.As(err, &e) && !e.LocalStop && e.Status == http.StatusUnauthorized &&
		e.Code == 0 && IsAuthRejected(e) && isRefreshHTMLPage(strings.ToLower(e.Msg))
}

// IsAuthRejected reports an upstream authentication failure. Keep it separate
// from MaintenanceStopped: a plain billing 401 allows one on-demand check.
func IsAuthRejected(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e == nil || e.LocalStop || e.restricted || e.Status >= 500 || e.Status == 429 {
		return false
	}
	switch e.Kind {
	case ErrNone, ErrClient, ErrSessionDead, ErrAccountFault:
		// SSE errors can carry a complete error frame without an HTTP
		// failure status. Never infer a code from arbitrary message text.
		code := e.Code
		if code == 0 && (e.Status == 0 || e.Status == http.StatusOK) && strings.HasPrefix(strings.TrimSpace(e.Msg), "{") {
			if env, failed, parseErr := decodeMaintenanceEnvelope([]byte(e.Msg)); parseErr == nil && failed {
				code = env.Code
			}
		}
		switch code {
		case 429, 403, 11140, 11128:
			return false
		}
		return e.Status == http.StatusUnauthorized || e.Kind == ErrSessionDead ||
			code == 12153 || code == 401 && (e.Status == 0 || e.Status == http.StatusOK || e.Status == http.StatusBadRequest)
	}
	return false
}

// StopFollowups ends a chain of optional work after a refusal. A normal
// billing 401 has its own single, bounded validation path in the scheduler.
func StopFollowups(err error) bool {
	if err == nil {
		return false
	}
	var e *Error
	return errors.Is(err, ErrMaintenancePaused) || IsAuthRejected(err) || MaintenanceStopped(err) || Refusal(err) != nil ||
		(errors.As(err, &e) && (e.Kind == ErrAccountFault || e.Kind == ErrSessionDead || e.Status == http.StatusUnauthorized))
}

// MaintenanceStopped also prevents switching paths when a summary, activity
// check or optional detail endpoint explicitly refused the request.
func MaintenanceStopped(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.NoRetry || e.RetryAfter > 0 || e.Status == 403 ||
		e.Status == 429 || e.Code == 403 || e.Code == 429 || e.Kind == ErrSoftRate || e.Kind == ErrWafBlock || e.Kind == ErrContentBlocked || e.Kind == ErrChannelRefused)
}

// Refusal returns a private copy, since refresh callers can share one response.
// An interrupted exchange can carry a wait even when replay is unsafe.
func Refusal(err error) *Error {
	var interrupted *interruptedResponse
	if errors.As(err, &interrupted) {
		err = interrupted.policy
	}
	var ue *Error
	if !errors.As(err, &ue) || errors.Is(err, ErrMaintenancePaused) {
		return nil
	}
	e := *ue
	if e.Status < 500 && (e.restricted || IsAccountRestriction(e.Msg)) {
		e.Kind, e.NoRetry, e.restricted = ErrAccountFault, true, true
	}
	if !MaintenanceStopped(&e) {
		return nil
	}
	return &e
}

func (e *Error) AccountRestricted() bool { return e.restricted }

func (c *Client) ObserveRefreshError(a *auth.Auth, err error) {
	if e := Refusal(err); e != nil && !e.LocalStop && c.Maintenance != nil {
		e.Operation = OpRefresh
		c.Maintenance.MaintenanceRefused(a, e, e.restricted)
	}
}

// Some endpoints return HTTP 200 with a string code or a nested error.
// Inspect only the error envelope, never arbitrary codes in successful data.
func decodeMaintenanceEnvelope(raw []byte) (apiEnvelope, bool, error) {
	var wire struct {
		Code  json.Number     `json:"code"`
		Msg   string          `json:"msg"`
		Data  json.RawMessage `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		// A non-numeric error code can coexist with a real retry deadline.
		// Discard all partial data, but preserve a complete failure envelope.
		var opaque struct {
			Code  json.RawMessage
			Error json.RawMessage
		}
		failed := json.Unmarshal(raw, &opaque) == nil && (hasErrorField(opaque.Code) || hasErrorField(opaque.Error))
		return apiEnvelope{}, failed, err
	}
	env := apiEnvelope{Msg: wire.Msg, Data: wire.Data, hasCode: wire.Code != ""}
	// Only inspect documented error containers, not fields inside arbitrary
	// successful packages, model descriptions, or other nested user data.
	if !hasErrorField(wire.Error) && len(wire.Data) > 0 && wire.Data[0] == '{' &&
		(bytes.Contains(wire.Data, []byte(`"error"`)) || bytes.Contains(wire.Data, []byte(`\u`))) {
		var data struct {
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(wire.Data, &data) == nil {
			wire.Error = data.Error
		}
	}
	nested := hasErrorField(wire.Error)
	env.nestedFailure = nested
	if nested {
		var detail struct {
			Code    json.Number `json:"code"`
			Message string      `json:"message"`
		}
		if json.Unmarshal(wire.Error, &detail) == nil {
			// Prefer explicit authentication errors over generic failures.
			authCode := detail.Code == "401" || detail.Code == "12153" || detail.Code == "403" || detail.Code == "429" || detail.Code == "11140" || detail.Code == "11128"
			protected := wire.Code == "403" || wire.Code == "429" || wire.Code == "11140" || wire.Code == "11128" || wire.Code == "12153"
			// A numeric 429 wrapper may carry the specific model quota in error.code.
			modelLimit := wire.Code == "429" && detail.Code == "6023"
			if wire.Code == "6023" && detail.Code == "429" {
				authCode = false
			}
			if detail.Code != "" && (wire.Code == "" || wire.Code == "0" || authCode && !protected || modelLimit) {
				wire.Code = detail.Code
			}
			if env.Msg == "" {
				env.Msg = detail.Message
			}
		}
	}
	if wire.Code != "" {
		var err error
		env.Code, err = strconv.Atoi(string(wire.Code))
		if err != nil {
			return env, nested, err
		}
	}
	if (env.Code == 12153 || env.Code == 6023) && !uniqueDecisionFields(raw) {
		return apiEnvelope{}, true, errors.New("ambiguous upstream error fields")
	}
	return env, nested || env.Code != 0, nil
}

// A single duplicate code must not let the JSON decoder's last value
// quarantine a region or turn a quota into a retry. Validate only the
// protocol objects read by decodeMaintenanceEnvelope.
func uniqueDecisionFields(raw []byte) bool {
	root, ok := loginsite.ProtocolObject(raw)
	if !ok {
		return false
	}
	detail := root["error"]
	if !hasErrorField(detail) {
		if data := root["data"]; len(data) > 0 && data[0] == '{' {
			nested, ok := loginsite.ProtocolObject(data)
			if !ok {
				return false
			}
			detail = nested["error"]
		}
	}
	if len(detail) > 0 && detail[0] == '{' {
		_, ok = loginsite.ProtocolObject(detail)
	}
	return ok
}

func hasErrorField(raw json.RawMessage) bool {
	switch string(raw) {
	case "", "null", "false", "0", `""`, "{}", "[]":
		return false
	}
	return true
}

// Never allow net/http to forward an account credential to a redirect
// target. A copied client shares only the original transport and cookie jar.
func sendCredential(client *http.Client, req *http.Request) (*http.Response, error) {
	local := *client
	local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return local.Do(req)
}

// Bind background failures to the login that initiated the request. Never
// reconstruct the login or its start time from the state at response time.
type maintenanceAuthGuard func(*Error) bool

func (c *Client) maintenanceGuard(a *auth.Auth, op string) maintenanceAuthGuard {
	if a == nil {
		return nil
	}
	if g, ok := c.Maintenance.(interface {
		MaintenanceAuthGuard(*auth.Auth, string) func(*Error) bool
	}); ok {
		return g.MaintenanceAuthGuard(a, op)
	}
	return nil
}

func (g maintenanceAuthGuard) handle(err error) bool {
	var ue *Error
	if g == nil || !IsAuthRejected(err) || !errors.As(err, &ue) || ue.denialHandled || !g(ue) {
		return false
	}
	ue.denialHandled, ue.NoRetry = true, true
	return true
}

func (c *Client) maintenanceRequest(a *auth.Auth, req *http.Request) (*http.Response, authAttempt, error) {
	if a != nil && a.CheckDispatchSource() != nil {
		return nil, authAttempt{}, credentialChanged()
	}
	if !c.AllowMaintenance(a) || c.OperationWait(a, maintenanceOperation(req.URL.Path)) > 0 {
		return nil, authAttempt{}, maintenancePaused()
	}
	var guard maintenanceAuthGuard
	if a != nil && req.Header.Get("Authorization") != "" {
		guard = c.maintenanceGuard(a, maintenanceOperation(req.URL.Path))
	}
	if stop := c.checkAccessRequest(a, req); stop != nil {
		return nil, authAttempt{}, stop
	}
	attempt := c.beginAttempt()
	attempt.guard = guard
	defer c.endAttempt()
	resp, err := sendCredential(c.httpClientFor(authUID(a)), req)
	return resp, attempt, err
}

// Inspect the complete error before shortening it for diagnostics. With a
// broken body only trust status and headers, never a partial restriction.
// A complete session denial is evidence against the access credential that
// was sent. It says nothing about an account ban or refresh-token revocation.
func (e *Error) UnverifiedSession() bool {
	return e != nil && e.unverifiedSession && !e.LocalStop
}

func (e *Error) SessionDenialHandled() bool { return e != nil && e.denialHandled }

// The bearer that actually left the process is authoritative. A late reply
// to an older credential must stop that request without cooling its replacement.
func (c *Client) guardSessionDenial(a *auth.Auth, req *http.Request, err error) bool {
	failure, ok := err.(*Error)
	if !ok || !failure.UnverifiedSession() || a == nil {
		return false
	}
	guard, ok := c.Maintenance.(interface {
		CheckDeniedSession(*auth.Auth, string, time.Duration) bool
	})
	if !ok || !guard.CheckDeniedSession(a, req.Header.Get("Authorization"), failure.RetryAfter) {
		return false
	}
	failure.denialHandled, failure.NoRetry = true, true
	return true
}

func sessionDenial(raw []byte) bool {
	fields, ok := loginsite.ProtocolObject(raw)
	if !ok {
		return false
	}
	// Do not join evidence from different containers or trust mixed successes.
	switch string(fields["code"]) {
	case "", "401", `"401"`:
	default:
		return false
	}
	// A localized display string can accompany the two protocol fields.
	// Reject conflicting success data, nested errors and duplicate fields.
	if data := fields["data"]; len(data) != 0 && string(data) != "null" {
		display, ok := loginsite.ProtocolObject(data)
		var message string
		if !ok || len(display) != 1 || json.Unmarshal(display["msg"], &message) != nil {
			return false
		}
		switch strings.ToLower(strings.TrimRight(strings.TrimSpace(message), "。.")) {
		case "登录态已失效，请重新登录", "会话已失效，请重新登录", "session expired or invalid":
		default:
			return false
		}
	}
	for _, k := range []string{"accesstoken", "access_token", "refreshtoken", "refresh_token", "revoked", "success", "choices"} {
		if v, ok := fields[k]; ok && string(v) != "null" {
			return false
		}
	}
	var code, description string
	return json.Unmarshal(fields["error"], &code) == nil && code == "invalid_token" &&
		json.Unmarshal(fields["error_description"], &description) == nil &&
		strings.EqualFold(strings.TrimSpace(description), "session expired or invalid")
}

func rpcFailure(resp *http.Response, raw []byte, readErr error, env apiEnvelope) error {
	if readErr != nil {
		raw, env = nil, apiEnvelope{}
	}
	status := resp.StatusCode
	body := string(raw)
	ue := &Error{Status: status, Code: env.Code, businessMsg: env.Msg, Msg: truncate(body, 200), nestedFailure: env.nestedFailure}
	// Preserve complete refresh evidence before shortening the body, while
	// keeping unrelated business messages (e.g. check-in) intact.
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		if text := refreshEnvelopeText(raw); text != "" && (env.Msg == "" || reRevocation.MatchString(text) ||
			text == "revoked=false" || strings.Contains(strings.ToLower(text), "expired") ||
			strings.Contains(text, "过期") || bytes.Contains(raw, []byte(`"error_description"`))) {
			ue.businessMsg = text
		}
	}
	ue.readChatPolicy(resp.Header, raw)
	if readErr != nil {
		if status < 400 && !MaintenanceStopped(ue) {
			return fmt.Errorf("read body: %w", readErr)
		}
		ue.Kind, ue.NoRetry, ue.Msg = ErrClient, true, "incomplete upstream error response"
	} else {
		ue.Kind = Classify(status, body)
		if env.Code == 6023 {
			ue.NoRetry = true
		}
		if status >= 500 && (ue.Kind == ErrSessionDead || ue.Kind == ErrAccountFault || env.Code == 12153 || env.Code == 401 || env.Code == 403 || env.Code == 11140) {
			// A failed gateway is not evidence against this account. Stop
			// before any failover and suppress the contradictory body.
			ue.Kind, ue.NoRetry, ue.Msg, ue.businessMsg = ErrServer, true, "upstream response unconfirmed", ""
			return ue
		}
		if status < 500 && status != http.StatusTooManyRequests && status != http.StatusForbidden {
			switch env.Code {
			case 403, 11158, 11140:
				ue.NoRetry = true
			case 429:
				ue.Kind = ErrSoftRate
			case 401:
				ue.Kind = ErrClient
			}
		}
		if status == http.StatusUnauthorized && ue.Kind != ErrSessionDead && ue.Kind != ErrSoftRate && ue.Kind != ErrChannelRefused {
			ue.Kind = ErrClient
		}
		if status < 400 {
			ue.Msg = fmt.Sprintf("code=%d msg=%s", env.Code, truncate(env.Msg, 160))
			if ue.Kind == ErrNone {
				ue.Kind = ErrClient
			}
		}
	}
	if status >= 300 && status < 400 {
		return &Error{Status: status, Kind: ErrClient, NoRetry: true, Msg: "upstream redirect refused"}
	}
	restricted := status < 500 && IsAccountRestriction(body)
	if restricted {
		ue.Kind, ue.NoRetry, ue.restricted = ErrAccountFault, true, true
	} else if status == http.StatusUnauthorized && ue.Kind == ErrClient && readErr == nil {
		ue.unverifiedSession = sessionDenial(raw)
	}
	return ue
}

func (c *Client) maintenanceError(a *auth.Auth, attempt authAttempt, req *http.Request, resp *http.Response, raw []byte, readErr error, env apiEnvelope) error {
	err := rpcFailure(resp, raw, readErr, env)
	op := maintenanceOperation(req.URL.Path)
	c.recordAuth(a, attempt, op, "http", resp.StatusCode, err)
	if attempt.guard.handle(err) || c.guardSessionDenial(a, req, err) {
		return err
	}
	ue := Refusal(err)
	if ue == nil && IsAuthRejected(err) && op != OpBalance {
		var failure *Error
		if errors.As(err, &failure) {
			failure.NoRetry = true
			ue = Refusal(failure)
		}
	}
	if ue == nil {
		return err
	}
	ue.Operation = op
	ue.NoRetry = true
	if c.Maintenance != nil {
		c.Maintenance.MaintenanceRefused(a, ue, ue.restricted)
	}
	return ue
}

// Read both billing envelopes and raw model catalogs through the same guard.
// Successful responses often contain quota headers. They are not refusals.
func (c *Client) readMaintenance(a *auth.Auth, req *http.Request, limit int64, envelope bool) ([]byte, error) {
	resp, attempt, err := c.maintenanceRequest(a, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(raw)) > limit {
		readErr = errors.New("maintenance response too large")
	}
	env, failed, parseErr := decodeMaintenanceEnvelope(raw)
	if readErr != nil || resp.StatusCode >= 300 || failed || (parseErr != nil && envelope) {
		err := c.maintenanceError(a, attempt, req, resp, raw, readErr, env)
		if !envelope {
			return nil, fmt.Errorf("models status %d: %w", resp.StatusCode, err)
		}
		return nil, err
	}
	if !envelope {
		return raw, nil
	}
	if strings.TrimPrefix(req.URL.Path, "/v2") == dailyCheckinPath && !env.hasCode {
		return nil, &Error{Kind: ErrClient, NoRetry: true, Msg: "check-in result unconfirmed"}
	}
	return env.Data, nil
}

func (c *Client) maintenanceJSON(a *auth.Auth, req *http.Request) (json.RawMessage, error) {
	return c.readMaintenance(a, req, 1<<20, true)
}
