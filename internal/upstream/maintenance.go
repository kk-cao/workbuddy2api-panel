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
	if guard, ok := c.Maintenance.(dispatchPolicy); ok {
		return guard.BeforeSend(a, op)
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

func (c *Client) AllowMaintenance(a *auth.Auth) bool {
	return c.Maintenance == nil || c.Maintenance.AllowMaintenance(a)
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
	if e.restricted || IsAccountRestriction(e.Msg) || e.Code == 11140 && IsAccountRestriction(fmt.Sprintf(`{"code":11140,"msg":%q}`, e.businessMsg)) {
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
		return apiEnvelope{}, false, err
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
	if nested {
		var detail struct {
			Code    json.Number `json:"code"`
			Message string      `json:"message"`
		}
		if json.Unmarshal(wire.Error, &detail) == nil {
			if detail.Code != "" && (wire.Code == "" || wire.Code == "0") {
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
	return env, nested || env.Code != 0, nil
}

func hasErrorField(raw json.RawMessage) bool {
	switch string(raw) {
	case "", "null", "false", "0", `""`, "{}", "[]":
		return false
	}
	return true
}

func (c *Client) maintenanceRequest(a *auth.Auth, req *http.Request) (*http.Response, error) {
	if !c.AllowMaintenance(a) || c.OperationWait(a, maintenanceOperation(req.URL.Path)) > 0 {
		return nil, maintenancePaused()
	}
	return c.httpClientFor(authUID(a)).Do(req)
}

// Inspect the complete error before shortening it for diagnostics. With a
// broken body only trust status and headers, never a partial restriction.
func rpcFailure(resp *http.Response, raw []byte, readErr error, env apiEnvelope) error {
	if readErr != nil {
		raw, env = nil, apiEnvelope{}
	}
	status := resp.StatusCode
	body := string(raw)
	ue := &Error{Status: status, Code: env.Code, businessMsg: env.Msg, Msg: truncate(body, 200)}
	// OAuth errors can carry only error/error_description. Preserve the
	// complete diagnostic before shortening the body or formatting HTTP 200.
	if strings.HasPrefix(strings.TrimSpace(body), "{") && (env.Msg == "" || bytes.Contains(raw, []byte(`"error_description"`))) {
		if text := refreshEnvelopeText(raw); text != "" {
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
		if status < 400 {
			ue.Msg = fmt.Sprintf("code=%d msg=%s", env.Code, truncate(env.Msg, 160))
			if ue.Kind == ErrNone {
				ue.Kind = ErrClient
			}
		}
	}
	restricted := IsAccountRestriction(body)
	if restricted {
		ue.Kind, ue.NoRetry, ue.restricted = ErrAccountFault, true, true
	}
	return ue
}

func (c *Client) maintenanceError(a *auth.Auth, req *http.Request, resp *http.Response, raw []byte, readErr error, env apiEnvelope) error {
	err := rpcFailure(resp, raw, readErr, env)
	ue := Refusal(err)
	if ue == nil {
		return err
	}
	ue.Operation = maintenanceOperation(req.URL.Path)
	ue.NoRetry = true
	if c.Maintenance != nil {
		c.Maintenance.MaintenanceRefused(a, ue, ue.restricted)
	}
	return ue
}

// Read both billing envelopes and raw model catalogs through the same guard.
// Successful responses often contain quota headers. They are not refusals.
func (c *Client) readMaintenance(a *auth.Auth, req *http.Request, limit int64, envelope bool) ([]byte, error) {
	resp, err := c.maintenanceRequest(a, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(raw)) > limit {
		readErr = errors.New("maintenance response too large")
	}
	env, failed, parseErr := decodeMaintenanceEnvelope(raw)
	if readErr != nil || resp.StatusCode >= 400 || failed || (parseErr != nil && envelope) {
		err := c.maintenanceError(a, req, resp, raw, readErr, env)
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
