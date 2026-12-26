package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// MaintenancePolicy is installed once at startup. Unlike foreground chat,
// maintenance must never select another account or probe a cooldown.
type MaintenancePolicy interface {
	AllowMaintenance(*auth.Auth) bool
	MaintenanceRefused(*auth.Auth, *Error, bool)
}

func (c *Client) AllowMaintenance(a *auth.Auth) bool {
	return c.Maintenance == nil || c.Maintenance.AllowMaintenance(a)
}

func maintenancePaused() *Error {
	return &Error{Kind: ErrClient, NoRetry: true, Msg: "account maintenance paused"}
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
		e.Status == 429 || e.Code == 403 || e.Code == 429 || e.Kind == ErrSoftRate || e.Kind == ErrWafBlock)
}

// ObserveMaintenanceError is also used by the scheduler for keepalive. It
// does not modify the sign-in or token exchange protocol.
func (c *Client) ObserveMaintenanceError(a *auth.Auth, err error) {
	var interrupted *interruptedResponse
	if errors.As(err, &interrupted) {
		err = interrupted.policy
	}
	var ue *Error
	if c.Maintenance != nil && errors.As(err, &ue) {
		restricted := IsAccountRestriction(ue.Msg)
		if ue.Code == 11140 && !restricted {
			restricted = IsAccountRestriction(fmt.Sprintf(`{"code":11140,"msg":%q}`, ue.businessMsg))
		}
		if restricted || MaintenanceStopped(ue) {
			c.Maintenance.MaintenanceRefused(a, ue, restricted)
		}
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
	env := apiEnvelope{Msg: wire.Msg, Data: wire.Data}
	nested := len(wire.Error) > 0 && !bytes.Equal(wire.Error, []byte("null")) && !bytes.Equal(wire.Error, []byte("false")) && !bytes.Equal(wire.Error, []byte(`""`))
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

func (c *Client) maintenanceRequest(a *auth.Auth, req *http.Request) (*http.Response, error) {
	if !c.AllowMaintenance(a) {
		return nil, maintenancePaused()
	}
	return c.httpClientFor(authUID(a)).Do(req)
}

// Inspect the complete error before shortening it for diagnostics. With a
// broken body only trust status and headers, never a partial restriction.
func (c *Client) maintenanceError(a *auth.Auth, resp *http.Response, raw []byte, readErr error, env apiEnvelope) error {
	if readErr != nil {
		raw, env = nil, apiEnvelope{}
	}
	status := resp.StatusCode
	body := string(raw)
	ue := &Error{Status: status, Code: env.Code, businessMsg: env.Msg, Msg: truncate(body, 200)}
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
		ue.Kind, ue.NoRetry = ErrAccountFault, true
	}
	if MaintenanceStopped(ue) {
		ue.NoRetry = true
		if c.Maintenance != nil {
			c.Maintenance.MaintenanceRefused(a, ue, restricted)
		}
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
		err := c.maintenanceError(a, resp, raw, readErr, env)
		if !envelope {
			return nil, fmt.Errorf("models status %d: %w", resp.StatusCode, err)
		}
		return nil, err
	}
	if !envelope {
		return raw, nil
	}
	return env.Data, nil
}

func (c *Client) maintenanceJSON(a *auth.Auth, req *http.Request) (json.RawMessage, error) {
	return c.readMaintenance(a, req, 1<<20, true)
}
