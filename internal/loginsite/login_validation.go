package loginsite

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTokenLifetimeSeconds is exclusive, matching the refresh protocol.
const MaxTokenLifetimeSeconds = 10 * 365 * 24 * 60 * 60

// ProtocolObject requires a complete, unambiguous protocol envelope.
// Keys in the returned object are folded to lower case.
func ProtocolObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	return protocolFields(raw, false)
}

// encoding/json otherwise accepts duplicate keys and case-insensitive aliases
// with last-value-wins semantics. Inspect only protocol objects, not metadata.
func loginObject(raw []byte) (map[string]json.RawMessage, bool) {
	return protocolFields(raw, true)
}

func protocolFields(raw []byte, login bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if !ok || err != nil {
			return nil, false
		}
		key = strings.ToLower(key)
		// Aliases ignored by Go's JSON tags cannot be treated as "no token yet".
		switch key {
		case "access_token", "refresh_token", "expires_in", "auth_url", "retryafter", "retrypolicy":
			if login {
				return nil, false
			}
		}
		if _, seen := fields[key]; seen {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		fields[key] = value
	}
	return fields, true
}

func invalidLoginResult(path string, status int, raw []byte, err error) bool {
	if path != "/v2/plugin/auth/token" && path != "/v2/plugin/login/account" && path != "/v2/plugin/auth/state" {
		return false
	}
	// Plain non-2xx refusals can carry a legitimate wait without a JSON body.
	if !json.Valid(raw) || !utf8.Valid(raw) {
		return status < 300
	}
	root, ok := loginObject(raw)
	if !ok {
		return status < 300
	}
	var data map[string]json.RawMessage
	if v := root["data"]; len(v) > 0 && string(v) != "null" {
		data, ok = loginObject(v)
		if !ok {
			return status < 300
		}
	}
	for _, fields := range []map[string]json.RawMessage{root, data} {
		for _, key := range []string{"success", "ok"} {
			if v := fields[key]; v != nil && string(v) != "true" {
				return true
			}
		}
		if v := fields["code"]; v != nil && string(v) == "null" {
			return true
		}
		if v := fields["retry_policy"]; len(v) > 0 && string(v) != "null" {
			if _, ok := loginObject(v); !ok {
				return true
			}
		}
	}
	if status < 300 && root["code"] == nil && root["data"] == nil && root["error"] == nil {
		return true
	}
	if v := data["code"]; v != nil && scalar(v) != "0" {
		return true
	}
	// Never put a possibly consumed state back into the polling loop, even if
	// a wait or a pending code accompanies the response.
	pending := scalar(root["error"]) == "authorization_pending" || scalar(data["error"]) == "authorization_pending"
	for _, key := range []string{"accesstoken", "refreshtoken", "uid", "authurl"} {
		if root[key] != nil || data[key] != nil && (err != nil || pending) {
			return true
		}
	}
	if path != "/v2/plugin/auth/token" {
		return data["accesstoken"] != nil || data["refreshtoken"] != nil
	}
	if data["authurl"] != nil || data["uid"] != nil || data["state"] != nil {
		return true
	}
	if data["accesstoken"] == nil && data["refreshtoken"] == nil && data["expiresin"] != nil {
		return true
	}
	for _, key := range []string{"accesstoken", "refreshtoken"} {
		if value := data[key]; value != nil {
			var token string
			if string(value) == "null" || json.Unmarshal(value, &token) != nil || strings.TrimSpace(token) != token || strings.IndexFunc(token, unicode.IsControl) >= 0 {
				return true
			}
		}
	}
	if value := data["expiresin"]; value != nil {
		seconds, e := strconv.ParseInt(string(value), 10, 64)
		if e != nil || seconds < 0 || seconds >= MaxTokenLifetimeSeconds {
			return true
		}
	}
	return false
}

func validateLoginResponse(path string, status int, raw []byte, data json.RawMessage, err error) (json.RawMessage, int, error) {
	if invalidLoginResult(path, status, raw, err) {
		if failure, ok := err.(*ResponseError); ok {
			failure.Fatal = true
			return nil, status, failure
		}
		return nil, status, &ResponseError{Code: status, Fatal: true}
	}
	return data, status, err
}
