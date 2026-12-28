package loginsite

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidRefreshFields rejects ambiguous response fields before decoding any
// evidence or credentials. A missing optional RT differs from an explicit
// null, empty, malformed or duplicated RT.
func ValidRefreshFields(raw []byte, failed bool) bool {
	if !json.Valid(raw) || !utf8.Valid(raw) {
		return false
	}
	root, ok := ProtocolObject(raw)
	if !ok || root["accesstoken"] != nil || root["refreshtoken"] != nil || string(root["code"]) == "null" {
		return false
	}
	var data map[string]json.RawMessage
	if v := root["data"]; len(v) > 0 && v[0] == '{' {
		data, ok = ProtocolObject(v)
		if !ok {
			return false
		}
		for _, name := range []string{"accesstoken", "refreshtoken"} {
			if field := data[name]; field != nil {
				var token string
				if json.Unmarshal(field, &token) != nil || token == "" || token != strings.TrimSpace(token) || strings.IndexFunc(token, unicode.IsControl) >= 0 {
					return false
				}
			}
		}
		if v := data["code"]; v != nil && scalar(v) != "0" && (data["accesstoken"] != nil || data["refreshtoken"] != nil) {
			return false
		}
	}
	for _, fields := range []map[string]json.RawMessage{root, data} {
		if fields["access_token"] != nil || fields["refresh_token"] != nil || fields["expires_in"] != nil ||
			failed && (fields["accesstoken"] != nil || fields["refreshtoken"] != nil) {
			return false
		}
		if v := fields["success"]; v != nil && string(v) != "true" && (data["accesstoken"] != nil || data["refreshtoken"] != nil) {
			return false
		}
		if v := fields["error"]; len(v) > 0 && v[0] == '{' {
			if _, ok := ProtocolObject(v); !ok {
				return false
			}
		}
	}
	return true
}
