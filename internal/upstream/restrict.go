// restrict.go 上游 11140「账号被风控限制」的判据（连坐暂停与停手防线，见 server/restrict.go）。
package upstream

import (
	"encoding/json"
	"strings"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

// restrictionMarkers 账号风控限制文书专属措辞（避免把模型限流或泛化文案误判为设备级扫荡）。
var restrictionMarkers = []string{
	"账号存在异常行为",
	"unusual activity",
}

// The code and the explanation must come from a single complete error.
// A number in the response metadata or a truncated body is not proof.
func restrictionEvidence(body string, allowIllegal bool) bool {
	if !strings.Contains(body, "11140") && !strings.Contains(body, "11-140") && !strings.Contains(body, "\\u") {
		return false
	}
	root, ok := loginsite.ProtocolObject([]byte(body))
	if !ok {
		return false
	}
	detail, _ := loginsite.ProtocolObject(root["error"])
	data, _ := loginsite.ProtocolObject(root["data"])
	dataError, _ := loginsite.ProtocolObject(data["error"])
	errorData, _ := loginsite.ProtocolObject(detail["data"])
	for _, node := range []map[string]json.RawMessage{root, detail, dataError, errorData} {
		switch string(node["code"]) {
		case "11140", `"11140"`, `"11-140"`:
		default:
			continue
		}
		var parts []string
		for _, key := range []string{"msg", "message", "error_description"} {
			var m string
			if json.Unmarshal(node[key], &m) == nil && m != "" {
				parts = append(parts, m)
			}
		}
		for _, key := range []string{"displaymsg", "displaytips"} {
			var text string
			var localized map[string]string
			if json.Unmarshal(node[key], &text) == nil {
				parts = append(parts, text)
			} else if json.Unmarshal(node[key], &localized) == nil {
				for _, m := range localized {
					parts = append(parts, m)
				}
			}
		}
		lower := strings.ToLower(strings.Join(parts, "\n"))
		limited := false
		for _, marker := range softRateMarkers {
			if strings.Contains(lower, strings.ToLower(marker)) {
				limited = true
				break
			}
		}
		if limited {
			continue
		}
		for _, m := range restrictionMarkers {
			if strings.Contains(lower, m) {
				return true
			}
		}
		if allowIllegal && strings.Contains(lower, "request illegal") {
			return true
		}
	}
	return false
}

func IsRestricted(body string) bool         { return restrictionEvidence(body, false) }
func IsAccountRestriction(body string) bool { return restrictionEvidence(body, true) }
func IsAccountRestricted(body string) bool  { return IsAccountRestriction(body) }
