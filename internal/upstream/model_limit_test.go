package upstream

import (
	"fmt"
	"testing"
	"time"
)

func TestMergedModelLimitEnvelope(t *testing.T) {
	for _, body := range []string{
		`{"code":"6023"}`,
		`{"error":{"code":6023}}`,
		`{"code":429,"data":{"error":{"code":6023}}}`,
	} {
		if !IsMergedModelLimit(body) || !IsModelRateLimit(body) || Classify(400, body) != ErrSoftRate || FrameError(body).Kind != ErrSoftRate {
			t.Errorf("missed %s", body)
		}
	}
	for _, body := range []string{
		`{"code":60230}`, `{"code":12153,"error":{"code":6023}}`,
		`{"data":{"usage":{"code":6023}}}`, `{"msg":"6023"}`,
		`{"code":6023`, `{"choices":[{"delta":{"content":"6023"}}]}`,
	} {
		if IsMergedModelLimit(body) {
			t.Errorf("false limit %s", body)
		}
	}
}

func TestStructuredRateReset(t *testing.T) {
	ts := time.Now().UTC().Truncate(time.Second).Add(48 * time.Hour)
	for _, body := range []string{
		fmt.Sprintf("将在 %s 重置, reset at %s UTC+8", ts.Add(-time.Hour).In(SoftRateResetLoc()).Format(softRateTimeLayout), ts.In(SoftRateResetLoc()).Format(softRateTimeLayout)),
		fmt.Sprintf(`{"code":6023,"reset_at":%d}`, ts.Unix()),
		fmt.Sprintf(`{"code":6004,"data":{"extra":{"resetAt":"%d"}}}`, ts.UnixMilli()),
		fmt.Sprintf(`{"error":{"code":"6023","data":{"reset_at":%q}}}`, ts.Format(time.RFC3339)),
		fmt.Sprintf(`{"code":6023,"resetAt":%d,"extra":{"reset_at":"%d"}}`, ts.Unix()-100, ts.Unix()),
		fmt.Sprintf(`{"code":6004,"msg":"将在 %s 重置","reset_at":%d}`, ts.In(SoftRateResetLoc()).Format("2006-01-02 15:04:05"), ts.Unix()-7200),
	} {
		if got, ok := ParseRateReset(body); !ok || !got.Equal(ts) {
			t.Errorf("body=%s got=%v want=%v", body, got, ts)
		}
	}
	for _, body := range []string{
		`{"resetAt":123}`, `{"resetAt":1000000000}`, `{"reset_at":99999999999999999999}`,
		`{"reset_at":false}`, `{"resetAt":"invalid"}`, `{"id":6023,"choices":[{"reset_at":2100000000}]}`,
		`{"resetAt":2100000000,"resetAt":2100000100}`, `{"reset_at":2100000000`,
	} {
		if _, ok := ParseRateReset(body); ok {
			t.Errorf("invalid %s", body)
		}
	}
}
