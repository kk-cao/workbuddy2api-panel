package upstream

import "testing"

func TestRestrictionWithRetryAlias(t *testing.T) {
	for _, raw := range []string{
		`{"code":11140,"msg":"账号存在异常行为，已被限制使用","retryAfter":3600}`,
		`{"error":{"code":11140,"message":"unusual activity","retryPolicy":{"retryAfter":3600}}}`,
	} {
		e := Refusal(envelopeFailure(400, raw))
		if !IsAccountRestriction(raw) || e == nil || !e.AccountRestricted() || e.RetryAfter.Seconds() != 3600 {
			t.Error("lost account restriction or deadline")
		}
	}
}

func TestRestrictionEvidenceBelongsToOneError(t *testing.T) {
	for _, body := range []string{
		`{"code":11140,"msg":"request illegal"`,
		`{"code":11140,"msg":"request illegal","displayMsg":{"en":"The model provider is rate-limiting requests."}}`,
		`{"code":11140,"msg":"request illegal","displayTips":"rate limit"}`,
		`{"msg":"request illegal","metadata":{"code":11140}}`,
		`{"code":11140,"requestId":"unusual activity"}`,
		`{"code":"id-11140","msg":"request illegal"}`,
		`{"code":401,"code":11140,"msg":"request illegal"}`,
		`{"code":11140,"msg":"rate limiting","error":{"message":"unusual activity"}}`,
		`{"data":{"records":[{"code":11140,"msg":"request illegal"}]}}`,
	} {
		if IsAccountRestriction(body) || IsRestricted(body) {
			t.Errorf("uncertain response promoted to account restriction: %s", body)
		}
		if e := Refusal(envelopeFailure(400, body)); e != nil && e.AccountRestricted() {
			t.Errorf("RPC promoted ambiguous evidence: %s", body)
		}
	}
	for _, body := range []string{
		`{"code":11140,"msg":"request illegal"}`,
		`{"error":{"code":"11140","message":"unusual activity"}}`,
		`{"error":{"data":{"code":11140,"msg":"request illegal"}}}`,
		`{"data":{"error":{"code":11140,"message":"账号存在异常行为"}}}`,
	} {
		if !IsAccountRestriction(body) {
			t.Errorf("lost account restriction %s", body)
		}
	}
}
