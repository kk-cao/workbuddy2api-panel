package scheduler

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type travelRefusalRT func(*http.Request) (*http.Response, error)

func (f travelRefusalRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTravelReportRefusalEndsRound(t *testing.T) {
	fastTravel(t)
	for _, status := range []int{200, 403} {
		calls := 0
		cl := &http.Client{Transport: travelRefusalRT(func(r *http.Request) (*http.Response, error) {
			calls++
			code, body := 200, `{"code":0,"data":{}}`
			if strings.HasSuffix(r.URL.Path, "/report") {
				code, body = status, `{"code":403,"msg":"forbidden"}`
			}
			return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		pl := pool.New("")
		for _, id := range []string{"a", "b"} {
			pl.Add(&auth.Auth{UID: id, AccessToken: "fake", RefreshToken: "fake", ExpiresAt: 9999999999})
		}
		up := &upstream.Client{HTTP: cl, ChatBaseCN: "http://127.0.0.1", BillingBaseCN: "http://127.0.0.1"}
		New(Config{Pool: pl, Upstream: up}).RunTravelNow()
		pl.Close()
		if calls != 2 || len(up.AuthEvents()) != 1 {
			t.Errorf("status=%d calls=%d events=%d", status, calls, len(up.AuthEvents()))
		}
	}
}
