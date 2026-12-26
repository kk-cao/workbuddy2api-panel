package upstream

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestRetryAfterDatesAndSubsecondReset(t *testing.T) {
	now := time.Date(2026, 12, 26, 20, 0, 0, 625000000, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	epoch := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).UnixMilli(), 10) }
	for _, tc := range []struct {
		h    http.Header
		want time.Duration
	}{
		{http.Header{"Retry-After": {date(6 * time.Second)}}, 5375 * time.Millisecond},
		{http.Header{"Retry-After": {date(-time.Second)}, "Retry-After-Ms": {"75"}}, 75 * time.Millisecond},
		{http.Header{"Retry-After": {"invalid"}, "X-Ratelimit-Reset": {epoch(77 * time.Millisecond)}}, 77 * time.Millisecond},
		{http.Header{"Retry-After": {date(3 * time.Hour)}}, 0},
		{http.Header{"X-Ratelimit-Reset": {epoch(-time.Millisecond)}}, 0},
		{http.Header{"X-Ratelimit-Reset": {strconv.FormatInt(now.Unix()+2, 10)}}, 1375 * time.Millisecond},
	} {
		d, ok := retryAfterAt(tc.h, now)
		if ok != (tc.want > 0) || d != tc.want {
			t.Errorf("%v = %s, %v want %s", tc.h, d, ok, tc.want)
		}
	}
}
