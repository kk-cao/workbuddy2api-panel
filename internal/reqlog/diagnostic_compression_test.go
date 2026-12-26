package reqlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCompactHistoryRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	d := diagnosticSnapshot{Version: 1, Since: now.Add(-10 * 24 * time.Hour).Unix(), Saved: now.Unix()}
	for i := 0; i < 10000; i++ {
		d.Rows = append(d.Rows, minuteRow{Minute: now.Add(-time.Duration(i) * time.Minute).Unix(), Model: []string{"cn:glm-5.2", "global:glm-5.2"}[i%2], Account: "cn-0123456789ab", Count: i%5 + 1, CreditN: 1, CacheN: 1, Credit: float64(i%973) / 1000, Hit: int64(i * 131 % 11000), Miss: int64(i * 47 % 8000), PricedTokens: 12480})
	}
	old, _ := json.Marshal(d)
	compact, err := encodeHistory(d)
	if err != nil || len(compact)*2 >= len(old) {
		t.Fatalf("snapshot size %d -> %d: %v", len(old), len(compact), err)
	}
	t.Logf("raw %d bytes, envelope %d bytes, %d rows", len(old), len(compact), len(d.Rows))
	var original, roundtrip diagnosticSnapshot
	if !decodeHistory(old, &original) || !decodeHistory(compact, &roundtrip) {
		t.Fatal("cannot read old or compact history")
	}
	got, _ := json.Marshal(roundtrip)
	if !bytes.Equal(old, got) {
		t.Fatal("summary changed")
	}
	if decodeHistory([]byte(`{"Version":2,"Gzip":"eA=="}`), &roundtrip) {
		t.Fatal("accepted corrupt compression")
	}
	path := filepath.Join(t.TempDir(), "diag.json")
	if err := os.WriteFile(path, compact, 0600); err != nil {
		t.Fatal(err)
	}
	r := New(Config{DiagnosticPath: path})
	defer r.Close()
	if !r.Diagnostics(time.Hour).History.Restored || len(r.history.samples) != 10000 {
		t.Fatal("compressed history did not restore")
	}
}
