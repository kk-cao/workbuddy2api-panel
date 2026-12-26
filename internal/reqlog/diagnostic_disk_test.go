package reqlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDiagnosticHistoryRestorePrivacyAndRegions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "diag.json")
	cfg := Config{DiagnosticPath: path}
	r := New(cfg)
	event := Event{Model: "demo", Account: "SecretName(rawUID)", Realm: "cn", UserAgent: "private-agent", RequestID: "raw-request", ClientIP: "192.0.2.2",
		Status: 200, OK: true, CacheHitTokens: 750, CacheMissTokens: 250, HasCredit: true, Credit: 0.25, TotalTokens: 1500}
	for i := 0; i < 2; i++ {
		r.RecordWithContext(event, "secret-session", "secret-account", time.Minute)
	}
	event.Realm = "global"
	event.CacheHitTokens = 0
	event.CacheMissTokens = 1024
	event.Credit = 0
	r.RecordWithContext(event, "secret-session", "secret-account", time.Minute)
	r.Record(Event{Model: "malformed client/body", Realm: "cn", Status: 503, Account: "private-name", Problem: "untrusted error payload"})
	r.Close()
	r.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"secret-", "SecretName", "rawUID", "private-", "raw-request", "192.0.2.2", "malformed", "untrusted"} {
		if strings.Contains(string(b), v) {
			t.Fatalf("private value persisted %s", v)
		}
	}
	var f diagnosticSnapshot
	if err := json.Unmarshal(b, &f); err != nil || len(f.Rows) > 4 || len(f.Rows) < 3 {
		t.Fatalf("bad minute rollup %d %v", len(f.Rows), err)
	}
	for _, row := range f.Rows {
		if row.Minute%60 != 0 {
			t.Fatal("sub-minute timestamp saved")
		}
	}
	r = New(cfg)
	d := r.Diagnostics(time.Hour)
	if !d.History.Restored || d.Totals.Requests != 4 || d.Totals.CreditSamples != 3 || d.Totals.Credits != .5 || d.Totals.PricedTokens != 4500 || d.Totals.HitTokens != 1500 || d.Totals.MissTokens != 1524 || d.Totals.MissEvents != 1 || !d.Partial || d.Compared {
		t.Fatalf("bad rollup %+v", d.Totals)
	}
	if d.Reasons["no_history"] != 1 {
		t.Fatalf("session correlation must not cross regions %v", d.Reasons)
	}
	us := r.ModelDiagnostics(time.Hour, "global:demo")
	if us.Totals.Requests != 1 || us.Totals.Credits != 0 || us.Totals.CreditSamples != 1 {
		t.Fatalf("US total %+v", us.Totals)
	}
	cn := r.ModelDiagnostics(time.Hour, "cn:demo")
	if cn.Totals.Requests != 2 || cn.Totals.CacheSamples != 2 || cn.Totals.Credits != .5 {
		t.Fatalf("CN total %+v", cn.Totals)
	}
	r.Record(Event{Model: "global:demo", Status: 200, OK: true})
	r.Close()
	r = New(cfg)
	if got := r.Diagnostics(time.Hour).Totals.Requests; got != 5 {
		t.Fatalf("double-counted restore: %d", got)
	}
	r.Close()
}

func TestDiagnosticCorruptionRetentionAndComparison(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.json")
	now := time.Now().Truncate(time.Minute)
	pre := diagnosticSnapshot{Version: 1, Since: now.Add(-18 * 24 * time.Hour).Unix(), Saved: now.Unix()}
	for _, age := range []time.Duration{16 * 24 * time.Hour, 90 * time.Minute, 15 * time.Minute} {
		pre.Rows = append(pre.Rows, minuteRow{Minute: now.Add(-age).Unix(), Model: "cn:demo", Count: 2, CreditN: 2, Credit: 2, Hit: 1, Miss: 1, CacheN: 2})
	}
	b, _ := json.Marshal(pre)
	if err := os.WriteFile(path+".bak", b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	r := New(Config{DiagnosticPath: path})
	d := r.Diagnostics(time.Hour)
	if !d.Compared || d.Previous == nil || d.Previous.Credits != 2 || d.Totals.Requests != 2 || len(r.history.samples) != 2 {
		t.Fatalf("broken history %+v", d)
	}
	r.Close()
	raw, _ := os.ReadFile(path)
	if !json.Valid(raw) {
		t.Fatal("valid history was not restored")
	}
	if err := json.Unmarshal(raw, &pre); err != nil || len(pre.Rows) != 2 {
		t.Fatal("expired rows retained")
	}
}

func TestDiagnosticWriteRetryAndConcurrentReaders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(dir, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "diag.json")
	r := New(Config{DiagnosticPath: path})
	defer r.Close()
	r.Record(Event{Model: "demo", Status: 200, OK: true})
	r.flushDiagnostics(false)
	if !r.Diagnostics(time.Hour).History.WriteFailed {
		t.Fatal("failure hidden")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r.Record(Event{Model: "global:demo", Status: 200, OK: true})
				_ = r.Diagnostics(time.Hour)
			}
		}()
	}
	wg.Wait()
	r.flushDiagnostics(false)
	if d := r.Diagnostics(time.Hour); d.History.WriteFailed || d.Totals.Requests != 501 {
		t.Fatal("missing rows after retry")
	}
	r.Close()
	x := New(Config{DiagnosticPath: path})
	defer x.Close()
	if x.Diagnostics(time.Hour).Totals.Requests != 501 {
		t.Fatal("concurrent updates lost")
	}
}

func TestDiagnosticCostRequiresPairedUsage(t *testing.T) {
	cfg := Config{DiagnosticPath: filepath.Join(t.TempDir(), "metrics.json")}
	r := New(cfg)
	for _, pair := range []struct {
		credit float64
		tokens int64
		known  bool
	}{
		{2, 10000, true}, {5, 0, true}, {0, 10000, true}, {0, 20000, false},
	} {
		r.Record(Event{OK: true, Status: 200, Model: "cn:demo", HasCredit: pair.known, Credit: pair.credit, TotalTokens: pair.tokens})
	}
	verify := func(r *Recorder) {
		t.Helper()
		g := r.ModelDiagnostics(time.Hour, "cn:demo").Totals
		if g.CreditSamples != 3 || g.Credits != 7 || g.PricedTokens != 20000 || g.PricedCredits != 2 {
			t.Fatalf("incomplete samples skewed the per-token rate: %+v", g)
		}
	}
	verify(r)
	r.Close()
	r = New(cfg)
	defer r.Close()
	verify(r)
}

func TestDiagnosticExpiryOnIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "minutes.json")
	now := time.Now().Truncate(time.Minute)
	data := diagnosticSnapshot{Version: 1, Since: now.Add(-historyPeriod - time.Hour).Unix(), Saved: now.Unix(),
		Rows: []minuteRow{{Minute: now.Add(-historyPeriod - time.Minute).Unix(), Model: "cn:expired", Count: 7},
			{Minute: now.Unix(), Model: "global:live", Count: 2}}}
	raw, _ := json.Marshal(data)
	for _, file := range []string{path, path + ".bak"} {
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := New(Config{DiagnosticPath: path})
	defer r.Close()
	r.flushDiagnostics(false)
	for _, file := range []string{path, path + ".bak"} {
		raw, err := os.ReadFile(file)
		if err != nil || strings.Contains(string(raw), "cn:expired") || !strings.Contains(string(raw), "global:live") {
			t.Fatalf("idle retention failed for %s", file)
		}
	}
	saved := r.Diagnostics(time.Hour).History.Saved
	r.flushDiagnostics(false)
	if next := r.Diagnostics(time.Hour).History.Saved; !saved.Equal(next) {
		t.Fatal("idle snapshot unnecessarily rewritten")
	}
}

func TestDiagnosticRejectsUnexpectedTags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "minutes.json")
	now := time.Now().Truncate(time.Minute).Unix()
	data := diagnosticSnapshot{Version: 1, Since: now, Saved: now, Rows: []minuteRow{{Minute: now, Model: "global:test", Reason: "untrusted field", Count: 1}}}
	raw, _ := json.Marshal(data)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	r := New(Config{DiagnosticPath: path})
	defer r.Close()
	if r.Diagnostics(time.Hour).History.Restored {
		t.Fatal("invalid reason accepted")
	}
}
