package reqlog

import (
	"fmt"
	"testing"
	"time"
)

func TestRecentNewestFirstAndIndependent(t *testing.T) {
	r := New(Config{})
	defer r.Close()
	var old []Event
	for i := 0; i < recentLimit*3+7; i++ {
		r.Record(Event{RequestID: fmt.Sprint(i), Model: "cn:demo", Status: 200, OK: true})
		if i == 5 {
			old = r.Snapshot().Recent
		}
		if i < 8 || i%recentLimit == 0 || i == recentLimit*3+6 {
			rows := r.Snapshot().Recent
			if len(rows) != min(i+1, recentLimit) {
				t.Fatal("wrong history length", len(rows))
			}
			for j, e := range rows {
				if e.RequestID != fmt.Sprint(i-j) {
					t.Fatalf("request %d position %d got %s", i, j, e.RequestID)
				}
			}
			rows[0].RequestID = "changed by reader"
			if r.Snapshot().Recent[0].RequestID != fmt.Sprint(i) {
				t.Fatal("reader mutated the recorder")
			}
		}
	}
	if len(old) != 6 || old[0].RequestID != "5" || old[5].RequestID != "0" {
		t.Fatal("snapshot changed after wrap")
	}
}

func BenchmarkRecordWithHistory(b *testing.B) {
	r := New(Config{})
	defer r.Close()
	r.history.aggregate = true
	e := Event{Status: 200, OK: true, Model: "cn:deepseek-v4.1-flash", CacheHitTokens: 1500, CacheMissTokens: 100, Credit: 0.1, HasCredit: true, TotalTokens: 1800}
	for i := 0; i < recentLimit; i++ {
		r.RecordWithContext(e, "local-test", "test-uid", time.Minute)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.RecordWithContext(e, "local-test", "test-uid", time.Minute)
	}
}
