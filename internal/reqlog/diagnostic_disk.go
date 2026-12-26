package reqlog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
)

// Minute aggregates only. No request bodies, error payloads, session identifiers,
// account names, IPs, user agents, full account IDs or credentials on disk.
type minuteRow struct {
	Minute       int64   `json:"t"`
	Model        string  `json:"m"`
	Account      string  `json:"a,omitempty"`
	Problem      string  `json:"e,omitempty"`
	Reason       string  `json:"r,omitempty"`
	Count        int     `json:"n"`
	CreditN      int     `json:"cn,omitempty"`
	CacheN       int     `json:"hn,omitempty"`
	Credit       float64 `json:"c,omitempty"`
	Hit          int64   `json:"h,omitempty"`
	Miss         int64   `json:"x,omitempty"`
	Gap          int64   `json:"g,omitempty"`
	PricedCredit float64 `json:"pc,omitempty"`
	PricedTokens int64   `json:"p,omitempty"`
}
type diagnosticSnapshot struct {
	Version               int
	Since, Saved, LastGap int64
	Rows                  []minuteRow
}
type diagnosticDisk struct {
	path                string
	once                sync.Once
	stop, done          chan struct{}
	since, gap, saved   time.Time
	nextPrune, backedUp time.Time
	restored, failed    bool
	flushed             uint64
}
type HistoryStatus struct {
	Enabled     bool      `json:"enabled"`
	Restored    bool      `json:"restored"`
	WriteFailed bool      `json:"write_failed"`
	Saved       time.Time `json:"saved"`
	GapSince    time.Time `json:"gap_since"`
}

const historyPeriod = 14 * 24 * time.Hour
const snapshotInterval = 30 * time.Second

func (r *Recorder) historyStatusLocked() HistoryStatus {
	if r.disk == nil {
		return HistoryStatus{}
	}
	d := r.disk
	return HistoryStatus{Enabled: true, Restored: d.restored, WriteFailed: d.failed, Saved: d.saved, GapSince: d.gap}
}

func (r *Recorder) startDiagnostics(path string) {
	if path == "" {
		return
	}
	d := &diagnosticDisk{path: path, nextPrune: r.started.Add(historyPeriod), since: r.started.Truncate(time.Minute), stop: make(chan struct{}), done: make(chan struct{})}
	r.disk = d
	r.history.aggregate = true
	r.restoreDiagnostics()
	go func() {
		defer close(d.done)
		t := time.NewTicker(snapshotInterval)
		defer t.Stop()
		for {
			select {
			case <-d.stop:
				r.flushDiagnostics(true)
				return
			case <-t.C:
				r.flushDiagnostics(false)
			}
		}
	}()
}

func (r *Recorder) restoreDiagnostics() {
	d := r.disk
	var snap diagnosticSnapshot
	_, err := safefile.Read(d.path, func(raw []byte) bool {
		var decoded diagnosticSnapshot
		if !decodeHistory(raw, &decoded) || decoded.Since <= 0 || decoded.Saved < decoded.Since || len(decoded.Rows) > maxSamples {
			return false
		}
		for _, v := range decoded.Rows {
			if !validModelLabel(v.Model) || knownProblem(v.Problem) != v.Problem || !validAccountTag(v.Account) || !validReason(v.Reason) ||
				v.Count <= 0 || v.Minute <= 0 || v.Minute%60 != 0 || v.Minute > decoded.Saved ||
				v.CreditN < 0 || v.CacheN < 0 || v.CacheN > v.Count || v.CreditN > v.Count ||
				v.Credit < 0 || v.PricedCredit < 0 || v.PricedCredit > v.Credit || v.Hit < 0 || v.Miss < 0 || v.Gap < 0 || v.PricedTokens < 0 {
				return false
			}
		}
		snap = decoded
		return true
	})
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Print("WARN: diagnostics history unreadable, using new observations")
		}
		return
	}
	d.saved = time.Unix(snap.Saved, 0)
	if d.saved.After(r.started.Add(time.Minute)) || d.saved.Before(r.started.Add(-historyPeriod)) {
		d.saved = time.Time{}
		d.nextPrune = r.started
		return
	}
	d.since = time.Unix(snap.Since, 0)
	if snap.LastGap > 0 {
		d.gap = time.Unix(snap.LastGap, 0)
	}
	if r.started.Sub(d.saved) > time.Minute {
		d.gap = r.started
	}
	d.restored = true
	earliest := r.started.Add(-historyPeriod).Truncate(time.Minute)
	sort.SliceStable(snap.Rows, func(i, j int) bool { return snap.Rows[i].Minute < snap.Rows[j].Minute })
	for _, v := range snap.Rows {
		t := time.Unix(v.Minute, 0)
		if t.Before(earliest) {
			d.nextPrune = r.started
			continue
		}
		if expiry := t.Add(historyPeriod + time.Minute); expiry.Before(d.nextPrune) {
			d.nextPrune = expiry
		}
		r.history.samples = append(r.history.samples, sample{at: t, model: v.Model, account: v.Account, problem: v.Problem, reason: v.Reason, n: v.Count,
			credit: v.Credit, pricedCredit: v.PricedCredit, creditN: v.CreditN, cacheN: v.CacheN, pricedTokens: v.PricedTokens, hits: v.Hit, misses: v.Miss, hitGap: v.Gap})
	}
}

// A single writer snapshots under the recorder lock and does all file I/O after unlocking.
// A failed flush does not advance the generation, so the next tick retries.
func (r *Recorder) flushDiagnostics(force bool) {
	d := r.disk
	r.mu.Lock()
	now := time.Now()
	prune := !now.Before(d.nextPrune)
	gen := r.history.generation
	if !force && !prune && gen == d.flushed && !d.failed {
		r.mu.Unlock()
		return
	}
	since := d.since
	if r.history.lostBefore.After(since) {
		since = r.history.lostBefore
	}
	cutoff := now.Add(-historyPeriod).Truncate(time.Minute)
	if since.Before(cutoff) {
		since = cutoff
	}
	if prune {
		r.history.trimExpired(cutoff)
	}
	backup := prune || now.Sub(d.backedUp) >= time.Hour
	rows := append([]sample(nil), r.history.samples...)
	r.mu.Unlock()
	snap := diagnosticSnapshot{Version: 1, Since: since.Unix(), Saved: now.Unix(), Rows: make([]minuteRow, 0, len(rows))}
	if !d.gap.IsZero() {
		snap.LastGap = d.gap.Unix()
	}
	nextPrune := now.Add(historyPeriod)
	if !backup && d.nextPrune.Before(nextPrune) {
		nextPrune = d.nextPrune
	}
	for _, v := range rows {
		if v.at.Before(since) {
			continue
		}
		if expiry := v.at.Add(historyPeriod + time.Minute); expiry.Before(nextPrune) {
			nextPrune = expiry
		}
		snap.Rows = append(snap.Rows, minuteRow{Minute: v.at.Unix(), Model: v.model, Account: v.account, Problem: v.problem,
			Reason: v.reason, Count: v.n, CreditN: v.creditN, CacheN: v.cacheN, Credit: v.credit, Hit: v.hits, Miss: v.misses,
			Gap: v.hitGap, PricedCredit: v.pricedCredit, PricedTokens: v.pricedTokens})
	}
	raw, err := encodeHistory(snap)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(d.path), 0700)
	}
	// Keep a recovery copy at most hourly during normal traffic. Replace both
	// on expiry so an idle gateway cannot keep older buckets in the backup.
	if err == nil {
		err = safefile.Write(d.path, raw, 0600)
	}
	if err == nil && backup {
		err = safefile.Write(safefile.Bak(d.path), raw, 0600)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if !d.failed {
			log.Print("WARN: diagnostics history write failed, retry scheduled")
		}
		d.failed = true
		return
	}
	d.saved = now
	d.flushed = gen
	d.failed = false
	d.nextPrune = nextPrune
	if backup {
		d.backedUp = now
	}
}

// Fixed labels prevent arbitrary request fields from entering persisted summaries.
func knownProblem(s string) string {
	switch s {
	case "", "account", "model", "request", "gateway", "cancelled", "interrupted", "upstream":
		return s
	}
	return "request"
}

func validAccountTag(s string) bool {
	if s == "" {
		return true
	}
	realm, id, ok := strings.Cut(s, "-")
	return ok && (realm == "cn" || realm == "global") && len(id) == 12 && strings.Trim(id, "0123456789abcdef") == ""
}

func validReason(s string) bool {
	switch s {
	case "", "no_session", "account_changed", "long_gap", "same_account", "no_history":
		return true
	}
	return false
}

// Walk the ring from oldest to newest to preserve the next eviction order.
func (h *history) trimExpired(cutoff time.Time) {
	keep := make([]sample, 0, len(h.samples))
	for i := range h.samples {
		row := h.samples[(h.next+i)%len(h.samples)]
		if !row.at.Before(cutoff) {
			keep = append(keep, row)
		}
	}
	h.samples = keep
	h.next = 0
	h.index = nil
}

// Keep small snapshots directly readable. Larger snapshots retain the same
// validated payload inside a compressed envelope to reduce flash writes.
const maxHistoryBytes = 16 << 20

type compressedHistory struct {
	Version int
	Gzip    []byte
}

func encodeHistory(s diagnosticSnapshot) ([]byte, error) {
	plain, err := json.Marshal(s)
	if err != nil || len(plain) < 32<<10 {
		return plain, err
	}
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(plain); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if out.Len()*2 >= len(plain) {
		return plain, nil
	}
	return json.Marshal(compressedHistory{Version: 2, Gzip: out.Bytes()})
}

func decodeHistory(raw []byte, s *diagnosticSnapshot) bool {
	if len(raw) > maxHistoryBytes || json.Unmarshal(raw, s) != nil {
		return false
	}
	if s.Version == 1 {
		return true
	}
	var wrapper compressedHistory
	if s.Version != 2 || json.Unmarshal(raw, &wrapper) != nil {
		return false
	}
	zr, err := gzip.NewReader(bytes.NewReader(wrapper.Gzip))
	if err != nil {
		return false
	}
	defer zr.Close()
	decoded, err := io.ReadAll(io.LimitReader(zr, maxHistoryBytes+1))
	if err != nil || len(decoded) > maxHistoryBytes {
		return false
	}
	*s = diagnosticSnapshot{}
	return json.Unmarshal(decoded, s) == nil && s.Version == 1
}
