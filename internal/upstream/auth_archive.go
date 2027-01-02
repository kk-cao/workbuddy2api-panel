package upstream

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Both regions share a single append-only archive. Reserve one segment within
// the total byte limit for atomic expiry of a partially expired segment.
const (
	authRetention     = 14 * 24 * time.Hour
	authMaxBytes      = 10_000_000
	authSegmentBytes  = 16 * 1024
	authFlushInterval = 30 * time.Second
	authBatchSize     = 64
	authQueueSize     = 512
)

var errAuthArchive = errors.New("auth event archive unavailable")

type AuthArchiveStatus struct {
	Enabled     bool   `json:"enabled"`
	Failed      bool   `json:"failed"`
	Files       int    `json:"files"`
	Bytes       int64  `json:"bytes"`
	BudgetBytes int64  `json:"budget_bytes"`
	MaxBytes    int64  `json:"max_bytes"`
	Days        int    `json:"retention_days"`
	Dropped     uint64 `json:"dropped"`
	Repairs     uint64 `json:"repairs"`
	Pending     int64  `json:"pending"`
}

type authSegment struct {
	name     string
	size     int64
	oldest   time.Time
	sealed   bool
	isolated bool
}

type authArchive struct {
	mu          sync.Mutex // protects disk operations only, never acquired by request producers
	root        *os.Root
	lock        *os.File
	segments    []authSegment
	total       int64
	charged     int64
	limit       int64
	queue       chan AuthEvent
	done        chan struct{}
	failed      bool
	cleanupOnly bool
	lost        atomic.Uint64
	pending     atomic.Int64
	repairs     uint64
	status      atomic.Pointer[AuthArchiveStatus]
}

// StartAuthArchive is called before serving requests. Failures leave the
// in-memory ring usable, without exposing paths or operating system errors.
func (c *Client) StartAuthArchive(dir string) error {
	return c.ConfigureAuthArchive(dir, true)
}

// When recording is switched off, never create a directory or accept new
// events. Existing segments still expire while the service runs.
func (c *Client) ConfigureAuthArchive(dir string, enabled bool) error {
	if !enabled {
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			return nil
		}
	}
	h := &c.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.archive != nil || h.next != 0 {
		return errAuthArchive
	}
	a := &authArchive{limit: authMaxBytes, queue: make(chan AuthEvent, authQueueSize), done: make(chan struct{})}
	a.cleanupOnly = !enabled
	h.archive = a
	var last uint64
	err := a.open(dir)
	if err == nil {
		last, err = a.scan(time.Now().UTC())
	}
	if err != nil {
		a.failed = true
		a.publish()
		a.closeFiles()
		close(a.done)
		h.stopped = true
		return errAuthArchive
	}
	if enabled {
		h.next = last
	}
	a.publish()
	go a.run()
	return nil
}

func (c *Client) CloseAuthArchive() {
	h := &c.history
	h.mu.Lock()
	a := h.archive
	if a != nil && !h.stopped {
		h.stopped = true
		close(a.queue)
	}
	h.mu.Unlock()
	if a != nil {
		<-a.done
	}
}

func (c *Client) archiveRef() *authArchive {
	h := &c.history
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.archive
}

func (c *Client) AuthArchiveStatus() AuthArchiveStatus {
	s := AuthArchiveStatus{MaxBytes: authMaxBytes, Days: int(authRetention / (24 * time.Hour))}
	if c == nil {
		return s
	}
	a := c.archiveRef()
	if a == nil {
		return s
	}
	// No disk mutex on the live diagnostic path, including during a slow sync.
	if latest := a.status.Load(); latest != nil {
		s = *latest
	}
	s.Dropped = a.lost.Load()
	s.Pending = a.pending.Load()
	return s
}

func (a *authArchive) publish() {
	a.status.Store(&AuthArchiveStatus{Enabled: !a.cleanupOnly, Failed: a.failed, Files: len(a.segments), Bytes: a.total, BudgetBytes: a.charged, Days: int(authRetention / (24 * time.Hour)), MaxBytes: authMaxBytes, Repairs: a.repairs})
}

func (a *authArchive) open(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errAuthArchive
	}
	a.root, err = os.OpenRoot(dir)
	if err != nil {
		return err
	}
	if err = a.root.Chmod(".", 0700); err != nil {
		return err
	}
	const lockName = ".writer.lock"
	if info, err := a.root.Lstat(lockName); !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular()) {
		return errAuthArchive
	}
	a.lock, err = a.root.OpenFile(lockName, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = lockAuthArchive(a.lock); err != nil {
		return err
	}
	// A failed atomic replacement never supersedes its original file.
	if err = a.root.Remove(".expiry.tmp"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (a *authArchive) closeFiles() {
	if a.lock != nil {
		a.lock.Close()
	}
	if a.root != nil {
		a.root.Close()
		a.root = nil
	}
}

func (a *authArchive) run() {
	defer close(a.done)
	defer func() { a.mu.Lock(); a.closeFiles(); a.mu.Unlock() }()
	tick := time.NewTicker(authFlushInterval)
	defer tick.Stop()
	batch := make([]AuthEvent, 0, authBatchSize)
	flush := func() {
		a.flush(batch, time.Now().UTC())
		a.pending.Add(-int64(len(batch)))
		batch = batch[:0]
	}
	for {
		select {
		case item, ok := <-a.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, item)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

func (a *authArchive) flush(batch []AuthEvent, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.publish()
	// No filesystem access while idle, except when an expiry is due.
	if err := a.expire(now); err != nil {
		a.failed = true
		a.lost.Add(uint64(len(batch)))
		return
	}
	for len(batch) > 0 {
		n, err := a.appendGroup(batch, now)
		if err != nil {
			a.failed = true
			a.lost.Add(uint64(len(batch)))
			return
		}
		batch = batch[n:]
		a.failed = false
	}
}

// Reject unrecognized values on both sides of the disk boundary. Never
// persist new caller-supplied labels just because they appeared in memory.
func validAuthEvent(e AuthEvent) bool {
	if e.Sequence == 0 || e.Sequence > 1<<53-1 || e.Observed.IsZero() || e.Started.IsZero() {
		return false
	}
	if e.Region != "cn" && e.Region != "global" && e.Region != "" {
		return false
	}
	if e.Account != "" {
		if len(e.Account) != 16 {
			return false
		}
		if _, err := hex.DecodeString(e.Account); err != nil {
			return false
		}
	}
	switch e.Operation {
	case "chat", OpBalance, OpRefresh, OpSearch, OpCatalog, OpCatalogExtra, "profile", "checkin", "gift", "compensation", "activity", "tasks", "package_details":
	default:
		return false
	}
	switch e.Source {
	case "manual", "keepalive", "dispatch", "balance", "http", "frame", "identity":
	default:
		return false
	}
	switch e.Result {
	case "renewed", "identity_mismatch", "write_failed", "busy", "replay_blocked", "credential_changed", "deferred", "local_stop", "incomplete", "unconfirmed", "restricted", "rate_limited", "not_sent", "session_invalid", "session_rejected", "auth_rejected", "refused", "invalid_grant", "expired", "revoked", "12153", "gateway401":
	default:
		return false
	}
	switch e.Code {
	case 0, 401, 403, 429, 6004, 6023, 10001, 11128, 11140, 11158, 12153, 14024:
	default:
		return false
	}
	return e.HTTP == 0 || e.HTTP >= 100 && e.HTTP <= 599
}

func segmentName(seq uint64) string { return fmt.Sprintf("events-%020d.jsonl", seq) }

func (a *authArchive) read(s authSegment) ([]AuthEvent, error) {
	info, err := a.root.Lstat(s.name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != s.size || s.size > authSegmentBytes {
		return nil, errAuthArchive
	}
	f, err := a.root.Open(s.name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, authSegmentBytes+1))
	if err != nil || int64(len(buf)) != s.size {
		return nil, errAuthArchive
	}
	var rows []AuthEvent
	for _, line := range bytes.Split(buf, []byte{'\n'}) {
		var e AuthEvent
		if len(line) == 0 || len(line) > 1024 || json.Unmarshal(line, &e) != nil || !validAuthEvent(e) {
			continue
		}
		rows = append(rows, e)
	}
	return rows, nil
}

func (a *authArchive) scan(now time.Time) (uint64, error) {
	dir, err := a.root.Open(".")
	if err != nil {
		return 0, err
	}
	files, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return 0, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	var last uint64
	for _, file := range files {
		var seq uint64
		name := file.Name()
		if !strings.HasPrefix(name, "events-") {
			continue
		}
		if _, err := fmt.Sscanf(name, "events-%d.jsonl", &seq); err != nil || segmentName(seq) != name || seq > (1<<53-1)-authSegmentBytes {
			continue
		}
		info, err := a.root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > authSegmentBytes {
			return 0, errAuthArchive
		}
		// Never append after an incomplete line from a previous process.
		s := authSegment{name: name, size: info.Size(), sealed: true}
		rows, err := a.read(s)
		if err != nil {
			// A temporarily unreadable segment still counts against capacity.
			// Leave its contents alone and reserve a full segment of sequence
			// numbers so later events cannot collide with inaccessible rows.
			a.repairs++
			s.isolated = true
			s.oldest = info.ModTime().UTC()
			last = max(last, seq+authSegmentBytes)
		} else if len(rows) == 0 {
			if err := a.root.Remove(name); err != nil {
				return 0, err
			}
			continue
		}
		for _, e := range rows {
			if s.oldest.IsZero() || e.Observed.Before(s.oldest) {
				s.oldest = e.Observed
			}
			last = max(last, e.Sequence)
		}
		a.total += s.size
		a.charged += authBudget(s.size)
		a.segments = append(a.segments, s)
	}
	if err = a.makeRoom(0); err != nil {
		return 0, err
	}
	return last, a.expire(now)
}

// A deleted or truncated managed segment must not wedge the writer. Recheck
// only on a failed operation. Don't delete unknown paths or follow links.
func (a *authArchive) reconcile(i int) error {
	s := &a.segments[i]
	info, err := a.root.Lstat(s.name)
	if os.IsNotExist(err) {
		a.total -= s.size
		a.charged -= authBudget(s.size)
		a.segments = append(a.segments[:i], a.segments[i+1:]...)
		a.repairs++
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > authSegmentBytes {
		return errAuthArchive
	}
	a.repairs++
	s.sealed = true
	if info.Size() == s.size {
		s.isolated = true
		s.oldest = info.ModTime().UTC()
		return nil
	}
	a.total += info.Size() - s.size
	a.charged += authBudget(info.Size()) - authBudget(s.size)
	s.size = info.Size()
	if s.size == 0 {
		return a.remove(i)
	}
	return a.makeRoom(0)
}

func (a *authArchive) remove(i int) error {
	s := a.segments[i]
	if err := a.root.Remove(s.name); err != nil && !os.IsNotExist(err) {
		return err
	}
	a.total -= s.size
	a.charged -= authBudget(s.size)
	a.segments = append(a.segments[:i], a.segments[i+1:]...)
	return nil
}

// Bill each segment in 4 KiB blocks even when a short write only adds
// a few bytes. Keep room for the one atomic replacement during expiry.
func authBudget(n int64) int64 { return ((n + 4095) / 4096) * 4096 }

func (a *authArchive) makeRoom(size int64) error {
	if size > a.limit-authSegmentBytes {
		return errAuthArchive
	}
	for a.charged+size > a.limit-authSegmentBytes {
		if err := a.remove(0); err != nil {
			return err
		}
	}
	return nil
}

func writeAuthBlock(f *os.File, data []byte) (int, error) {
	n, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return n, errors.Join(err, f.Close())
}

// One write and sync per batch or segment. The producer never waits on I/O.
func (a *authArchive) appendGroup(batch []AuthEvent, now time.Time) (int, error) {
	var buf bytes.Buffer
	var oldest time.Time
	var first uint64
	var tailSize int64
	if len(a.segments) > 0 {
		tail := a.segments[len(a.segments)-1]
		if !tail.sealed && now.Sub(tail.oldest) < time.Hour {
			tailSize = tail.size
		}
	}
	used := 0
	for _, e := range batch {
		if !validAuthEvent(e) || !e.Observed.After(now.Add(-authRetention)) {
			a.lost.Add(1)
			used++
			continue
		}
		line, err := json.Marshal(e)
		if err != nil {
			return 0, err
		}
		if buf.Len() == 0 && tailSize+int64(len(line)+1) > authSegmentBytes {
			tailSize = 0
		}
		if tailSize+int64(buf.Len()+len(line)+1) > authSegmentBytes {
			break
		}
		if oldest.IsZero() || e.Observed.Before(oldest) {
			oldest = e.Observed
		}
		if first == 0 {
			first = e.Sequence
		}
		buf.Write(line)
		buf.WriteByte('\n')
		used++
	}
	if buf.Len() == 0 {
		return used, nil
	}
	nbytes := int64(buf.Len())
	if err := a.makeRoom(authBudget(tailSize+nbytes) - authBudget(tailSize)); err != nil {
		return 0, err
	}
	var s *authSegment
	if tailSize > 0 {
		s = &a.segments[len(a.segments)-1]
	}
	var f *os.File
	var err error
	if s == nil {
		if int64(len(a.segments)) >= a.limit/4096 {
			return 0, errAuthArchive
		}
		name := segmentName(first)
		f, err = a.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return 0, err
		}
		a.segments = append(a.segments, authSegment{name: name, oldest: oldest})
		s = &a.segments[len(a.segments)-1]
	} else {
		info, err := a.root.Lstat(s.name)
		if err != nil || !info.Mode().IsRegular() || info.Size() != s.size {
			if err := a.reconcile(len(a.segments) - 1); err != nil {
				return 0, err
			}
			return a.appendGroup(batch, now)
		}
		f, err = a.root.OpenFile(s.name, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			s.sealed = true
			return 0, err
		}
		before, err := f.Stat()
		if err != nil || !os.SameFile(info, before) {
			f.Close()
			return 0, errAuthArchive
		}
		if oldest.Before(s.oldest) {
			s.oldest = oldest
		}
	}
	n, err := writeAuthBlock(f, buf.Bytes())
	return used, a.finishAppend(s, n, err)
}

func (a *authArchive) finishAppend(s *authSegment, n int, err error) error {
	if n == 0 && s.size == 0 {
		s.sealed = true
		return errors.Join(io.ErrShortWrite, err, a.remove(len(a.segments)-1))
	}
	a.charged += authBudget(s.size+int64(n)) - authBudget(s.size)
	s.size += int64(n)
	a.total += int64(n)
	if err != nil {
		s.sealed = true
	}
	return err
}

// Whole expired segments are unlinked. For a mixed segment, replace only
// its live portion. A crash before rename leaves the old file authoritative.
func (a *authArchive) expire(now time.Time) error {
	cutoff := now.Add(-authRetention)
	for i := 0; i < len(a.segments); {
		s := &a.segments[i]
		if s.oldest.After(cutoff) {
			i++
			continue
		}
		if s.isolated {
			if err := a.remove(i); err != nil {
				return err
			}
			continue
		}
		rows, err := a.read(*s)
		if err != nil {
			if err := a.reconcile(i); err != nil {
				return err
			}
			i = 0
			continue
		}
		var buf bytes.Buffer
		var first time.Time
		for _, e := range rows {
			if !e.Observed.After(cutoff) {
				continue
			}
			if first.IsZero() || e.Observed.Before(first) {
				first = e.Observed
			}
			if err := json.NewEncoder(&buf).Encode(e); err != nil {
				return err
			}
		}
		if buf.Len() == 0 {
			if err := a.remove(i); err != nil {
				return err
			}
			continue
		}
		if int64(buf.Len()) > s.size {
			return errAuthArchive
		}
		const tmp = ".expiry.tmp"
		f, err := a.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = writeAuthBlock(f, buf.Bytes()); err == nil {
			err = a.root.Rename(tmp, s.name)
		}
		if err != nil {
			_ = a.root.Remove(tmp)
			return err
		}
		a.total -= s.size - int64(buf.Len())
		a.charged -= authBudget(s.size) - authBudget(int64(buf.Len()))
		s.size = int64(buf.Len())
		s.oldest = first
		i++
	}
	return nil
}

// Newest first, with an exclusive cursor. Readers do not flush a partial
// batch or hold the in-memory history mutex while reading storage.
func (c *Client) ReadAuthArchive(limit int, before uint64) ([]AuthEvent, bool, error) {
	out := []AuthEvent{}
	if c == nil {
		return out, false, nil
	}
	a := c.archiveRef()
	if a == nil || a.cleanupOnly {
		return out, false, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.root == nil {
		return out, false, errAuthArchive
	}
	cutoff := time.Now().UTC().Add(-authRetention)
	for i := len(a.segments) - 1; i >= 0; i-- {
		s := a.segments[i]
		if s.isolated || before != 0 && s.name >= segmentName(before) {
			continue
		}
		rows, err := a.read(s)
		if err != nil {
			if err := a.reconcile(i); err != nil {
				return nil, false, errAuthArchive
			}
			a.publish()
			// Rebuild this page after the affected segment was sealed or removed.
			i = len(a.segments)
			out = out[:0]
			continue
		}
		for j := len(rows) - 1; j >= 0; j-- {
			e := rows[j]
			if before != 0 && e.Sequence >= before || !e.Observed.After(cutoff) {
				continue
			}
			if len(out) == limit {
				return out, true, nil
			}
			out = append(out, e)
		}
	}
	return out, false, nil
}
