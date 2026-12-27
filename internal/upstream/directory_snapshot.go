package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
)

// CatalogFailure never exposes upstream HTML, request details or credentials.
func CatalogFailure(err error) string {
	var e *Error
	if errors.As(err, &e) && e.Status >= 400 && e.Status <= 599 {
		return fmt.Sprintf("status %d", e.Status)
	}
	if err == nil {
		return "empty"
	}
	return "failed"
}

type directoryFile struct {
	Realm   string
	Updated time.Time
	Rows    []ModelInfo
}

var directoryIO sync.Mutex

// DirectorySnapshot is display-only. Never seed routing, prices or permissions
// from disk, and never turn a failed refresh into a fresh cache hit.
func (c *Client) DirectorySnapshot(realm string, rows []ModelInfo, s CatalogStatus) ([]ModelInfo, CatalogStatus) {
	if c == nil || c.DirectoryBase == "" || (realm != "cn" && realm != "global") || (realm == "global" && !c.GlobalEnabled) {
		return rows, s
	}
	save := s.Source == "upstream" && len(rows) > 0 && s.UpdatedAt != nil
	if !save && (len(rows) > 0 || (s.Source != "fallback" && s.Source != "busy")) {
		return rows, s
	}
	directoryIO.Lock()
	defer directoryIO.Unlock()
	path := c.DirectoryBase + "-" + realm + ".json"
	var previous directoryFile
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() <= 8<<20 {
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &previous) != nil {
			previous = directoryFile{}
		}
	}
	age := time.Since(previous.Updated)
	valid := previous.Realm == realm && age >= 0 && age < 24*time.Hour && len(previous.Rows) > 0
	for _, m := range previous.Rows {
		if m.ID == "" {
			valid = false
			break
		}
	}
	if save {
		if valid && !s.UpdatedAt.After(previous.Updated) {
			return rows, s
		}
		data, err := json.Marshal(directoryFile{realm, *s.UpdatedAt, rows})
		if err != nil || len(data) > 8<<20 || safefile.Write(path, data, 0600) != nil {
			log.Printf("WARN: %s model directory snapshot write failed", realm)
		}
	} else if valid && (s.UpdatedAt == nil || previous.Updated.After(*s.UpdatedAt)) {
		s.UpdatedAt = &previous.Updated
		s.Stale = true
		s.Expired = false
		s.Disk = true
		return previous.Rows, s
	}
	return rows, s
}
