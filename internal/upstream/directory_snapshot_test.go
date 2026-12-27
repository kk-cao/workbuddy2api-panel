package upstream

import (
	"os"
	"testing"
	"time"
)

func TestSnapshotBoundaries(t *testing.T) {
	c := &Client{DirectoryBase: t.TempDir() + "/dir", GlobalEnabled: true}
	now := time.Now()
	for _, realm := range []string{"cn", "global"} {
		c.DirectorySnapshot(realm, []ModelInfo{{ID: realm}}, CatalogStatus{Source: "upstream", UpdatedAt: &now})
	}
	for _, realm := range []string{"cn", "global"} {
		rows, s := c.DirectorySnapshot(realm, nil, CatalogStatus{Source: "fallback"})
		if !s.Disk || len(rows) != 1 || rows[0].ID != realm {
			t.Fatal(realm)
		}
		if rows, _ := c.DirectorySnapshot(realm, nil, CatalogStatus{Source: "unavailable"}); len(rows) > 0 {
			t.Fatal("unavailable")
		}
	}
	c.GlobalEnabled = false
	if rows, _ := c.DirectorySnapshot("global", nil, CatalogStatus{Source: "fallback"}); len(rows) > 0 {
		t.Fatal("disabled global")
	}
	path := c.DirectoryBase + "-cn.json"
	if err := os.WriteFile(path, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if rows, _ := c.DirectorySnapshot("cn", nil, CatalogStatus{Source: "fallback"}); len(rows) > 0 {
		t.Fatal("broken")
	}
	old := now.Add(-25 * time.Hour)
	c.DirectorySnapshot("cn", []ModelInfo{{ID: "expired"}}, CatalogStatus{Source: "upstream", UpdatedAt: &old})
	if rows, _ := c.DirectorySnapshot("cn", nil, CatalogStatus{Source: "fallback"}); len(rows) > 0 {
		t.Fatal("expired")
	}
}
