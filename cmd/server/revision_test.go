package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestShortRevision(t *testing.T) {
	h := "abcd123" + strings.Repeat("4", 33)
	for _, tc := range []struct{ vcs, hash, dirty, want string }{
		{"git", h, "false", "abcd123"},
		{"git", h + strings.Repeat("f", 24), "false", "abcd123"},
		{"git", h, "true", ""},
		{"git", h, "", ""},
		{"git", "abc", "false", ""},
		{"git", h[:39] + "!", "false", ""},
		{"hg", h, "false", ""},
		{"", "", "", ""},
	} {
		s := []debug.BuildSetting{{Key: "vcs.revision", Value: tc.hash}, {Key: "vcs.modified", Value: tc.dirty}, {Key: "vcs", Value: tc.vcs}}
		if got := shortRevision(s); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}
