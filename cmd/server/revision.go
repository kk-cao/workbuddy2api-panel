package main

import (
	"encoding/hex"
	"runtime/debug"
)

// Only show a revision when Go can identify a clean source checkout.
func buildRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return shortRevision(info.Settings)
}

func shortRevision(settings []debug.BuildSetting) string {
	var revision, vcs string
	var clean bool
	for _, s := range settings {
		switch s.Key {
		case "vcs":
			vcs = s.Value
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			clean = s.Value == "false"
		}
	}
	if vcs != "git" || !clean || (len(revision) != 40 && len(revision) != 64) {
		return ""
	}
	if _, err := hex.DecodeString(revision); err != nil {
		return ""
	}
	return revision[:7]
}
