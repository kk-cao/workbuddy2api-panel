package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
)

// ToolReceipts is local to one validated request. An ID alone is insufficient:
// providers sometimes reuse short IDs for different operations.
type ToolReceipts map[string][32]byte

func ToolFingerprint(name string, args []byte) ([32]byte, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 256 || len(args) > 256<<10 {
		return [32]byte{}, false
	}
	var b bytes.Buffer
	b.WriteString(name)
	b.WriteByte(0)
	if err := json.Compact(&b, args); err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(b.Bytes()), true
}
func (r ToolReceipts) Matches(id, name string, args []byte) bool {
	want, ok := r[id]
	if !ok {
		return false
	}
	got, valid := ToolFingerprint(name, args)
	return valid && got == want
}
