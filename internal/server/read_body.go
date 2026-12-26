package server

import (
	"bytes"
	"io"
)

// Reserve at most 8 MiB from the hint. The request can be larger, and a
// mismatched Content-Length never suppresses a read error or truncates data.
func readChatBody(r io.Reader, length int64) ([]byte, error) {
	if length < 4096 || length > 8<<20 {
		return io.ReadAll(r)
	}
	buf := bytes.NewBuffer(make([]byte, 0, int(length)+bytes.MinRead))
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}
