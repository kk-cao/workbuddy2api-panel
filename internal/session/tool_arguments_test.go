package session

import (
	"bytes"
	"strings"
	"testing"
)

func TestToolObjectOrderKeepsExactValues(t *testing.T) {
	for _, tc := range []struct {
		name, old, next string
		equal           bool
	}{
		{"nested", `{"b":[{"z":5,"a":{"y":0,"x":2}}],"a":"a b"}`, `{ "a":"a b","b":[ { "a":{"x":2, "y":0},"z":5 } ] }`, true},
		{"array", `{"a":[1,2],"b":0}`, `{"b":0,"a":[2,1]}`, false},
		{"precise", `{"b":0,"a":9007199254740992}`, `{"a":9007199254740993,"b":0}`, false},
		{"number-format", `{"b":0,"a":1}`, `{"a":1.0,"b":0}`, false},
		{"typed", `{"b":0,"a":1}`, `{"a":"1","b":0}`, false},
		{"spaces", `{"b":0,"a":"a  b"}`, `{"a":"a b","b":0}`, false},
		{"duplicate", `{"z":0,"a":2,"a":1}`, `{"a":2,"a":1,"z":0}`, false},
		{"escaped duplicate", `{"z":0,"a":2,"\u0061":1}`, `{"a":2,"\u0061":1,"z":0}`, false},
		{"nested duplicate", `{"z":0,"x":{"a":2,"a":1}}`, `{"x":{"a":2,"a":1},"z":0}`, false},
		{"punctuation", `{"a":"{,}","b":"[false]"}`, `{"b":"[false]","a":"{,}"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := ToolFingerprint("write", []byte(tc.old))
			b, ok2 := ToolFingerprint("write", []byte(tc.next))
			if !ok || !ok2 || (a == b) != tc.equal {
				t.Fatal("unexpected equivalence", a == b)
			}
		})
	}
	if _, ok := ToolFingerprint("write", []byte(`{"a":`)); ok {
		t.Fatal("partial JSON matched")
	}
}

func TestReorderedReceiptPrefixDoesNotLeakOrConfirm(t *testing.T) {
	value := strings.Repeat("ab", 600)
	args := `{"value":"` + value + `","n":2}`
	fp, multi, ok := toolFingerprint("write", []byte(args))
	if !ok || !multi {
		t.Fatal("missing fingerprint")
	}
	h := ToolReceipts{"call": makeReceipt("write", args, fp, completedResult, multi)}
	next := []byte(`{"n":2,"value":"` + value + `"}`)
	var cur ReceiptCursor
	for i := 1; i <= len(next); i++ {
		if !h.Pending("call", "write", next[:i], &cur) {
			t.Fatal("early release", i)
		}
	}
	if !h.Matches("call", "write", next) {
		t.Fatal("missed equivalent call")
	}
	changed := bytes.Replace(next, []byte("ab"), []byte("ba"), 1)
	if h.Matches("call", "write", changed) {
		t.Fatal("byte counts must not suppress changed arguments")
	}
	if h.Pending("call", "write", bytes.Replace(next, []byte("ab"), []byte("zz"), 1), &ReceiptCursor{}) {
		t.Fatal("known different argument should stream")
	}
}
