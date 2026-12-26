package session

import (
	"bytes"
	"encoding/json"
	"sort"
)

// orderToolObjects only permutes whole object members of an already compact,
// valid JSON document. Preserve the original scalar bytes (including numbers,
// escapes and string spaces) and all array positions. Duplicate keys, including
// escaped aliases, make a comparison ambiguous: fall back to exact JSON.
func orderToolObjects(raw []byte) ([]byte, bool) {
	if !bytes.Contains(raw, []byte(",")) || bytes.Count(raw, []byte(":")) < 2 {
		return raw, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var result []byte
	var multi bool
	type member struct {
		key        string
		start, end int
	}
	var visit func(int) bool
	visit = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('['):
			for d.More() {
				if !visit(depth + 1) {
					return false
				}
			}
		case json.Delim('{'):
			start := int(d.InputOffset())
			var members []member
			pos := start
			for d.More() {
				t, err := d.Token()
				key, ok := t.(string)
				if err != nil || !ok || !visit(depth+1) {
					return false
				}
				end := int(d.InputOffset())
				members = append(members, member{key, pos, end})
				pos = end + 1 // skip the comma in compact JSON
			}
			if len(members) > 1 {
				multi = true
				less := func(i, j int) bool { return members[i].key < members[j].key }
				sorted := sort.SliceIsSorted(members, less)
				if !sorted {
					sort.Slice(members, less)
				}
				for i := 1; i < len(members); i++ {
					if members[i].key == members[i-1].key {
						return false
					}
				}
				if !sorted {
					if result == nil {
						result = bytes.Clone(raw)
					}
					// Child objects have already been normalized in result.
					parts := make([]byte, 0, pos-1-start)
					for i, m := range members {
						if i > 0 {
							parts = append(parts, ',')
						}
						parts = append(parts, result[m.start:m.end]...)
					}
					copy(result[start:pos-1], parts)
				}
			}
		default:
			return true
		}
		_, err = d.Token()
		return err == nil
	}
	if !visit(0) {
		return raw, false
	}
	if result != nil {
		return result, multi
	}
	return raw, multi
}
