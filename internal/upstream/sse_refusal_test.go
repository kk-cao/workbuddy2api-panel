package upstream

import (
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

const replyWireText = `{"choices":[{"delta":{"content":"ordinary 401 request illegal 12153"},"finish_reason":"stop"}]}`

func TestReplyWireRefusal(t *testing.T) {
	for _, code := range []int{401, 403, 429, 12153, 11140} {
		nested := fmt.Sprintf(`{"error":{"code":%d,"message":"SYNTHETIC-MARKER"}}`, code)
		plain := fmt.Sprintf(`{"code":"%d","msg":"SYNTHETIC-MARKER"}`, code)
		pretty := "{\r\n  \"error\": {\r\n    \"code\": " + fmt.Sprint(code) + ",\r\n    \"message\": \"SYNTHETIC-MARKER\"\r\n  }\r\n}"
		for _, tc := range []struct {
			name, raw, payload string
			broken             bool
		}{
			{"standard", "data: " + nested + "\n\ndata: [DONE]", nested, false},
			{"bareCode", plain, plain, false},
			{"compact", "data:" + nested + "\r\n\r\ndata:[DONE]", nested, false},
			{"noError", "data: " + plain + "\n\ndata: [DONE]", plain, false},
			{"late", "data:" + replyWireText + "\n\ndata:" + plain, plain, false},
			{"json", nested, nested, false},
			{"multiline", " \n " + pretty, pretty, false},
			{"brokenJSON", pretty, pretty, true},
			{"brokenSSE", "data:" + nested, nested, true},
			{"nestedData", "data:{\"data\":" + nested + "}\n", `{"data":` + nested + `}`, false},
		} {
			t.Run(fmt.Sprintf("%d/%s", code, tc.name), func(t *testing.T) {
				reader := func() io.Reader {
					if tc.broken {
						return io.MultiReader(strings.NewReader(tc.raw), iotest.ErrReader(io.ErrUnexpectedEOF))
					}
					return strings.NewReader(tc.raw)
				}
				w := httptest.NewRecorder()
				var observed []string
				err := StreamHint(w, reader(), nil, WithErrorFrameObserver(func(raw string) { observed = append(observed, raw) }))
				out := w.Body.String()
				if err == nil || len(observed) != 1 || observed[0] != tc.payload || strings.Contains(out, "SYNTHETIC-MARKER") || !strings.Contains(out, `"error"`) || strings.Count(out, "[DONE]") != 1 {
					t.Errorf("stream err=%v observed=%d response=%q", err, len(observed), out)
				}
				if (code == 401 || code == 12153) && !strings.Contains(out, "upstream_auth_failed") {
					t.Error("missing safe auth frame")
				}
				result, err := AggregateChecked(reader(), nil, nil, nil)
				var failure *Error
				if result != nil || !errors.As(err, &failure) || failure.Code != code || failure.Msg != tc.payload {
					t.Errorf("aggregate returned result=%t failure=%v", result != nil, err)
				}
			})
		}
	}
}

func TestReplyWireTruncated(t *testing.T) {
	for _, prefix := range []string{"data:", "data: ", ""} {
		reader := func() io.Reader {
			return io.MultiReader(strings.NewReader(prefix+`{"error":{"code":12153,"message":"SYNTHETIC-MARKER"}`), iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		w := httptest.NewRecorder()
		err := StreamHint(w, reader(), nil, WithErrorFrameObserver(func(string) { t.Error("classified partial data") }))
		if err == nil || strings.Contains(w.Body.String(), "SYNTHETIC-MARKER") {
			t.Errorf("partial stream %q", w.Body.String())
		}
		_, err = AggregateChecked(reader(), nil, nil, nil)
		var failure *Error
		if err == nil || errors.As(err, &failure) {
			t.Errorf("partial aggregate: %v", err)
		}
	}
}

func TestReplyWireIncremental(t *testing.T) {
	const tool = `{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"sample","arguments":"{\"code\":401}"}}]},"finish_reason":"tool_calls"}]}`
	first := "data:" + strings.Replace(replyWireText, "{", `{"error":false,`, 1) + "\n\n"
	rest := "data:" + tool + "\n\ndata:[DONE]\n\n"
	w := httptest.NewRecorder()
	// The first write must already be flushed when the reader asks for more.
	r := io.MultiReader(strings.NewReader(first), replyWireCheck(func() {
		if !w.Flushed || !strings.Contains(w.Body.String(), "ordinary 401") {
			t.Fatal("buffered normal SSE")
		}
	}), strings.NewReader(rest))
	if err := StreamHint(w, r, nil, WithErrorFrameObserver(func(string) { t.Error("false refusal") })); err != nil || !strings.Contains(w.Body.String(), "sample") {
		t.Fatalf("normal stream %v: %s", err, w.Body.String())
	}
	result, err := AggregateChecked(strings.NewReader(first+rest), nil, nil, nil)
	if err != nil || !strings.Contains(fmt.Sprint(result), "sample") || !strings.Contains(fmt.Sprint(result), "ordinary 401") {
		t.Fatalf("normal aggregate %v: %v", err, result)
	}
}

type replyWireCheck func()

func (check replyWireCheck) Read([]byte) (int, error) { check(); return 0, io.EOF }

func TestReplyWireLateFailure(t *testing.T) {
	const prefix = "data: " + replyWireText + "\n\n"
	for _, raw := range []string{
		prefix + `data: {"error":{"code":12153,"message":"SYNTHETIC-MARKER"}`,
		prefix + `data: {"error":{"code":6004,"message":"model limited"}}`,
	} {
		w := httptest.NewRecorder()
		report := StreamReport{ExplicitErrors: true}
		err := StreamHint(w, strings.NewReader(raw), nil, WithStreamReport(&report))
		if err == nil || strings.Contains(w.Body.String(), "SYNTHETIC-MARKER") {
			t.Errorf("stream reported success or leaked data: %v", err)
		}
		result, err := AggregateChecked(strings.NewReader(raw), nil, nil, nil)
		if err == nil || result != nil {
			t.Errorf("aggregate reported success: %v", err)
		}
		if strings.Contains(raw, "SYNTHETIC-MARKER") && !errors.Is(err, ErrStreamRead) {
			t.Error("incomplete late frame was not a read failure")
		}
	}
}

type replyWireClosed struct{ *httptest.ResponseRecorder }

func (replyWireClosed) Write([]byte) (int, error)       { return 0, io.ErrClosedPipe }
func (replyWireClosed) WriteString(string) (int, error) { return 0, io.ErrClosedPipe }

func TestReplyWireClosedPeer(t *testing.T) {
	const payload = `{"code":11140,"msg":"request illegal"}`
	r := io.MultiReader(strings.NewReader("data:"+payload), iotest.ErrReader(io.ErrUnexpectedEOF))
	observed := 0
	err := StreamHint(replyWireClosed{httptest.NewRecorder()}, r, nil, WithErrorFrameObserver(func(raw string) {
		if raw != payload || !IsAccountRestriction(raw) {
			t.Error("lost upstream restriction")
		}
		observed++
	}))
	if !errors.Is(err, io.ErrClosedPipe) || observed != 1 {
		t.Fatalf("err=%v observed=%d", err, observed)
	}
}
