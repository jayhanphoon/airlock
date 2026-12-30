package jsonrpc

import "testing"

func TestClassify(t *testing.T) {
	tests := []struct {
		name   string
		line   string
		kind   Kind
		method string
	}{
		{"request string id", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{}}`, KindRequest, "tools/call"},
		{"request numeric id", `{"jsonrpc":"2.0","id":0,"method":"initialize"}`, KindRequest, "initialize"},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, KindNotification, "notifications/initialized"},
		{"response result", `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`, KindResponse, ""},
		{"response error", `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}`, KindResponse, ""},
		{"error response null id", `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`, KindResponse, ""},
		{"surrounding whitespace", "  {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n", KindNotification, "ping"},
		{"not json", `hello`, KindInvalid, ""},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"x"}`, KindInvalid, ""},
		{"no method or result", `{"jsonrpc":"2.0","id":1}`, KindInvalid, ""},
		{"empty", ``, KindInvalid, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify([]byte(tt.line))
			if got.Kind != tt.kind {
				t.Errorf("Kind = %q, want %q", got.Kind, tt.kind)
			}
			if got.Method != tt.method {
				t.Errorf("Method = %q, want %q", got.Method, tt.method)
			}
		})
	}
}

func TestClassifyRequestKeepsRawID(t *testing.T) {
	got := Classify([]byte(`{"jsonrpc":"2.0","id":"abc","method":"m"}`))
	if string(got.ID) != `"abc"` {
		t.Errorf("ID = %s, want \"abc\"", got.ID)
	}
}
