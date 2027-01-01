package dlp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/jayhanphoon/airlock/internal/jsonrpc"
)

// Every secret literal used in fixtures and tests. None is a live credential;
// they are fake values shaped like real ones. Each must be absent from output.
var fixtureSecrets = []string{
	"Xk92-fakePw77",
	"R3disFakeSecret99",
	"AKIAIOSFODNN7EXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"sk-proj-FAKE0123456789abcdefFAKE0123456789",
	"sk-ant-api03-FAKE0123456789abcdef0123456789ABCDEF",
	"ghp_FAKE0123456789abcdefghijklmnopqrstuv",
	"sk_test_FAKE0123456789abcdef",
	"Zq8Lr3TmV7wXc2NbYk9PdHs4Jf6GaUe1",
	"kN4pQ8vR2mX7wZ9tB5cF1hJ6yL3sD0gA",
	"hunter-but-longer-2026",
	"whsec_FAKE0123456789abcdef",
	"SG.FAKE0123456789abcdefghij",
	"xoxb-1234567890-FAKE0123456789ab",
	"$2b$12$FakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFa",
	"tok_FAKE0123456789abcdefghij",
}

func assertNoSecrets(t *testing.T, out string) {
	t.Helper()
	for _, s := range fixtureSecrets {
		if strings.Contains(out, s) {
			t.Errorf("secret %q leaked into output", s)
		}
	}
}

func TestScrubTextKnownFormats(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		leak  string // must not appear in output
		keeps string // must appear in output (context kept), optional
	}{
		{
			name: "openai project key",
			in:   "key is sk-proj-FAKE0123456789abcdefFAKE0123456789 ok",
			leak: "sk-proj-FAKE0123456789abcdefFAKE0123456789",
		},
		{
			name: "anthropic key is labelled, not treated as generic openai",
			in:   "sk-ant-api03-FAKE0123456789abcdef0123456789ABCDEF",
			leak: "sk-ant-api03-FAKE0123456789abcdef0123456789ABCDEF",
		},
		{
			name: "aws access key id",
			in:   "AKIAIOSFODNN7EXAMPLE",
			leak: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:  "aws secret keeps the key name",
			in:    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			leak:  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			keeps: "aws_secret_access_key",
		},
		{
			name: "github classic token",
			in:   "ghp_FAKE0123456789abcdefghijklmnopqrstuv",
			leak: "ghp_FAKE0123456789abcdefghijklmnopqrstuv",
		},
		{
			name: "github fine-grained token",
			in:   "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuv",
			leak: "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuv",
		},
		{
			name: "stripe secret key",
			in:   "sk_test_FAKE0123456789abcdef",
			leak: "sk_test_FAKE0123456789abcdef",
		},
		{
			name: "stripe webhook secret",
			in:   "whsec_FAKE0123456789abcdef",
			leak: "whsec_FAKE0123456789abcdef",
		},
		{
			name: "slack bot token",
			in:   "xoxb-1234567890-FAKE0123456789ab",
			leak: "xoxb-1234567890-FAKE0123456789ab",
		},
		{
			name: "google api key",
			in:   "AIzaFAKE0123456789abcdefghijklmnopqrsab",
			leak: "AIzaFAKE0123456789abcdefghijklmnopqrsab",
		},
		{
			name:  "bearer token keeps the scheme word",
			in:    "Authorization: Bearer FAKE0123456789abcdefghij",
			leak:  "FAKE0123456789abcdefghij",
			keeps: "Bearer",
		},
		{
			name:  "url password keeps user and host",
			in:    "postgres://billing_app:Xk92-fakePw77@db.internal:5432/billing",
			leak:  "Xk92-fakePw77",
			keeps: "postgres://billing_app:",
		},
		{
			name:  "url with empty user",
			in:    "redis://:R3disFakeSecret99@cache.internal:6379/0",
			leak:  "R3disFakeSecret99",
			keeps: "cache.internal",
		},
		{
			name:  "env assignment keeps the key",
			in:    "DATABASE_PASSWORD=hunter2hunter2",
			leak:  "hunter2hunter2",
			keeps: "DATABASE_PASSWORD=",
		},
		{
			name:  "json-style assignment keeps the key",
			in:    `{"client_secret": "abcd-efgh-ijkl-mnop"}`,
			leak:  "abcd-efgh-ijkl-mnop",
			keeps: `"client_secret"`,
		},
		{
			name:  "yaml-style assignment",
			in:    "auth_token: zzz-long-value-123",
			leak:  "zzz-long-value-123",
			keeps: "auth_token:",
		},
		{
			name: "private key block",
			in:   "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAFAKEFAKE\n-----END RSA PRIVATE KEY-----",
			leak: "MIIEpAIBAAKCAQEAFAKEFAKE",
		},
		{
			name: "openssh private key block",
			in:   "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAFAKE\n-----END OPENSSH PRIVATE KEY-----",
			leak: "b3BlbnNzaC1rZXktdjEAAAAFAKE",
		},
		{
			name: "truncated private key block is still caught",
			in:   "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqFAKE",
			leak: "MIIEvQIBADANBgkqFAKE",
		},
		{
			name: "high-entropy token without a known prefix",
			in:   "session=kN4pQ8vR2mX7wZ9tB5cF1hJ6yL3sD0gA",
			leak: "kN4pQ8vR2mX7wZ9tB5cF1hJ6yL3sD0gA",
		},
		{
			name: "slack incoming webhook URL is redacted whole",
			in:   "post to https://hooks.slack.com/services/T0000000/B0000000/FAKEFAKEFAKEFAKEFAKEFAKE now",
			leak: "https://hooks.slack.com/services/T0000000/B0000000/FAKEFAKEFAKEFAKEFAKEFAKE",
		},
		{
			name: "discord webhook URL is redacted whole",
			in:   "notify https://discord.com/api/webhooks/123456789012345678/FakeTokenAbc_def-GHI",
			leak: "https://discord.com/api/webhooks/123456789012345678/FakeTokenAbc_def-GHI",
		},
		{
			name: "discordapp.com webhook with API version is redacted",
			in:   "https://discordapp.com/api/v10/webhooks/123456789012345678/FakeTokenAbc_def",
			leak: "FakeTokenAbc_def",
		},
		{
			name:  "authorization basic header keeps the header name",
			in:    "Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3M=",
			leak:  "dXNlcjpzdXBlcnNlY3JldHBhc3M=",
			keeps: "Authorization:",
		},
		{
			name:  "authorization basic in JSON",
			in:    `{"headers":{"Authorization": "Basic dXNlcjpzdXBlcnNlY3JldHBhc3M="}}`,
			leak:  "dXNlcjpzdXBlcnNlY3JldHBhc3M=",
			keeps: `"Authorization"`,
		},
		{
			name:  "suffix token key is still redacted",
			in:    "refresh_token: FakeRefreshValue123",
			leak:  "FakeRefreshValue123",
			keeps: "refresh_token:",
		},
		{
			name:  "dotted auth.token key is still redacted",
			in:    `{"auth.token": "FakeAuthValue456"}`,
			leak:  "FakeAuthValue456",
			keeps: `"auth.token"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, n := New().ScrubText(tt.in, true)
			if n == 0 {
				t.Fatalf("nothing redacted in %q", tt.in)
			}
			if strings.Contains(out, tt.leak) {
				t.Errorf("secret %q still present in %q", tt.leak, out)
			}
			if !strings.Contains(out, Marker) {
				t.Errorf("no marker in %q", out)
			}
			if tt.keeps != "" && !strings.Contains(out, tt.keeps) {
				t.Errorf("context %q was removed from %q", tt.keeps, out)
			}
		})
	}
}

func TestNoFalsePositives(t *testing.T) {
	benign := []string{
		"The quick brown fox jumps over the lazy dog.",
		"max_tokens: 4096",
		"tokenizer.encode(text)",
		`{"tokenizer": "gpt2-large"}`, // token is not the end of the key
		`{"token_count": "1234567"}`,  // counts are not credentials
		"token_count: 1234567",
		"token_type: Bearer",
		`{"tokens_used": "9876543"}`,
		"Content-Type: application/json",                  // Authorization-like header names are not Basic auth
		"authorization: none required here",               // not the Basic scheme
		"password: short",                                 // value under 6 chars
		"commit 3f786850e387550fdab836ed7e6dc881de23001b", // git SHA-1
		"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // SHA-256 digest
		"id 123e4567-e89b-12d3-a456-426614174000",                                 // UUID
		"/usr/local/lib/node_modules/@modelcontextprotocol/sdk/dist/index.js",
		"getUserAccountInformationForBilling",
		"2026-12-30T10:00:00Z",
		"hello world 12345 this is plain text",
		Marker,
		"see " + Marker + " for details",
	}
	for _, in := range benign {
		out, n := New().ScrubText(in, true)
		if n != 0 || out != in {
			t.Errorf("false positive: %q -> %q (%d redactions)", in, out, n)
		}
	}
}

func TestScrubTextIsIdempotent(t *testing.T) {
	in := "DATABASE_URL=postgres://billing_app:Xk92-fakePw77@db/x token=sk-proj-FAKE0123456789abcdefFAKE0123456789"
	once, _ := New().ScrubText(in, true)
	twice, n := New().ScrubText(once, true)
	if n != 0 || twice != once {
		t.Errorf("second pass changed output: %q -> %q (%d)", once, twice, n)
	}
}

func TestEnvFileFixture(t *testing.T) {
	raw := readFixture(t, "dotenv.env")
	out, n := New().ScrubText(raw, true)
	if n < 10 {
		t.Errorf("redactions = %d, want at least 10", n)
	}
	assertNoSecrets(t, out)

	inLines := strings.Split(raw, "\n")
	outLines := strings.Split(out, "\n")
	if len(inLines) != len(outLines) {
		t.Fatalf("line count changed: %d -> %d", len(inLines), len(outLines))
	}
	for i, line := range inLines {
		key, _, hasEq := strings.Cut(line, "=")
		if !hasEq || strings.HasPrefix(line, "#") {
			// Comments and blank lines must be untouched.
			if outLines[i] != line {
				t.Errorf("line %d changed: %q -> %q", i+1, line, outLines[i])
			}
			continue
		}
		if !strings.HasPrefix(outLines[i], key+"=") {
			t.Errorf("line %d lost its key: %q", i+1, outLines[i])
		}
	}
	// Non-secret settings must survive.
	for _, keep := range []string{"APP_NAME=invoice-service", "PORT=8080", "MAX_RETRIES=5", "FEATURE_FLAG_NEW_CHECKOUT=true"} {
		if !strings.Contains(out, keep) {
			t.Errorf("non-secret %q was altered", keep)
		}
	}
}

func TestConfigJSONFixtureStaysValidAndStructured(t *testing.T) {
	raw := readFixture(t, "config.json")
	msg := responseWithText(t, raw)

	out, n := New().ScrubMessage(msg)
	if n == 0 {
		t.Fatal("no redactions in config fixture")
	}
	assertNoSecrets(t, string(out))

	// The text field is itself JSON. Parse it back and check structure.
	cfg := unwrapText(t, out)
	db := cfg["database"].(map[string]any)
	if db["password"] != Marker {
		t.Errorf("database.password = %v, want marker", db["password"])
	}
	if db["host"] != "db.internal" {
		t.Errorf("database.host altered: %v", db["host"])
	}
	stripe := cfg["integrations"].(map[string]any)["stripe"].(map[string]any)
	if stripe["apiKey"] != Marker {
		t.Errorf("stripe.apiKey = %v, want marker", stripe["apiKey"])
	}
	if cfg["maxTokens"] != json.Number("4096") {
		t.Errorf("maxTokens = %v (%T), want 4096 number", cfg["maxTokens"], cfg["maxTokens"])
	}
	if cfg["port"] != json.Number("8080") || cfg["debug"] != false {
		t.Errorf("scalar types changed: port=%v debug=%v", cfg["port"], cfg["debug"])
	}
	tags := cfg["tags"].([]any)
	if len(tags) != 2 || tags[1] != "eu-west-1" {
		t.Errorf("tags altered: %v", tags)
	}
}

func TestDBRowsFixtureScrubsColumnsKeepsRows(t *testing.T) {
	raw := readFixture(t, "db_rows.json")
	msg := responseWithText(t, raw)

	out, n := New().ScrubMessage(msg)
	if n == 0 {
		t.Fatal("no redactions in rows fixture")
	}
	assertNoSecrets(t, string(out))

	rows := unwrapTextArray(t, out)
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	r1 := rows[0]
	if r1["email"] != "ana@example.com" || r1["created_at"] != "2026-12-30T10:00:00Z" {
		t.Errorf("ordinary columns altered: %v", r1)
	}
	if r1["amount"] != json.Number("1999.50") {
		t.Errorf("amount = %v, want 1999.50", r1["amount"])
	}
	if r1["password_hash"] != Marker || r1["session_id"] != Marker {
		t.Errorf("sensitive columns not redacted: %v", r1)
	}
	r2 := rows[1]
	if r2["password_hash"] != nil || r2["session_id"] != nil {
		t.Errorf("null columns should stay null: %v", r2)
	}
	if r2["api_token"] != Marker {
		t.Errorf("api_token = %v, want marker", r2["api_token"])
	}
}

func TestPrivateKeyInJSONStaysValid(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAFAKE\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ\n-----END OPENSSH PRIVATE KEY-----"
	msg := responseWithText(t, "deploy key:\n"+key+"\n")

	out, n := New().ScrubMessage(msg)
	if n != 1 {
		t.Fatalf("redactions = %d, want 1", n)
	}
	if strings.Contains(string(out), "b3BlbnNzaC1") {
		t.Errorf("key material leaked: %s", out)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
}

func TestScrubMessageKeepsEnvelope(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":"req-42","result":{"content":[{"type":"text","text":"token=sk-proj-FAKE0123456789abcdefFAKE0123456789"}],"isError":false}}` + "\n")

	out, n := New().ScrubMessage(line)
	if n == 0 {
		t.Fatal("nothing redacted")
	}
	if !strings.HasSuffix(string(out), "\n") {
		t.Error("trailing newline dropped")
	}
	var v struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if v.JSONRPC != "2.0" || string(v.ID) != `"req-42"` || v.Result.IsError {
		t.Errorf("envelope changed: %+v", v)
	}
	if !strings.Contains(v.Result.Content[0].Text, Marker) {
		t.Errorf("text not redacted: %q", v.Result.Content[0].Text)
	}
}

func TestScrubMessageUnchangedIsByteIdentical(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"result":{"text":"  spaced   <html> & \u00e9 ","n":1.0}}` + "\n")
	out, n := New().ScrubMessage(line)
	if n != 0 {
		t.Fatalf("redactions = %d, want 0", n)
	}
	if string(out) != string(line) {
		t.Errorf("clean message was re-encoded:\n got %q\nwant %q", out, line)
	}
}

func TestScrubMessagePreservesEscapesWhenRedacting(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"result":{"text":"<a href=\"x\">&amp;</a> password=hunter2hunter2"}}`)
	out, n := New().ScrubMessage(line)
	if n != 1 {
		t.Fatalf("redactions = %d, want 1", n)
	}
	if !strings.Contains(string(out), `<a href=\"x\">&amp;</a>`) {
		t.Errorf("HTML characters were escaped or lost: %s", out)
	}
	if strings.Contains(string(out), "hunter2hunter2") {
		t.Error("secret leaked")
	}
}

func TestImageAndBlobDataNotEntropyScrubbed(t *testing.T) {
	// A real 1x1 PNG. It looks random, so the entropy scanner would flag it
	// if binary fields were not exempt.
	png := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

	imageMsg := []byte(`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"image","mimeType":"image/png","data":"` + png + `"}]}}`)
	out, n := New().ScrubMessage(imageMsg)
	if n != 0 || !strings.Contains(string(out), png) {
		t.Errorf("image data was altered (%d redactions): %s", n, out)
	}

	blobMsg := []byte(`{"jsonrpc":"2.0","id":4,"result":{"contents":[{"uri":"file:///x.png","mimeType":"image/png","blob":"` + png + `"}]}}`)
	out, n = New().ScrubMessage(blobMsg)
	if n != 0 || !strings.Contains(string(out), png) {
		t.Errorf("blob was altered (%d redactions): %s", n, out)
	}
}

func TestFilterScope(t *testing.T) {
	secret := `{"jsonrpc":"2.0","id":%d,"result":{"text":"password=hunter2hunter2"}}` + "\n"
	secretLine := func(id int) []byte { return []byte(strings.Replace(secret, "%d", itoa(id), 1)) }

	s := New()
	tests := []struct {
		name     string
		kind     jsonrpc.Kind
		method   string
		line     []byte
		scrubbed bool
	}{
		{"tools/call response is scrubbed", jsonrpc.KindResponse, "tools/call", secretLine(1), true},
		{"resources/read response is scrubbed", jsonrpc.KindResponse, "resources/read", secretLine(2), true},
		{"unknown-request response fails closed", jsonrpc.KindResponse, "", secretLine(3), true},
		{"tools/list response is out of scope", jsonrpc.KindResponse, "tools/list", secretLine(4), false},
		{"server request passes through", jsonrpc.KindRequest, "sampling/createMessage", secretLine(5), false},
		{"notification passes through", jsonrpc.KindNotification, "notifications/message", secretLine(6), false},
		{"invalid json fails closed", jsonrpc.KindInvalid, "", []byte("oops password=hunter2hunter2\n"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _ := s.Filter(tt.kind, tt.method, tt.line)
			changed := string(out) != string(tt.line)
			if changed != tt.scrubbed {
				t.Errorf("changed = %v, want %v\n got: %s", changed, tt.scrubbed, out)
			}
			if tt.scrubbed && strings.Contains(string(out), "hunter2hunter2") {
				t.Error("secret leaked")
			}
		})
	}
}

func TestStatsCountRedactionsByRule(t *testing.T) {
	s := New()
	s.ScrubText("ghp_FAKE0123456789abcdefghijklmnopqrstuv and AKIAIOSFODNN7EXAMPLE", true)
	counts := s.Counts()
	if counts["github_token"] != 1 || counts["aws_access_key_id"] != 1 {
		t.Errorf("counts = %v", counts)
	}
	if s.Total() != 2 {
		t.Errorf("Total = %d, want 2", s.Total())
	}
	// Counts returns a copy.
	counts["github_token"] = 99
	if s.Counts()["github_token"] != 1 {
		t.Error("Counts exposed internal state")
	}
}

func TestLooksRandom(t *testing.T) {
	random := []string{
		"kN4pQ8vR2mX7wZ9tB5cF1hJ6yL3sD0gA", // mixed base62
		"Zq8Lr3TmV7wXc2NbYk9PdHs4Jf6GaUe1",
		"9f8e7d6c5b4a39281706f5e4d3c2b1a0", // 32 hex, not a known digest length
	}
	ordinary := []string{
		"getUserAccountInformationForBilling",      // no digit
		"aaaaaaaaaaaaaaaaaaaaaaaa1",                // repetitive: low entropy           // low entropy
		"3f786850e387550fdab836ed7e6dc881de23001b", // git SHA-1
		"123e4567-e89b-12d3-a456-426614174000",     // UUID
		"short1",
	}
	for _, s := range random {
		if !LooksRandom(s) {
			t.Errorf("LooksRandom(%q) = false, want true", s)
		}
	}
	for _, s := range ordinary {
		if LooksRandom(s) {
			t.Errorf("LooksRandom(%q) = true, want false", s)
		}
	}
}

func TestShannonEntropy(t *testing.T) {
	if h := shannonEntropy("aaaa"); h != 0 {
		t.Errorf("entropy of constant string = %v, want 0", h)
	}
	if h := shannonEntropy("abcd"); h < 1.99 || h > 2.01 {
		t.Errorf("entropy of 4 distinct chars = %v, want 2", h)
	}
	if h := shannonEntropy(""); h != 0 {
		t.Errorf("entropy of empty = %v, want 0", h)
	}
}

// --- helpers ---------------------------------------------------------------

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(b)
}

// responseWithText wraps text in a tools/call-style JSON-RPC response.
func responseWithText(t *testing.T, text string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": text}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(body, '\n')
}

// unwrapText parses a response built by responseWithText and returns the
// text field as a JSON object.
func unwrapText(t *testing.T, msg []byte) map[string]any {
	t.Helper()
	text := extractText(t, msg)
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("text is not valid JSON after scrubbing: %v\n%s", err, text)
	}
	return v
}

func unwrapTextArray(t *testing.T, msg []byte) []map[string]any {
	t.Helper()
	text := extractText(t, msg)
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v []map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("text is not a valid JSON array after scrubbing: %v\n%s", err, text)
	}
	return v
}

func extractText(t *testing.T, msg []byte) string {
	t.Helper()
	var env struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(msg, &env); err != nil {
		t.Fatalf("envelope is not valid JSON: %v\n%s", err, msg)
	}
	return env.Result.Content[0].Text
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
