// Package dlp redacts secrets from server -> client MCP messages before they
// reach the LLM. It replaces each secret with Marker and keeps the JSON-RPC
// envelope valid.
package dlp

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/jayhanphoon/airlock/internal/jsonrpc"
)

// scopedMethods are the request methods whose responses are scrubbed.
// Responses to any other method pass through unchanged.
var scopedMethods = map[string]bool{
	"tools/call":     true,
	"resources/read": true,
}

// highEntropyRule is the stats name for entropy-based redactions.
const highEntropyRule = "high_entropy"

// Scrubber redacts secrets and counts what it removed. It is safe for
// concurrent use.
type Scrubber struct {
	mu     sync.Mutex
	counts map[string]int
}

// New returns a Scrubber with empty statistics.
func New() *Scrubber {
	return &Scrubber{counts: make(map[string]int)}
}

// Counts returns a copy of the number of redactions per rule.
func (s *Scrubber) Counts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.counts))
	for k, v := range s.counts {
		out[k] = v
	}
	return out
}

// Total returns the total number of redactions so far.
func (s *Scrubber) Total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, v := range s.counts {
		total += v
	}
	return total
}

func (s *Scrubber) record(name string, n int) {
	if n == 0 {
		return
	}
	s.mu.Lock()
	s.counts[name] += n
	s.mu.Unlock()
}

// Filter implements proxy.Filter for server -> client messages.
//
//   - Responses to scopedMethods are scrubbed. A response whose request is
//     unknown (method == "") is also scrubbed, because failing open there would
//     let a secret through.
//   - Responses to other methods pass through unchanged.
//   - Lines that are not valid JSON-RPC are scrubbed as raw text (fail closed).
//   - Requests and notifications pass through. Their params are not yet scanned;
//     see CLAUDE.md.
func (s *Scrubber) Filter(kind jsonrpc.Kind, method string, line []byte) ([]byte, int) {
	switch kind {
	case jsonrpc.KindResponse:
		if method != "" && !scopedMethods[method] {
			return line, 0
		}
		return s.ScrubMessage(line)
	case jsonrpc.KindInvalid:
		return s.scrubRaw(line)
	default:
		return line, 0
	}
}

// ScrubMessage redacts secrets from the result and error of one JSON-RPC
// message. The JSON is parsed and only string values are changed, so the
// output is always valid JSON. If nothing is redacted, line is returned
// unchanged. A trailing newline is kept.
func (s *Scrubber) ScrubMessage(line []byte) ([]byte, int) {
	body := bytes.TrimRight(line, "\r\n")
	tail := line[len(body):]

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return s.scrubRaw(line)
	}
	if _, err := dec.Token(); err != io.EOF {
		return s.scrubRaw(line) // trailing data after the first JSON value
	}

	total := 0
	obj, isObj := root.(map[string]any)
	if isObj {
		for _, key := range []string{"result", "error"} {
			if val, ok := obj[key]; ok {
				var n int
				obj[key], n = s.walk(val, false)
				total += n
			}
		}
	} else {
		// Not an object (for example a batch array): scrub everything.
		root, total = s.walk(root, false)
	}
	if total == 0 {
		return line, 0
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "<", ">" and "&" readable as they were
	if err := enc.Encode(root); err != nil {
		// Re-encoding a value that was just decoded should not fail; if it
		// does, fail closed rather than forwarding the original.
		return s.scrubRaw(line)
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return append(out, tail...), total
}

// walk returns v with every secret string replaced, and the number of
// replacements. binary is true for fields holding encoded binary data
// (image/audio "data", resource "blob"). Those get only the named-pattern
// rules, not the entropy scanner, because base64 looks random by design.
func (s *Scrubber) walk(v any, binary bool) (any, int) {
	switch t := v.(type) {
	case string:
		out, n := s.ScrubText(t, !binary)
		return out, n
	case []any:
		total := 0
		for i := range t {
			var n int
			t[i], n = s.walk(t[i], false)
			total += n
		}
		return t, total
	case map[string]any:
		kind, _ := t["type"].(string)
		isBinaryContent := kind == "image" || kind == "audio"
		total := 0
		for k, val := range t {
			bin := k == "blob" || (k == "data" && isBinaryContent)
			var n int
			t[k], n = s.walk(val, bin)
			total += n
		}
		return t, total
	default:
		return v, 0
	}
}

// ScrubText returns in with secrets replaced by Marker, and the number of
// replacements. withEntropy enables the high-entropy scanner in addition to the
// named-pattern rules.
func (s *Scrubber) ScrubText(in string, withEntropy bool) (string, int) {
	total := 0
	for _, r := range rules {
		out, n := r.apply(in)
		if n > 0 {
			in = out
			total += n
			s.record(r.name, n)
		}
	}
	if withEntropy {
		out, n := scrubHighEntropy(in)
		if n > 0 {
			in = out
			total += n
			s.record(highEntropyRule, n)
		}
	}
	return in, total
}

// scrubRaw applies text scrubbing to a whole line that is not valid JSON.
func (s *Scrubber) scrubRaw(line []byte) ([]byte, int) {
	out, n := s.ScrubText(string(line), true)
	if n == 0 {
		return line, 0
	}
	return []byte(out), n
}

// apply replaces each match of the rule (or its capture group) with Marker.
// Matches that already contain Marker are skipped.
func (r rule) apply(in string) (string, int) {
	locs := r.re.FindAllStringSubmatchIndex(in, -1)
	if len(locs) == 0 {
		return in, 0
	}
	var b strings.Builder
	last, n := 0, 0
	for _, loc := range locs {
		start, end := loc[2*r.group], loc[2*r.group+1]
		if start < 0 || strings.Contains(in[start:end], Marker) {
			continue
		}
		b.WriteString(in[last:start])
		b.WriteString(Marker)
		last = end
		n++
	}
	if n == 0 {
		return in, 0
	}
	b.WriteString(in[last:])
	return b.String(), n
}
