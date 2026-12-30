package dlp

import (
	"math"
	"regexp"
	"strings"
)

// Thresholds for the entropy scanner. They are deliberately conservative:
// a false positive hides some text from the LLM, while a false negative leaks
// a key. The named-pattern rules cover well-known formats, so entropy only
// has to catch unknown random strings.
const (
	minTokenLen       = 20  // shorter random strings are too often identifiers
	mixedEntropyFloor = 4.0 // bits per char, for base62/base64-style tokens
	hexEntropyFloor   = 3.0 // bits per char, for hex-only tokens (max is 4.0)
	hexMinLen         = 32  // hex tokens shorter than this are too often hashes
)

// tokenRe finds candidate secrets: runs of key-like characters, plus up to
// two trailing '=' for base64 padding.
var tokenRe = regexp.MustCompile(`[A-Za-z0-9+/_\-]{20,}={0,2}`)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// scrubHighEntropy replaces every high-entropy token in in with Marker. It
// returns the new string and the number of tokens replaced.
func scrubHighEntropy(in string) (string, int) {
	locs := tokenRe.FindAllStringIndex(in, -1)
	if len(locs) == 0 {
		return in, 0
	}
	var b strings.Builder
	last, n := 0, 0
	for _, loc := range locs {
		if !LooksRandom(in[loc[0]:loc[1]]) {
			continue
		}
		b.WriteString(in[last:loc[0]])
		b.WriteString(Marker)
		last = loc[1]
		n++
	}
	if n == 0 {
		return in, 0
	}
	b.WriteString(in[last:])
	return b.String(), n
}

// LooksRandom reports whether tok looks like a random secret rather than
// ordinary text. Exported so tests and future callers can check single tokens.
func LooksRandom(tok string) bool {
	core := strings.TrimRight(tok, "=")
	if len(core) < minTokenLen || uuidRe.MatchString(core) {
		return false
	}

	var hasDigit, hasLetter, allHex bool
	allHex = true
	for i := 0; i < len(core); i++ {
		c := core[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
			if !isHexLetter(c) {
				allHex = false
			}
		default:
			allHex = false
		}
	}
	if !hasDigit || !hasLetter {
		return false
	}

	h := shannonEntropy(core)
	if allHex {
		// 40 and 64 hex chars are git SHA-1 and SHA-256 digests, which show up
		// constantly in tool output. Named-pattern rules still catch real keys.
		if len(core) == 40 || len(core) == 64 {
			return false
		}
		return len(core) >= hexMinLen && h >= hexEntropyFloor
	}
	return h >= mixedEntropyFloor
}

func isHexLetter(c byte) bool {
	return (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// shannonEntropy returns the Shannon entropy of s in bits per character.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
