// Package vanity searches for ssh-mldsa44-ed25519 keys whose SHA256
// fingerprint matches a pattern.
package vanity

import (
	"bytes"
	"fmt"
	"math"
	"strings"
)

// Mode selects where in the fingerprint a pattern must appear.
type Mode int

// Supported modes.
const (
	Prefix Mode = iota
	Suffix
	Substring
)

// ParseMode parses "prefix", "suffix" or "substring".
func ParseMode(s string) (Mode, error) {
	switch s {
	case "prefix":
		return Prefix, nil
	case "suffix":
		return Suffix, nil
	case "substring":
		return Substring, nil
	}
	return 0, fmt.Errorf("unknown mode %q, want prefix, suffix or substring", s)
}

const (
	alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	// FingerprintLen is the length of an unpadded base64 SHA256 digest.
	FingerprintLen = 43
)

// lastCharOK reports whether c can be the final fingerprint char. The digest
// has 256 bits and 43 base64 chars hold 258, so the final char carries 4
// bits followed by two zero bits.
func lastCharOK(c byte) bool {
	return strings.IndexByte(alphabet, c)%4 == 0
}

// Pattern matches fingerprints, without the "SHA256:" prefix.
type Pattern struct {
	text      []byte
	mode      Mode
	fold      bool
	positions []int // start offsets the pattern can occupy
}

// NewPattern validates text against the base64 alphabet and the fingerprint
// length. fold makes letters match case-insensitively.
func NewPattern(text string, mode Mode, fold bool) (*Pattern, error) {
	if text == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	if len(text) > FingerprintLen {
		return nil, fmt.Errorf("pattern %q is %d chars, a fingerprint has %d", text, len(text), FingerprintLen)
	}
	for i := 0; i < len(text); i++ {
		if strings.IndexByte(alphabet, text[i]) < 0 {
			return nil, fmt.Errorf("pattern %q: %q is not a base64 char (A-Z a-z 0-9 + /)", text, text[i])
		}
	}
	p := &Pattern{text: []byte(text), mode: mode, fold: fold}
	if fold {
		p.text = bytes.ToLower(p.text)
	}

	var candidates []int
	switch mode {
	case Prefix:
		candidates = []int{0}
	case Suffix:
		candidates = []int{FingerprintLen - len(text)}
	case Substring:
		for i := 0; i+len(text) <= FingerprintLen; i++ {
			candidates = append(candidates, i)
		}
	}
	for _, pos := range candidates {
		if pos+len(text) < FingerprintLen || p.lastOK(text[len(text)-1]) {
			p.positions = append(p.positions, pos)
		}
	}
	if len(p.positions) == 0 {
		return nil, fmt.Errorf("pattern %q can never match: the last fingerprint char is one of %s", text, lastChars())
	}
	return p, nil
}

func (p *Pattern) lastOK(c byte) bool {
	for _, v := range p.variants(c) {
		if lastCharOK(v) {
			return true
		}
	}
	return false
}

// variants returns the fingerprint chars that c matches.
func (p *Pattern) variants(c byte) []byte {
	if p.fold && isLetter(c) {
		return []byte{toLower(c), toUpper(c)}
	}
	return []byte{c}
}

func lastChars() string {
	var s []byte
	for i := 0; i < len(alphabet); i += 4 {
		s = append(s, alphabet[i])
	}
	return string(s)
}

// Match reports whether the unpadded base64 fingerprint fp matches.
func (p *Pattern) Match(fp []byte) bool {
	var buf [FingerprintLen]byte
	if p.fold {
		for i, c := range fp {
			buf[i] = toLower(c)
		}
		fp = buf[:len(fp)]
	}
	switch p.mode {
	case Prefix:
		return bytes.HasPrefix(fp, p.text)
	case Suffix:
		return bytes.HasSuffix(fp, p.text)
	default:
		return bytes.Contains(fp, p.text)
	}
}

// ExpectedAttempts estimates the mean number of keys to try. It treats the
// positions as independent, which is close when matches are rare and never
// gives a match probability above 1.
func (p *Pattern) ExpectedAttempts() float64 {
	var logMiss float64 // log P(no position matches)
	for _, pos := range p.positions {
		prob := 1.0
		for i, c := range p.text {
			last := pos+i == FingerprintLen-1
			var choices float64
			for _, v := range p.variants(c) {
				if !last || lastCharOK(v) {
					choices++
				}
			}
			if last {
				prob *= choices / 16
			} else {
				prob *= choices / 64
			}
		}
		logMiss += math.Log1p(-prob)
	}
	// log1p/expm1 keep precision when probabilities are tiny
	return 1 / -math.Expm1(logMiss)
}

func isLetter(c byte) bool { return toLower(c) != toUpper(c) }

func toLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func toUpper(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}
