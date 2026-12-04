// Package vanity searches for ssh-mldsa44-ed25519 keys whose SHA256
// fingerprint matches a pattern.
package vanity

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"slices"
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

// specials are the base64 chars that noSpecial excludes. Neither can be
// the last fingerprint char, see lastCharOK.
const specials = "+/"

// Pattern matches fingerprints, without the "SHA256:" prefix.
type Pattern struct {
	texts     [][]byte // equal texts sit next to each other
	mode      Mode
	fold      bool
	noSpecial bool
	classes   []class
}

// class groups the placements of the texts in a fingerprint that share one
// match probability.
type class struct {
	count, prob float64
}

// NewPattern validates texts against the base64 alphabet and the fingerprint
// length. Only substring mode takes several texts, which must then all
// appear, in any order and without overlapping. fold makes letters match
// case-insensitively. noSpecial rejects fingerprints that contain + or /.
func NewPattern(texts []string, mode Mode, fold, noSpecial bool) (*Pattern, error) {
	if len(texts) == 0 {
		return nil, fmt.Errorf("no pattern")
	}
	if len(texts) > 1 && mode != Substring {
		return nil, fmt.Errorf("only substring mode takes several patterns, got %d", len(texts))
	}
	p := &Pattern{mode: mode, fold: fold, noSpecial: noSpecial}
	total := 0
	for _, text := range texts {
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
		if noSpecial && strings.ContainsAny(text, specials) {
			return nil, fmt.Errorf("pattern %q can never match: it contains + or / and those are excluded", text)
		}
		t := []byte(text)
		if fold {
			t = bytes.ToLower(t)
		}
		p.texts = append(p.texts, t)
		total += len(text)
	}
	if total > FingerprintLen {
		return nil, fmt.Errorf("%s total %d chars, a fingerprint has %d", quote(texts), total, FingerprintLen)
	}
	// Longest first, so Match rejects on the rarest text.
	slices.SortFunc(p.texts, func(a, b []byte) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return bytes.Compare(a, b)
	})

	switch mode {
	case Prefix:
		p.addClass(1, p.prob(p.texts[0], len(p.texts[0]) == FingerprintLen))
	case Suffix:
		p.addClass(1, p.prob(p.texts[0], true))
	case Substring:
		p.substringClasses(FingerprintLen - total)
	}
	if len(p.classes) == 0 {
		return nil, fmt.Errorf("%s can never match: the last fingerprint char is one of %s", quote(texts), lastChars())
	}
	return p, nil
}

// substringClasses splits the placements into those that leave the last
// fingerprint char free and, per distinct text, those where that text ends
// on it. free is the number of chars no text covers.
func (p *Pattern) substringClasses(free int) {
	var texts [][]byte
	var counts []int
	inner := 1.0 // match probability of a placement that leaves the last char free
	for _, t := range p.texts {
		if len(texts) > 0 && bytes.Equal(texts[len(texts)-1], t) {
			counts[len(counts)-1]++
		} else {
			texts = append(texts, t)
			counts = append(counts, 1)
		}
		inner *= p.prob(t, false)
	}
	if free > 0 {
		p.addClass(arrangements(free-1, counts), inner)
	}
	for i, t := range texts {
		counts[i]--
		p.addClass(arrangements(free, counts), inner/p.prob(t, false)*p.prob(t, true))
		counts[i]++
	}
}

// arrangements counts the orders of free uncovered chars and the texts,
// where counts holds how often each distinct text occurs and equal texts
// are interchangeable: (free+n)! / (free! * counts[0]! * counts[1]! ...).
func arrangements(free int, counts []int) float64 {
	a, n := 1.0, free
	for _, c := range counts {
		for i := 1; i <= c; i++ {
			n++
			a = a * float64(n) / float64(i)
		}
	}
	return a
}

func (p *Pattern) addClass(count, prob float64) {
	if prob > 0 {
		p.classes = append(p.classes, class{count, prob})
	}
}

// prob returns the chance that text matches at one position, which only
// depends on whether the text ends on the last fingerprint char. With
// noSpecial it is conditioned on the fingerprint holding no + or /, so the
// chars before the last one take 62 values instead of 64.
func (p *Pattern) prob(text []byte, atEnd bool) float64 {
	inner := 64.0
	if p.noSpecial {
		inner -= float64(len(specials))
	}
	prob := 1.0
	for i, c := range text {
		last := atEnd && i == len(text)-1
		var choices float64
		for _, v := range p.variants(c) {
			if !last || lastCharOK(v) {
				choices++
			}
		}
		if last {
			prob *= choices / 16
		} else {
			prob *= choices / inner
		}
	}
	return prob
}

func quote(texts []string) string {
	if len(texts) == 1 {
		return fmt.Sprintf("pattern %q", texts[0])
	}
	return fmt.Sprintf("patterns %q", texts)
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
	// The texts reject almost every fp, so they run first.
	return p.matchTexts(fp) && !(p.noSpecial && bytes.ContainsAny(fp, specials))
}

func (p *Pattern) matchTexts(fp []byte) bool {
	var buf [FingerprintLen]byte
	if p.fold {
		for i, c := range fp {
			buf[i] = toLower(c)
		}
		fp = buf[:len(fp)]
	}
	switch p.mode {
	case Prefix:
		return bytes.HasPrefix(fp, p.texts[0])
	case Suffix:
		return bytes.HasSuffix(fp, p.texts[0])
	}
	for _, t := range p.texts {
		if !bytes.Contains(fp, t) {
			return false
		}
	}
	return len(p.texts) == 1 || p.place(fp, 0, 0, 0)
}

// place reports whether texts[i:] fit into fp, from offset start on, without
// covering the chars set in used. A text equal to the previous one only
// tries offsets after it, since swapping the two changes nothing.
func (p *Pattern) place(fp []byte, i, start int, used uint64) bool {
	if i == len(p.texts) {
		return true
	}
	t := p.texts[i]
	for pos := start; pos+len(t) <= len(fp); pos++ {
		mask := (uint64(1)<<len(t) - 1) << pos
		if used&mask != 0 || !bytes.Equal(fp[pos:pos+len(t)], t) {
			continue
		}
		next := 0
		if i+1 < len(p.texts) && bytes.Equal(p.texts[i+1], t) {
			next = pos + len(t)
		}
		if p.place(fp, i+1, next, used|mask) {
			return true
		}
	}
	return false
}

// ExpectedAttempts estimates the mean number of keys to try. It treats the
// placements as independent, which is close when matches are rare and never
// gives a match probability above 1.
func (p *Pattern) ExpectedAttempts() float64 {
	var logMiss float64 // log P(no placement matches)
	for _, c := range p.classes {
		logMiss += c.count * math.Log1p(-c.prob)
	}
	// log1p/expm1 keep precision when probabilities are tiny
	hit := -math.Expm1(logMiss)
	if p.noSpecial {
		hit *= math.Pow(1-float64(len(specials))/64, FingerprintLen-1)
	}
	return 1 / hit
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
