package vanity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nothub/ssh-vanity-mldsa44-ed25519/internal/sshkey"
)

// fp is a real fingerprint, taken from internal/sshkey/testdata/key.
const fp = "Ev4KydOb7gYm8VrSLmuBAVX9/Z08FmokEcLINHNAKaU"

func TestMatch(t *testing.T) {
	tests := []struct {
		text string
		mode Mode
		fold bool
		want bool
	}{
		{"Ev4K", Prefix, false, true},
		{"ev4k", Prefix, false, false},
		{"ev4k", Prefix, true, true},
		{"v4K", Prefix, false, false},
		{"KaU", Suffix, false, true},
		{"kau", Suffix, true, true},
		{"AU", Suffix, false, false},
		{"Z08F", Substring, false, true},
		{"z08f", Substring, false, false},
		{"z08f", Substring, true, true},
		{"/Z0", Substring, false, true},
		{"nope", Substring, false, false},
		{fp, Prefix, false, true},
	}
	for _, tt := range tests {
		p, err := NewPattern([]string{tt.text}, tt.mode, tt.fold, false)
		if err != nil {
			t.Fatalf("NewPattern(%q): %v", tt.text, err)
		}
		if got := p.Match([]byte(fp)); got != tt.want {
			t.Errorf("NewPattern(%q, %d, %t).Match = %t, want %t", tt.text, tt.mode, tt.fold, got, tt.want)
		}
	}
}

func TestNewPatternRejects(t *testing.T) {
	tests := []struct {
		text string
		mode Mode
		fold bool
		why  string
	}{
		{"", Substring, false, "empty"},
		{"ab-c", Substring, false, "not a base64 char"},
		{"abc=", Substring, false, "not a base64 char"},
		{strings.Repeat("A", FingerprintLen+1), Substring, false, "is 44 chars"},
		{"xB", Suffix, false, "can never match"},
		{"xb", Suffix, true, "can never match"},
		{strings.Repeat("A", 42) + "B", Prefix, false, "can never match"},
	}
	for _, tt := range tests {
		_, err := NewPattern([]string{tt.text}, tt.mode, tt.fold, false)
		if err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("NewPattern(%q, %d, %t) error = %v, want containing %q", tt.text, tt.mode, tt.fold, err, tt.why)
		}
	}
}

func TestNoSpecial(t *testing.T) {
	p, err := NewPattern([]string{"Ev4K"}, Prefix, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Match([]byte(fp)) {
		t.Errorf("matched %s, which contains /", fp)
	}
	plain := strings.Replace(fp, "/", "x", 1)
	if !p.Match([]byte(plain)) {
		t.Errorf("did not match %s", plain)
	}
	for _, text := range []string{"a+b", "/"} {
		if _, err := NewPattern([]string{text}, Substring, false, true); err == nil || !strings.Contains(err.Error(), "can never match") {
			t.Errorf("NewPattern(%q) with noSpecial error = %v, want containing %q", text, err, "can never match")
		}
	}
}

func TestNewPatternLastChar(t *testing.T) {
	// "a" (index 26) can't end a fingerprint but "A" (index 0) can.
	if _, err := NewPattern([]string{"xa"}, Suffix, true, false); err != nil {
		t.Errorf("fold suffix %q: %v", "xa", err)
	}
	// substring still has 41 positions that avoid the last char
	if _, err := NewPattern([]string{"xB"}, Substring, false, false); err != nil {
		t.Errorf("substring %q: %v", "xB", err)
	}
}

func TestMatchSeveral(t *testing.T) {
	tests := []struct {
		texts []string
		fold  bool
		want  bool
	}{
		{[]string{"Ev4K", "KaU"}, false, true},
		{[]string{"KaU", "Ev4K"}, false, true},
		{[]string{"ev4k", "kau"}, true, true},
		{[]string{"Ev", "4K"}, false, true},
		{[]string{"Ev4", "4Ky"}, false, false}, // overlap on the 4
		{[]string{"Ev4K", "Ev4K"}, false, false},
		{[]string{"m", "m", "m"}, false, true},
		{[]string{"m", "m", "m", "m"}, false, false},
		{[]string{"Ev4K", "nope"}, false, false},
	}
	for _, tt := range tests {
		p, err := NewPattern(tt.texts, Substring, tt.fold, false)
		if err != nil {
			t.Fatalf("NewPattern(%q): %v", tt.texts, err)
		}
		if got := p.Match([]byte(fp)); got != tt.want {
			t.Errorf("NewPattern(%q, %t).Match = %t, want %t", tt.texts, tt.fold, got, tt.want)
		}
	}
}

func TestNewPatternRejectsSeveral(t *testing.T) {
	tests := []struct {
		texts []string
		mode  Mode
		why   string
	}{
		{nil, Substring, "no pattern"},
		{[]string{"a", ""}, Substring, "empty"},
		{[]string{"a", "b"}, Prefix, "only substring mode"},
		{[]string{"a", "b"}, Suffix, "only substring mode"},
		{[]string{strings.Repeat("A", 40), "abcd"}, Substring, "total 44 chars"},
		{[]string{strings.Repeat("B", 41), "xB"}, Substring, "can never match"},
	}
	for _, tt := range tests {
		_, err := NewPattern(tt.texts, tt.mode, false, false)
		if err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("NewPattern(%q, %d) error = %v, want containing %q", tt.texts, tt.mode, err, tt.why)
		}
	}
}

func TestExpectedAttempts(t *testing.T) {
	// chance that the 42 chars before the last one hold no + or /
	plain := math.Pow(62.0/64, 42)
	tests := []struct {
		text      string
		mode      Mode
		fold      bool
		noSpecial bool
		want      float64
	}{
		{"abc", Prefix, false, false, 64 * 64 * 64},
		{"abc", Prefix, true, false, 32 * 32 * 32},
		{"a1", Prefix, true, false, 32 * 64},
		{"xA", Suffix, false, false, 64 * 16},
		{"xa", Suffix, true, false, 32 * 16},
		{"ab", Substring, false, false, 1 / -math.Expm1(41*math.Log1p(-1.0/(64*64)))},
		{"A", Substring, true, false, 1 / (1 - math.Pow(1-2.0/64, 42)*(1-1.0/16))},
		{"abc", Prefix, false, true, 62 * 62 * 62 / plain},
		{"abc", Prefix, true, true, 31 * 31 * 31 / plain},
		{"xA", Suffix, false, true, 62 * 16 / plain},
		{"ab", Substring, false, true, 1 / -math.Expm1(41*math.Log1p(-1.0/(62*62))) / plain},
	}
	for _, tt := range tests {
		p, err := NewPattern([]string{tt.text}, tt.mode, tt.fold, tt.noSpecial)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.ExpectedAttempts(); math.Abs(got-tt.want) > 1e-9*tt.want {
			t.Errorf("NewPattern(%q, %d, %t, %t).ExpectedAttempts = %g, want %g", tt.text, tt.mode, tt.fold, tt.noSpecial, got, tt.want)
		}
	}
}

// TestExpectedAttemptsSeveral checks the placement counts against a walk
// over every placement.
func TestExpectedAttemptsSeveral(t *testing.T) {
	tests := []struct {
		texts []string
		fold  bool
	}{
		{[]string{"foo", "foo"}, false},
		{[]string{"ab", "c", "ab"}, false},
		{[]string{"xa", "A", "b1"}, true},
		{[]string{"AB", "AB", "AB", "AB"}, false},
		{[]string{strings.Repeat("A", 40), "BCA"}, false},
		{[]string{strings.Repeat("A", 40), "BC"}, false},
	}
	for _, tt := range tests {
		p, err := NewPattern(tt.texts, Substring, tt.fold, false)
		if err != nil {
			t.Fatal(err)
		}
		var logMiss float64
		var walk func(i, start int, used uint64, prob float64)
		walk = func(i, start int, used uint64, prob float64) {
			if i == len(p.texts) {
				logMiss += math.Log1p(-prob)
				return
			}
			text := p.texts[i]
			for pos := start; pos+len(text) <= FingerprintLen; pos++ {
				mask := (uint64(1)<<len(text) - 1) << pos
				if used&mask != 0 {
					continue
				}
				next := 0
				if i+1 < len(p.texts) && string(p.texts[i+1]) == string(text) {
					next = pos + 1
				}
				walk(i+1, next, used|mask, prob*p.prob(text, pos+len(text) == FingerprintLen))
			}
		}
		walk(0, 0, 0, 1)
		want := 1 / -math.Expm1(logMiss)
		if got := p.ExpectedAttempts(); math.Abs(got-want) > 1e-9*want {
			t.Errorf("NewPattern(%q, %t).ExpectedAttempts = %g, want %g", tt.texts, tt.fold, got, want)
		}
	}
}

func TestGrind(t *testing.T) {
	mldsaSeed := make([]byte, sshkey.SeedSize)
	rand.Read(mldsaSeed)
	mldsaPK, err := sshkey.MLDSAPublicKey(mldsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPattern([]string{"ab"}, Prefix, true, false)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Uint64
	seed, err := Grind(t.Context(), mldsaPK, p, 4, &attempts)
	if err != nil {
		t.Fatal(err)
	}
	edPK := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	got := sshkey.Fingerprint(sshkey.PublicBlob(mldsaPK, edPK))
	if !strings.HasPrefix(strings.ToLower(got), "sha256:ab") {
		t.Errorf("fingerprint %s does not match prefix ab", got)
	}
	if attempts.Load() == 0 {
		t.Error("attempts not counted")
	}
}

func TestGrindCancel(t *testing.T) {
	mldsaPK := make([]byte, 1312)
	p, err := NewPattern([]string{strings.Repeat("A", 20)}, Prefix, false, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var attempts atomic.Uint64
	if _, err := Grind(ctx, mldsaPK, p, 2, &attempts); err != context.Canceled {
		t.Errorf("Grind on cancelled ctx = %v, want context.Canceled", err)
	}
}

func BenchmarkSearch(b *testing.B) {
	p, err := NewPattern([]string{strings.Repeat("A", 20)}, Prefix, false, false)
	if err != nil {
		b.Fatal(err)
	}
	mldsaPK := make([]byte, 1312)
	ctx, cancel := context.WithCancel(b.Context())
	var attempts atomic.Uint64
	done := make(chan struct{})
	go func() {
		Grind(ctx, mldsaPK, p, 1, &attempts)
		close(done)
	}()
	b.ResetTimer()
	for attempts.Load() < uint64(b.N) {
	}
	b.StopTimer()
	cancel()
	<-done
}

func TestGrindCancelMidSearch(t *testing.T) {
	p, err := NewPattern([]string{strings.Repeat("A", 20)}, Prefix, false, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var attempts atomic.Uint64
	go func() {
		for attempts.Load() < 10*batch {
			runtime.Gosched()
		}
		cancel()
	}()
	if _, err := Grind(ctx, make([]byte, 1312), p, 12, &attempts); err != context.Canceled {
		t.Fatalf("Grind = %v, want context.Canceled", err)
	}
	// Grind waits for its workers, so the counter must be frozen now.
	n := attempts.Load()
	for range 1000 {
		runtime.Gosched()
	}
	if got := attempts.Load(); got != n {
		t.Errorf("attempts moved from %d to %d after Grind returned", n, got)
	}
}

// FuzzPattern checks Match against a naive reference, and that a rejected
// pattern never matches a real fingerprint. Spaces in text separate
// several patterns.
func FuzzPattern(f *testing.F) {
	f.Add("Ev4K", uint8(0), false, make([]byte, 32), false)
	f.Add("kau", uint8(1), true, make([]byte, 32), false)
	f.Add("xB", uint8(1), false, make([]byte, 32), false)
	f.Add("/+", uint8(2), true, make([]byte, 32), false)
	f.Add("AA A", uint8(2), false, make([]byte, 32), false)
	f.Add("Ev4K", uint8(0), false, make([]byte, 32), true)
	f.Add("a+", uint8(2), false, make([]byte, 32), true)
	f.Fuzz(func(t *testing.T, text string, mode uint8, fold bool, digest []byte, noSpecial bool) {
		texts := strings.Split(text, " ")
		if slices.Contains(texts, "") || len(digest) != 32 {
			t.Skip()
		}
		m := Mode(mode % 3)
		fp := base64.RawStdEncoding.EncodeToString(digest)
		hay := fp
		needles := slices.Clone(texts)
		if fold {
			hay = asciiLower(hay)
			for i := range needles {
				needles[i] = asciiLower(needles[i])
			}
		}
		var want bool
		switch {
		case len(texts) > 1 && m != Substring:
			if _, err := NewPattern(texts, m, fold, noSpecial); err == nil {
				t.Fatalf("mode %d accepted several patterns %q", m, texts)
			}
			return
		case m == Prefix:
			want = strings.HasPrefix(hay, needles[0])
		case m == Suffix:
			want = strings.HasSuffix(hay, needles[0])
		default:
			want = fits(hay, needles, make([]bool, len(hay)))
		}
		if noSpecial && strings.ContainsAny(fp, "+/") {
			want = false
		}

		p, err := NewPattern(texts, m, fold, noSpecial)
		if err != nil {
			if want {
				t.Fatalf("rejected pattern %q (mode %d, fold %t) matches %s: %v", texts, m, fold, fp, err)
			}
			return
		}
		if got := p.Match([]byte(fp)); got != want {
			t.Fatalf("NewPattern(%q, %d, %t).Match(%s) = %t, want %t", texts, m, fold, fp, got, want)
		}
		if e := p.ExpectedAttempts(); !(e >= 1) || math.IsInf(e, 0) {
			t.Fatalf("ExpectedAttempts = %g for accepted pattern %q", e, texts)
		}
	})
}

// fits tries every offset of every needle in hay, skipping covered chars.
func fits(hay string, needles []string, covered []bool) bool {
	if len(needles) == 0 {
		return true
	}
	n := needles[0]
	for pos := 0; pos+len(n) <= len(hay); pos++ {
		if hay[pos:pos+len(n)] != n || slices.Contains(covered[pos:pos+len(n)], true) {
			continue
		}
		for i := range len(n) {
			covered[pos+i] = true
		}
		ok := fits(hay, needles[1:], covered)
		for i := range len(n) {
			covered[pos+i] = false
		}
		if ok {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = toLower(c)
	}
	return string(b)
}
