package vanity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"math"
	"runtime"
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
		p, err := NewPattern(tt.text, tt.mode, tt.fold)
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
		_, err := NewPattern(tt.text, tt.mode, tt.fold)
		if err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("NewPattern(%q, %d, %t) error = %v, want containing %q", tt.text, tt.mode, tt.fold, err, tt.why)
		}
	}
}

func TestNewPatternLastChar(t *testing.T) {
	// "a" (index 26) can't end a fingerprint but "A" (index 0) can.
	if _, err := NewPattern("xa", Suffix, true); err != nil {
		t.Errorf("fold suffix %q: %v", "xa", err)
	}
	// substring still has 41 positions that avoid the last char
	if _, err := NewPattern("xB", Substring, false); err != nil {
		t.Errorf("substring %q: %v", "xB", err)
	}
}

func TestExpectedAttempts(t *testing.T) {
	tests := []struct {
		text string
		mode Mode
		fold bool
		want float64
	}{
		{"abc", Prefix, false, 64 * 64 * 64},
		{"abc", Prefix, true, 32 * 32 * 32},
		{"a1", Prefix, true, 32 * 64},
		{"xA", Suffix, false, 64 * 16},
		{"xa", Suffix, true, 32 * 16},
		{"ab", Substring, false, 1 / -math.Expm1(41*math.Log1p(-1.0/(64*64)))},
		{"A", Substring, true, 1 / (1 - math.Pow(1-2.0/64, 42)*(1-1.0/16))},
	}
	for _, tt := range tests {
		p, err := NewPattern(tt.text, tt.mode, tt.fold)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.ExpectedAttempts(); math.Abs(got-tt.want) > 1e-9*tt.want {
			t.Errorf("NewPattern(%q, %d, %t).ExpectedAttempts = %g, want %g", tt.text, tt.mode, tt.fold, got, tt.want)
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
	p, err := NewPattern("ab", Prefix, true)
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
	p, err := NewPattern(strings.Repeat("A", 20), Prefix, false)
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
	p, err := NewPattern(strings.Repeat("A", 20), Prefix, false)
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
	p, err := NewPattern(strings.Repeat("A", 20), Prefix, false)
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
// pattern never matches a real fingerprint.
func FuzzPattern(f *testing.F) {
	f.Add("Ev4K", uint8(0), false, make([]byte, 32))
	f.Add("kau", uint8(1), true, make([]byte, 32))
	f.Add("xB", uint8(1), false, make([]byte, 32))
	f.Add("/+", uint8(2), true, make([]byte, 32))
	f.Fuzz(func(t *testing.T, text string, mode uint8, fold bool, digest []byte) {
		if text == "" || len(digest) != 32 {
			t.Skip()
		}
		m := Mode(mode % 3)
		fp := base64.RawStdEncoding.EncodeToString(digest)
		hay, needle := fp, text
		if fold {
			hay, needle = asciiLower(hay), asciiLower(needle)
		}
		var want bool
		switch m {
		case Prefix:
			want = strings.HasPrefix(hay, needle)
		case Suffix:
			want = strings.HasSuffix(hay, needle)
		case Substring:
			want = strings.Contains(hay, needle)
		}

		p, err := NewPattern(text, m, fold)
		if err != nil {
			if want {
				t.Fatalf("rejected pattern %q (mode %d, fold %t) matches %s: %v", text, m, fold, fp, err)
			}
			return
		}
		if got := p.Match([]byte(fp)); got != want {
			t.Fatalf("NewPattern(%q, %d, %t).Match(%s) = %t, want %t", text, m, fold, fp, got, want)
		}
		if e := p.ExpectedAttempts(); !(e >= 1) || math.IsInf(e, 0) {
			t.Fatalf("ExpectedAttempts = %g for accepted pattern %q", e, text)
		}
	})
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = toLower(c)
	}
	return string(b)
}
