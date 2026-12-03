package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func runIn(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"-j", "2"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRejectsControlCharsInComment(t *testing.T) {
	for _, c := range []string{"a\nssh-ed25519 AAAA evil", "a\rb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb"} {
		path := filepath.Join(t.TempDir(), "key")
		code, _, stderr := runIn(t, "-C", c, "-f", path, "A")
		if code != 2 {
			t.Errorf("comment %q: exit %d, want 2 (stderr: %s)", c, code, stderr)
		}
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("comment %q: key file was written", c)
		}
	}
}
