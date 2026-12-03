package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestCreateKeyFilesRefusesPubSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	path := filepath.Join(dir, "key")
	if err := os.Symlink(target, path+".pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := createKeyFiles(path); err == nil {
		t.Fatal("createKeyFiles through dangling .pub symlink succeeded")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("created the symlink target")
	}
	if _, err := os.Lstat(path); err == nil {
		t.Error("private key file left behind")
	}
}

// A pattern this long would never be found, so returning at all proves the
// path was checked before the search.
const neverFound = "AAAAAAAAAAAAAAAAAAAA"

func TestBadPathFailsBeforeSearch(t *testing.T) {
	dir := t.TempDir()
	readonly := filepath.Join(dir, "ro")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"missing dir": filepath.Join(dir, "missing", "key"),
		"not a dir":   filepath.Join(dir, "ro", "key", "sub"),
	}
	if os.Geteuid() != 0 {
		paths["read-only dir"] = filepath.Join(readonly, "key")
	}
	for name, path := range paths {
		code, _, stderr := runIn(t, "-f", path, neverFound)
		if code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
		if strings.Contains(stderr, "already exists") || strings.Contains(stderr, "searching") {
			t.Errorf("%s: misleading or late error: %s", name, stderr)
		}
	}
}

func TestCancelRemovesKeyFiles(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	err := generate(ctx, []string{"-j", "2", "-f", filepath.Join(dir, "key"), neverFound}, &out, &out)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("generate = %v, want context.Canceled", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("dir has %d entries after cancel, want 0", len(entries))
	}
}

func TestWriteFailureRemovesKeyFiles(t *testing.T) {
	dir := t.TempDir()
	files, err := createKeyFiles(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	files.pub.Close() // makes the second write fail
	if err := files.write([]byte("secret"), []byte("pub")); err == nil {
		t.Fatal("write to closed file succeeded")
	}
	files.discard()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("dir has %d entries after failed write, want 0", len(entries))
	}
}
