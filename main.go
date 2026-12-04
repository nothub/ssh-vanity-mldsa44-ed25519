package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"os/user"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/nothub/ssh-vanity-mldsa44-ed25519/internal/sshkey"
	"github.com/nothub/ssh-vanity-mldsa44-ed25519/internal/vanity"
)

//go:embed USAGE.txt
var usage string

const name = "ssh-vanity-mldsa44-ed25519"

type usageError struct{ error }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "help":
			fmt.Fprint(stdout, usage)
			return 0
		case "version":
			fmt.Fprintln(stdout, version())
			return 0
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sig atomic.Value
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case s := <-sigs:
			sig.Store(s)
			cancel()
		case <-ctx.Done():
		}
	}()

	err := generate(ctx, args, stdout, stderr)
	var uerr usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &uerr):
		fmt.Fprintf(stderr, "%s: %v\nRun '%s help' for usage.\n", name, err, name)
		return 2
	case errors.Is(err, context.Canceled) && sig.Load() != nil:
		fmt.Fprintf(stderr, "%s: stopped by %v\n", name, sig.Load())
		if sig.Load() == syscall.SIGINT {
			return 130
		}
		return 1
	default:
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
}

func generate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var (
		mode      = "substring"
		fold      bool
		noSpecial bool
		path      = "id_mldsa44_ed25519"
		comment   = defaultComment()
		jobs      = runtime.NumCPU()
		verbose   bool
	)
	fset := flag.NewFlagSet(name, flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	for _, n := range []string{"m", "mode"} {
		fset.StringVar(&mode, n, mode, "")
	}
	for _, n := range []string{"i", "ignore-case"} {
		fset.BoolVar(&fold, n, fold, "")
	}
	fset.BoolVar(&noSpecial, "no-special", noSpecial, "")
	for _, n := range []string{"f", "file"} {
		fset.StringVar(&path, n, path, "")
	}
	for _, n := range []string{"C", "comment"} {
		fset.StringVar(&comment, n, comment, "")
	}
	for _, n := range []string{"j", "jobs"} {
		fset.IntVar(&jobs, n, jobs, "")
	}
	for _, n := range []string{"v", "verbose"} {
		fset.BoolVar(&verbose, n, verbose, "")
	}
	if err := fset.Parse(args); err != nil {
		return usageError{err}
	}
	if fset.NArg() == 0 {
		return usageError{fmt.Errorf("want at least one pattern after the flags")}
	}
	if jobs < 1 {
		return usageError{fmt.Errorf("--jobs %d: want at least 1", jobs)}
	}
	// A newline would let the comment smuggle a second key line into
	// authorized_keys.
	if strings.IndexFunc(comment, unicode.IsControl) >= 0 {
		return usageError{fmt.Errorf("--comment %q contains control characters", comment)}
	}
	m, err := vanity.ParseMode(mode)
	if err != nil {
		return usageError{err}
	}
	pattern, err := vanity.NewPattern(fset.Args(), m, fold, noSpecial)
	if err != nil {
		return usageError{err}
	}
	files, err := createKeyFiles(path)
	if err != nil {
		return err
	}
	defer files.discard()

	mldsaSeed := make([]byte, sshkey.SeedSize)
	rand.Read(mldsaSeed)
	mldsaPK, err := sshkey.MLDSAPublicKey(mldsaSeed)
	if err != nil {
		return err
	}

	expected := pattern.ExpectedAttempts()
	fmt.Fprintf(stderr, "searching with %d workers, ~%.3g attempts expected\n", jobs, expected)
	var attempts atomic.Uint64
	start := time.Now()
	if verbose {
		stop := make(chan struct{})
		defer close(stop)
		go progress(stderr, &attempts, start, expected, stop)
	}
	edSeed, err := vanity.Grind(ctx, mldsaPK, pattern, jobs, &attempts)
	if err != nil {
		return err
	}
	if verbose {
		elapsed := time.Since(start)
		n := attempts.Load()
		fmt.Fprintf(stderr, "found after %d attempts in %s (%.0f/s)\n",
			n, elapsed.Round(time.Millisecond), float64(n)/elapsed.Seconds())
	}

	priv, err := sshkey.MarshalPrivateKey(mldsaSeed, edSeed, comment)
	if err != nil {
		return err
	}
	edPK := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)
	blob := sshkey.PublicBlob(mldsaPK, edPK)
	if err := files.write(priv, sshkey.AuthorizedKey(blob, comment)); err != nil {
		return err
	}

	shown := comment
	if shown == "" {
		shown = "no comment"
	}
	fmt.Fprintf(stdout, "512 %s %s (MLDSA44-ED25519)\n", sshkey.Fingerprint(blob), shown)
	return nil
}

func progress(w io.Writer, attempts *atomic.Uint64, start time.Time, expected float64, stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			n := attempts.Load()
			elapsed := time.Since(start)
			fmt.Fprintf(w, "%d attempts (%.0f%% of expected) in %s, %.0f/s\n",
				n, 100*float64(n)/expected, elapsed.Round(time.Second), float64(n)/elapsed.Seconds())
		}
	}
}

// keyFiles holds both output files from before the search until the key
// is written, so a bad path fails before hours of work instead of after.
type keyFiles struct {
	priv, pub *os.File
	written   bool
}

// createKeyFiles creates both files with O_EXCL, which refuses existing
// files and symlinks, even dangling ones.
func createKeyFiles(path string) (*keyFiles, error) {
	priv, err := createExcl(path, 0o600)
	if err != nil {
		return nil, err
	}
	pub, err := createExcl(path+".pub", 0o644)
	if err != nil {
		priv.Close()
		os.Remove(path)
		return nil, err
	}
	return &keyFiles{priv: priv, pub: pub}, nil
}

func createExcl(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s already exists, pick another path with --file", path)
	}
	if err != nil {
		return nil, fmt.Errorf("creating key file: %w", err)
	}
	return f, nil
}

func (k *keyFiles) write(priv, pub []byte) error {
	for _, w := range []struct {
		f    *os.File
		data []byte
	}{{k.priv, priv}, {k.pub, pub}} {
		if _, err := w.f.Write(w.data); err != nil {
			return fmt.Errorf("writing key: %w", err)
		}
		if err := w.f.Close(); err != nil {
			return fmt.Errorf("writing key: %w", err)
		}
	}
	k.written = true
	return nil
}

// discard removes both files unless write succeeded.
func (k *keyFiles) discard() {
	if k.written {
		return
	}
	for _, f := range []*os.File{k.priv, k.pub} {
		f.Close()
		os.Remove(f.Name())
	}
}

// defaultComment mirrors ssh-keygen's user@host.
func defaultComment() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	host, err := os.Hostname()
	if err != nil {
		return u.Username
	}
	return u.Username + "@" + host
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return "(unknown)"
}
