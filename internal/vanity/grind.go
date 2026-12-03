package vanity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/nothub/ssh-vanity-mldsa44-ed25519/internal/sshkey"
)

// batch is how many attempts a worker makes between counter updates and
// cancellation checks.
const batch = 256

// Grind searches Ed25519 seeds until the fingerprint of the composite key
// with mldsaPK matches p. The ML-DSA-44 half stays fixed, so its 1312 bytes
// are hashed once and each attempt costs one Ed25519 keygen plus the hash of
// the last 91 blob bytes. Grind adds every attempt to attempts and returns
// ctx.Err() if ctx ends first.
func Grind(ctx context.Context, mldsaPK []byte, p *Pattern, workers int, attempts *atomic.Uint64) ([]byte, error) {
	blob := sshkey.PublicBlob(mldsaPK, make([]byte, ed25519.PublicKeySize))
	h := sha256.New()
	h.Write(blob[:sshkey.Ed25519Offset])
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("saving hash state: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := make(chan []byte, 1)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			seed, err := search(ctx, state, p, attempts)
			if err != nil {
				errs <- err
				cancel()
				return
			}
			if seed != nil {
				select {
				case found <- seed:
				default:
				}
				cancel()
			}
		})
	}
	wg.Wait()

	select {
	case seed := <-found:
		return seed, nil
	default:
	}
	select {
	case err := <-errs:
		return nil, err
	default:
	}
	return nil, ctx.Err()
}

func search(ctx context.Context, state []byte, p *Pattern, attempts *atomic.Uint64) ([]byte, error) {
	h := sha256.New()
	restore := h.(encoding.BinaryUnmarshaler)
	var (
		seed [ed25519.SeedSize]byte
		sum  [sha256.Size]byte
		fp   [FingerprintLen]byte
	)
	for {
		if ctx.Err() != nil {
			return nil, nil
		}
		for i := range batch {
			rand.Read(seed[:])
			pub := ed25519.NewKeyFromSeed(seed[:])[ed25519.SeedSize:]
			if err := restore.UnmarshalBinary(state); err != nil {
				return nil, fmt.Errorf("restoring hash state: %w", err)
			}
			h.Write(pub)
			base64.RawStdEncoding.Encode(fp[:], h.Sum(sum[:0]))
			if p.Match(fp[:]) {
				attempts.Add(uint64(i + 1))
				return seed[:], nil
			}
		}
		attempts.Add(batch)
	}
}
