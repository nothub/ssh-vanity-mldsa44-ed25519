// Package sshkey encodes OpenSSH ssh-mldsa44-ed25519 keys as specified in
// draft-miller-sshm-mldsa44-ed25519-composite-sigs and implemented in
// OpenSSH 10.6 (ssh-mldsa-eddsa.c).
package sshkey

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// KeyType is the SSH key type name.
const KeyType = "ssh-mldsa44-ed25519"

const (
	// SeedSize is the size of both the ML-DSA-44 and the Ed25519 seed.
	SeedSize = 32

	mldsaPublicKeySize   = 1312
	ed25519PublicKeySize = 32
)

// Ed25519Offset is the offset of the Ed25519 public key in a public blob.
// All bytes before it depend only on the ML-DSA-44 key.
const Ed25519Offset = 4 + len(KeyType) + 4 + mldsaPublicKeySize

// MLDSAPublicKey derives the ML-DSA-44 public key from its FIPS 204 seed.
func MLDSAPublicKey(seed []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("deriving ML-DSA-44 key: %w", err)
	}
	return sk.PublicKey().Bytes(), nil
}

// PublicBlob returns the SSH wire encoding of the composite public key.
func PublicBlob(mldsaPK, ed25519PK []byte) []byte {
	b := appendString(nil, []byte(KeyType))
	b = binary.BigEndian.AppendUint32(b, uint32(len(mldsaPK)+len(ed25519PK)))
	b = append(b, mldsaPK...)
	return append(b, ed25519PK...)
}

// Fingerprint returns the SHA256 fingerprint as printed by ssh-keygen -l.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// AuthorizedKey returns the public key line for a .pub or authorized_keys file.
func AuthorizedKey(blob []byte, comment string) []byte {
	line := KeyType + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

// MarshalPrivateKey returns an unencrypted openssh-key-v1 private key file.
func MarshalPrivateKey(mldsaSeed, ed25519Seed []byte, comment string) ([]byte, error) {
	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return nil, fmt.Errorf("reading checkint: %w", err)
	}
	return marshalPrivateKey(binary.BigEndian.Uint32(check[:]), mldsaSeed, ed25519Seed, comment)
}

// marshalPrivateKey follows PROTOCOL.key from OpenSSH.
func marshalPrivateKey(check uint32, mldsaSeed, ed25519Seed []byte, comment string) ([]byte, error) {
	if len(ed25519Seed) != SeedSize {
		return nil, fmt.Errorf("ed25519 seed is %d bytes, want %d", len(ed25519Seed), SeedSize)
	}
	mldsaPK, err := MLDSAPublicKey(mldsaSeed)
	if err != nil {
		return nil, err
	}
	edPK := ed25519.NewKeyFromSeed(ed25519Seed).Public().(ed25519.PublicKey)
	pk := PublicBlob(mldsaPK, edPK)
	composite := pk[4+len(KeyType)+4:]

	priv := binary.BigEndian.AppendUint32(nil, check)
	priv = binary.BigEndian.AppendUint32(priv, check)
	priv = appendString(priv, []byte(KeyType))
	priv = appendString(priv, composite)
	priv = appendString(priv, append(append([]byte{}, mldsaSeed...), ed25519Seed...))
	priv = appendString(priv, []byte(comment))
	// cipher "none" has a block size of 8
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}

	b := []byte("openssh-key-v1\x00")
	b = appendString(b, []byte("none"))
	b = appendString(b, []byte("none"))
	b = appendString(b, nil)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = appendString(b, pk)
	b = appendString(b, priv)

	return armor(b), nil
}

// armor wraps like OpenSSH (70 columns), which encoding/pem (64) does not.
func armor(b []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(b)
	out := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(enc) > 70 {
		out = append(out, enc[:70]+"\n"...)
		enc = enc[70:]
	}
	out = append(out, enc+"\n"...)
	return append(out, "-----END OPENSSH PRIVATE KEY-----\n"...)
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
