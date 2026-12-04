package lab

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/cookiengineer/x25519/curve"
)

// WeakPassphrasePrivate derives an X25519 private key from a passphrase using
// a single fast hash. This is deliberately weak: it models a password-derived
// key without a memory-hard KDF.
func WeakPassphrasePrivate(passphrase string) []byte {
	sum := sha256.Sum256([]byte(passphrase))
	return curve.ClampScalar(sum[:])
}

// WeakPassphrasePublic returns the public key for a passphrase-derived key.
func WeakPassphrasePublic(passphrase string) ([]byte, error) {
	return weakPublic(WeakPassphrasePrivate(passphrase))
}

// BruteForcePassphrase performs an offline dictionary attack against a
// passphrase-derived X25519 public key.
func BruteForcePassphrase(targetPublic []byte, dictionary []string) (passphrase string, privateKey []byte, err error) {
	for _, candidate := range dictionary {
		priv := WeakPassphrasePrivate(candidate)
		pub, err := weakPublic(priv)
		if err != nil {
			return "", nil, err
		}
		if bytes.Equal(pub, targetPublic) {
			return candidate, priv, nil
		}
	}
	return "", nil, errors.New("lab: passphrase not found in dictionary")
}
