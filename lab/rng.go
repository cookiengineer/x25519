package lab

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"

	"github.com/cookiengineer/x25519/curve"
)

// WeakEphemeralPrivate derives a deliberately low-entropy X25519 private key
// from a small seed. This models an embedded RNG or a broken PRNG that only
// provides a few bits of entropy.
func WeakEphemeralPrivate(seed uint16) []byte {
	raw := make([]byte, 32)
	// Place the seed above the bits cleared by clamping so that distinct seeds
	// remain distinct private keys.
	binary.LittleEndian.PutUint16(raw[1:], seed)
	return curve.ClampScalar(raw)
}

func weakPublic(privateKey []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// WeakEphemeralPublic returns the public key for a weak seed.
func WeakEphemeralPublic(seed uint16) ([]byte, error) {
	return weakPublic(WeakEphemeralPrivate(seed))
}

// BruteForceWeakEphemeral recovers a weak seed from an X25519 public key.
// seedBits must be between 1 and 16. A 16-bit search is only 65,536 candidates.
func BruteForceWeakEphemeral(publicKey []byte, seedBits int) (seed uint16, privateKey []byte, err error) {
	if seedBits <= 0 || seedBits > 16 {
		return 0, nil, errors.New("lab: seedBits must be between 1 and 16")
	}
	limit := 1 << seedBits
	for i := 0; i < limit; i++ {
		candidate := uint16(i)
		priv := WeakEphemeralPrivate(candidate)
		pub, err := weakPublic(priv)
		if err != nil {
			return 0, nil, err
		}
		if bytes.Equal(pub, publicKey) {
			return candidate, priv, nil
		}
	}
	return 0, nil, errors.New("lab: weak seed not found in search space")
}
