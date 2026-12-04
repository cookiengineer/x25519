package p256

import (
	"errors"
	"math/big"
)

var (
	// ErrInvalidScalar is returned for an out-of-range private key or nonce.
	ErrInvalidScalar = errors.New("p256: scalar out of range")
	// ErrNonceReuseRecovery is returned when reused-nonce recovery is impossible.
	ErrNonceReuseRecovery = errors.New("p256: cannot recover key from these signatures")
)

// HashToInt converts a hash to the integer used by ECDSA. P-256 has a 256-bit
// order, so hashes longer than 32 bytes are truncated to their leftmost bytes.
func HashToInt(hash []byte) *big.Int {
	if len(hash) > 32 {
		hash = hash[:32]
	}
	return new(big.Int).SetBytes(hash)
}

// SignWithNonce creates an ECDSA signature with an explicitly supplied nonce.
// It exists to model nonce reuse and biased-nonce attacks; production code
// must never use a caller-supplied nonce.
func SignWithNonce(d *big.Int, hash []byte, nonce *big.Int) (r, s *big.Int, err error) {
	if d == nil || nonce == nil {
		return nil, nil, ErrInvalidScalar
	}
	d = modN(d)
	k := modN(nonce)
	if d.Sign() == 0 || k.Sign() == 0 {
		return nil, nil, ErrInvalidScalar
	}

	R, err := BasePoint().ScalarMult(k)
	if err != nil {
		return nil, nil, err
	}
	if R.Infinity {
		return nil, nil, ErrInvalidScalar
	}
	r = modN(R.X)
	if r.Sign() == 0 {
		return nil, nil, ErrInvalidScalar
	}

	e := modN(HashToInt(hash))
	kInv := new(big.Int).ModInverse(k, order)
	if kInv == nil {
		return nil, nil, ErrInvalidScalar
	}
	s = modN(new(big.Int).Mul(kInv, modN(new(big.Int).Add(e, new(big.Int).Mul(r, d)))))
	if s.Sign() == 0 {
		return nil, nil, ErrInvalidScalar
	}
	return r, s, nil
}

// Verify checks an ECDSA signature against a public key.
func Verify(pub *Point, hash []byte, r, s *big.Int) bool {
	if pub == nil || r == nil || s == nil {
		return false
	}
	if err := pub.Validate(); err != nil {
		return false
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
		return false
	}
	w := new(big.Int).ModInverse(s, order)
	if w == nil {
		return false
	}
	e := modN(HashToInt(hash))
	u1 := modN(new(big.Int).Mul(e, w))
	u2 := modN(new(big.Int).Mul(r, w))

	p1, err := BasePoint().ScalarMult(u1)
	if err != nil {
		return false
	}
	p2, err := pub.ScalarMult(u2)
	if err != nil {
		return false
	}
	p, err := p1.Add(p2)
	if err != nil || p.Infinity {
		return false
	}
	return modN(p.X).Cmp(r) == 0
}

// RecoverPrivateKeyFromReusedNonce recovers d and k from two signatures that
// share the same nonce. The signatures must have the same r value.
func RecoverPrivateKeyFromReusedNonce(hash1 []byte, r, s1 *big.Int, hash2 []byte, s2 *big.Int) (d, k *big.Int, err error) {
	if r == nil || s1 == nil || s2 == nil {
		return nil, nil, ErrNonceReuseRecovery
	}
	den := modN(new(big.Int).Sub(s1, s2))
	if den.Sign() == 0 {
		return nil, nil, ErrNonceReuseRecovery
	}
	denInv := new(big.Int).ModInverse(den, order)
	rInv := new(big.Int).ModInverse(modN(r), order)
	if denInv == nil || rInv == nil {
		return nil, nil, ErrNonceReuseRecovery
	}

	e1 := modN(HashToInt(hash1))
	e2 := modN(HashToInt(hash2))
	k = modN(new(big.Int).Mul(modN(new(big.Int).Sub(e1, e2)), denInv))
	d = modN(new(big.Int).Mul(modN(new(big.Int).Sub(new(big.Int).Mul(s1, k), e1)), rInv))
	if d.Sign() == 0 || k.Sign() == 0 {
		return nil, nil, ErrNonceReuseRecovery
	}
	return d, k, nil
}

// RecoverPrivateKeyFromFaultedNonce recovers d when the second signature used
// nonce k+delta instead of k, and delta is known. This models a faulted nonce
// generation or scalar path. The two signatures may use different messages.
func RecoverPrivateKeyFromFaultedNonce(hash1 []byte, r1, s1 *big.Int, hash2 []byte, r2, s2 *big.Int, delta *big.Int) (*big.Int, error) {
	if r1 == nil || s1 == nil || r2 == nil || s2 == nil || delta == nil {
		return nil, ErrNonceReuseRecovery
	}
	s1 = modN(s1)
	s2 = modN(s2)
	r1 = modN(r1)
	r2 = modN(r2)
	delta = modN(delta)
	if s1.Sign() == 0 || s2.Sign() == 0 || r1.Sign() == 0 || r2.Sign() == 0 {
		return nil, ErrNonceReuseRecovery
	}
	e1 := modN(HashToInt(hash1))
	e2 := modN(HashToInt(hash2))

	// k1*s1 = e1 + r1*d and (k1+delta)*s2 = e2 + r2*d.
	// Multiplying the first equation by s2 and the second by s1 and
	// subtracting gives:
	//   d*(r1*s2 - r2*s1) = e2*s1 - e1*s2 - delta*s1*s2.
	s1s2 := modN(new(big.Int).Mul(s1, s2))
	den := modN(new(big.Int).Sub(new(big.Int).Mul(r1, s2), new(big.Int).Mul(r2, s1)))
	if den.Sign() == 0 {
		return nil, ErrNonceReuseRecovery
	}
	right := modN(new(big.Int).Sub(new(big.Int).Mul(e2, s1), new(big.Int).Mul(e1, s2)))
	right = modN(new(big.Int).Sub(right, new(big.Int).Mul(delta, s1s2)))
	denInv := new(big.Int).ModInverse(den, order)
	if denInv == nil {
		return nil, ErrNonceReuseRecovery
	}
	d := modN(new(big.Int).Mul(right, denInv))
	if d.Sign() == 0 {
		return nil, ErrNonceReuseRecovery
	}
	return d, nil
}

// RecoverPrivateKeyFromSmallNonce brute-forces a nonce in [1, max] and
// recovers d when the corresponding r matches. It models a severely biased
// RNG; the search cost is linear in max.
func RecoverPrivateKeyFromSmallNonce(pub *Point, hash []byte, r, s *big.Int, max uint64) (d, k *big.Int, err error) {
	if pub == nil || r == nil || s == nil || max == 0 {
		return nil, nil, ErrNonceReuseRecovery
	}
	if err := pub.Validate(); err != nil {
		return nil, nil, err
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
		return nil, nil, ErrNonceReuseRecovery
	}
	rInv := new(big.Int).ModInverse(r, order)
	if rInv == nil {
		return nil, nil, ErrNonceReuseRecovery
	}
	e := modN(HashToInt(hash))

	base := BasePoint()
	for i := uint64(1); i <= max; i++ {
		candidate := new(big.Int).SetUint64(i)
		R, err := base.ScalarMult(candidate)
		if err != nil || R.Infinity {
			continue
		}
		if modN(R.X).Cmp(r) != 0 {
			continue
		}
		d = modN(new(big.Int).Mul(modN(new(big.Int).Sub(new(big.Int).Mul(s, candidate), e)), rInv))
		if d.Sign() == 0 {
			return nil, nil, ErrNonceReuseRecovery
		}
		return d, candidate, nil
	}
	return nil, nil, ErrNonceReuseRecovery
}

func modN(x *big.Int) *big.Int {
	return new(big.Int).Mod(x, order)
}
