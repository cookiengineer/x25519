package p256

import (
	"errors"
	"math/big"

	"github.com/cookiengineer/x25519/lattice"
)

// ErrHNPRecovery is returned when the hidden-number-problem solver cannot
// recover a private key from the supplied signatures.
var ErrHNPRecovery = errors.New("p256: HNP recovery failed")

// ECDSASignature is the signature and message digest used by the HNP solver.
type ECDSASignature struct {
	Hash []byte
	R    *big.Int
	S    *big.Int
}

// RecoverPrivateKeyFromPartialNonces recovers an ECDSA private key when each
// nonce k_i is known to lie in [knownHigh_i, knownHigh_i+bound). This is the
// hidden-number-problem attack against biased or partially leaked nonces.
//
// The solver is exact and uses LLL over the rationals. It is a PoC for weak
// nonce generation; it does not attack the P-256 group itself.
func RecoverPrivateKeyFromPartialNonces(sigs []ECDSASignature, knownHigh []*big.Int, bound *big.Int) (*big.Int, error) {
	if len(sigs) == 0 || len(sigs) != len(knownHigh) {
		return nil, ErrHNPRecovery
	}
	if bound == nil || bound.Sign() <= 0 || bound.Cmp(order) >= 0 {
		return nil, ErrHNPRecovery
	}

	m := len(sigs)
	t := make([]*big.Int, m)
	u := make([]*big.Int, m)
	c := make([]*big.Int, m)

	for i, sig := range sigs {
		if sig.R == nil || sig.S == nil {
			return nil, ErrHNPRecovery
		}
		if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.Cmp(order) >= 0 || sig.S.Cmp(order) >= 0 {
			return nil, ErrHNPRecovery
		}
		if knownHigh[i] == nil || knownHigh[i].Sign() < 0 || knownHigh[i].Cmp(order) >= 0 {
			return nil, ErrHNPRecovery
		}
		if new(big.Int).Add(knownHigh[i], bound).Cmp(order) > 0 {
			// The known interval must not wrap around the group order.
			return nil, ErrHNPRecovery
		}

		sInv := new(big.Int).ModInverse(sig.S, order)
		if sInv == nil {
			return nil, ErrHNPRecovery
		}
		t[i] = modN(new(big.Int).Mul(sig.R, sInv))
		e := modN(HashToInt(sig.Hash))
		u[i] = modN(new(big.Int).Mul(e, sInv))
		c[i] = modN(new(big.Int).Sub(u[i], knownHigh[i]))
	}

	// Lattice:
	//   [ n*I_m      0    0 ]
	//   [ t_1..t_m  B/n   0 ]
	//   [ c_1..c_m   0    B ]
	//
	// The target vector is (low_1, ..., low_m, d*B/n, B).
	dim := m + 2
	basis := lattice.NewMatrix(dim, dim)
	for i := 0; i < m; i++ {
		basis[i][i].SetInt(order)
	}
	for i := 0; i < m; i++ {
		basis[m][i].SetInt(t[i])
	}
	basis[m][m].SetFrac(bound, order)
	for i := 0; i < m; i++ {
		basis[m+1][i].SetInt(c[i])
	}
	basis[m+1][m+1].SetInt(bound)

	reduced, err := lattice.LLL(basis, nil)
	if err != nil {
		return nil, err
	}

	boundRat := new(big.Rat).SetInt(bound)
	scale := new(big.Rat).SetFrac(bound, order)
	for _, row := range reduced {
		last := row[m+1]
		if last.Sign() == 0 {
			continue
		}
		qRat := new(big.Rat).Quo(last, boundRat)
		if !qRat.IsInt() {
			continue
		}
		q := new(big.Int).Set(qRat.Num())
		if q.Sign() == 0 {
			continue
		}

		// row[m] = q*d*B/n, so d = row[m] * n / (B*q).
		dRat := new(big.Rat).Quo(row[m], scale)
		dRat.Quo(dRat, new(big.Rat).SetInt(q))
		if !dRat.IsInt() {
			continue
		}
		d := modN(new(big.Int).Set(dRat.Num()))
		if verifyPartialNonces(sigs, knownHigh, bound, d) {
			return d, nil
		}
	}
	return nil, ErrHNPRecovery
}

func verifyPartialNonces(sigs []ECDSASignature, knownHigh []*big.Int, bound, d *big.Int) bool {
	if d == nil || d.Sign() == 0 || d.Cmp(order) >= 0 {
		return false
	}
	for i, sig := range sigs {
		sInv := new(big.Int).ModInverse(sig.S, order)
		if sInv == nil {
			return false
		}
		t := modN(new(big.Int).Mul(sig.R, sInv))
		e := modN(HashToInt(sig.Hash))
		u := modN(new(big.Int).Mul(e, sInv))
		k := modN(new(big.Int).Add(u, new(big.Int).Mul(t, d)))
		delta := modN(new(big.Int).Sub(k, knownHigh[i]))
		if delta.Cmp(bound) >= 0 {
			return false
		}
	}
	return true
}
