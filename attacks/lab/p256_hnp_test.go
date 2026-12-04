package xlab_test

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/cookiengineer/x25519/p256"
	"github.com/cookiengineer/x25519/testutil"
)

// TestP256PartialNonceHNP demonstrates P256-IMPL-009.
//
// It recovers a private key from ECDSA signatures whose full-width nonces have
// 128 known high bits and 128 unknown low bits. This is a PoC for biased or
// partially leaked nonce generation, not an attack on the P-256 group.
func TestP256PartialNonceHNP(t *testing.T) {
	base := hnpSeedBase()
	d := new(big.Int).SetBytes(testutil.Bytes(base+1, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	pub, err := p256.BasePoint().ScalarMult(d)
	if err != nil {
		t.Fatal(err)
	}

	const signatures = 3
	const unknownBits = 128
	const lowBytes = (unknownBits + 7) / 8
	const highBytes = 32 - lowBytes
	bound := new(big.Int).Lsh(big.NewInt(1), unknownBits)
	maxPrefix := new(big.Int).Rsh(p256.Order(), unknownBits)

	sigs := make([]p256.ECDSASignature, signatures)
	knownHigh := make([]*big.Int, signatures)
	nonces := make([]*big.Int, signatures)

	for i := 0; i < signatures; i++ {
		prefix := new(big.Int).SetBytes(testutil.Bytes(base+100+uint64(i), highBytes))
		prefix.Mod(prefix, maxPrefix)
		high := new(big.Int).Lsh(prefix, unknownBits)
		low := new(big.Int).SetBytes(testutil.Bytes(base+200+uint64(i), lowBytes))
		low.Mod(low, bound)
		if low.Sign() == 0 {
			low.SetInt64(1)
		}
		k := new(big.Int).Add(high, low)

		hash := sha256.Sum256([]byte(fmt.Sprintf("P-256 HNP message %d", i)))
		r, s, err := p256.SignWithNonce(d, hash[:], k)
		if err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
		sigs[i] = p256.ECDSASignature{Hash: hash[:], R: r, S: s}
		knownHigh[i] = high
		nonces[i] = k
	}

	recovered, err := p256.RecoverPrivateKeyFromPartialNonces(sigs, knownHigh, bound)
	if err != nil {
		t.Fatalf("HNP recovery failed: %v", err)
	}
	if recovered.Cmp(d) != 0 {
		t.Fatalf("recovered private key %x, want %x", recovered, d)
	}

	recoveredPub, err := p256.BasePoint().ScalarMult(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if !recoveredPub.Equal(pub) {
		t.Fatal("recovered private key does not match the public key")
	}

	for i := range sigs {
		sInv := new(big.Int).ModInverse(sigs[i].S, p256.Order())
		if sInv == nil {
			t.Fatalf("signature %d: nonce inverse does not exist", i)
		}
		rOverS := new(big.Int).Mul(sigs[i].R, sInv)
		rOverS.Mod(rOverS, p256.Order())
		e := p256.HashToInt(sigs[i].Hash)
		e.Mod(e, p256.Order())
		eOverS := new(big.Int).Mul(e, sInv)
		eOverS.Mod(eOverS, p256.Order())
		recoveredNonce := new(big.Int).Add(eOverS, new(big.Int).Mul(rOverS, recovered))
		recoveredNonce.Mod(recoveredNonce, p256.Order())
		if recoveredNonce.Cmp(nonces[i]) != 0 {
			t.Fatalf("signature %d: recovered nonce does not match", i)
		}
	}
}

// TestP256PartialNonceHNPRejectsFullEntropy demonstrates P256-IMPL-009 as a
// negative control: the same solver must not recover a key when the nonces are
// uniformly random.
func TestP256PartialNonceHNPRejectsFullEntropy(t *testing.T) {
	base := hnpSeedBase()
	d := new(big.Int).SetBytes(testutil.Bytes(base+301, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}

	const signatures = 3
	bound := new(big.Int).Lsh(big.NewInt(1), 128)
	sigs := make([]p256.ECDSASignature, signatures)
	knownHigh := make([]*big.Int, signatures)

	for i := 0; i < signatures; i++ {
		k := new(big.Int).SetBytes(testutil.Bytes(base+400+uint64(i), 32))
		k.Mod(k, p256.Order())
		if k.Sign() == 0 {
			k.SetInt64(1)
		}
		hash := sha256.Sum256([]byte(fmt.Sprintf("P-256 full-entropy message %d", i)))
		r, s, err := p256.SignWithNonce(d, hash[:], k)
		if err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
		sigs[i] = p256.ECDSASignature{Hash: hash[:], R: r, S: s}
		knownHigh[i] = new(big.Int)
	}

	recovered, err := p256.RecoverPrivateKeyFromPartialNonces(sigs, knownHigh, bound)
	if err == nil && recovered.Cmp(d) == 0 {
		t.Fatal("HNP solver recovered a key from full-entropy nonces")
	}
}

func hnpSeedBase() uint64 {
	const fallback = uint64(9300)
	value := os.Getenv("P256_HNP_SEED")
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}
