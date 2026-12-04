package xlab_test

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/p256"
	"github.com/cookiengineer/x25519/testutil"
)

// TestP256_IMPL_005_NonceReuse demonstrates P256-IMPL-005.
func TestP256_IMPL_005_NonceReuse(t *testing.T) {
	d := new(big.Int).SetBytes(testutil.Bytes(9201, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	pub, err := p256.BasePoint().ScalarMult(d)
	if err != nil {
		t.Fatal(err)
	}
	hash1 := sha256.Sum256([]byte("nonce reuse one"))
	hash2 := sha256.Sum256([]byte("nonce reuse two"))
	nonce := new(big.Int).SetBytes(testutil.Bytes(9202, 32))
	nonce.Mod(nonce, p256.Order())
	if nonce.Sign() == 0 {
		nonce.SetInt64(1)
	}

	r1, s1, err := p256.SignWithNonce(d, hash1[:], nonce)
	if err != nil {
		t.Fatal(err)
	}
	r2, s2, err := p256.SignWithNonce(d, hash2[:], nonce)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Cmp(r2) != 0 {
		t.Fatal("test setup error: reused nonce produced different r values")
	}
	if !p256.Verify(pub, hash1[:], r1, s1) || !p256.Verify(pub, hash2[:], r2, s2) {
		t.Fatal("generated signatures did not verify")
	}

	recoveredD, recoveredNonce, err := p256.RecoverPrivateKeyFromReusedNonce(hash1[:], r1, s1, hash2[:], s2)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredD.Cmp(d) != 0 || recoveredNonce.Cmp(nonce) != 0 {
		t.Fatal("reused-nonce recovery returned the wrong key or nonce")
	}
}

// TestP256_IMPL_006_SmallNonce demonstrates P256-IMPL-006.
func TestP256_IMPL_006_SmallNonce(t *testing.T) {
	d := new(big.Int).SetBytes(testutil.Bytes(9203, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	pub, err := p256.BasePoint().ScalarMult(d)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("small nonce"))
	const smallNonce = uint64(0x0F)
	r, s, err := p256.SignWithNonce(d, hash[:], new(big.Int).SetUint64(smallNonce))
	if err != nil {
		t.Fatal(err)
	}
	recoveredD, recoveredNonce, err := p256.RecoverPrivateKeyFromSmallNonce(pub, hash[:], r, s, 256)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredD.Cmp(d) != 0 {
		t.Fatal("small-nonce recovery returned the wrong private key")
	}
	if recoveredNonce.Uint64() != smallNonce {
		t.Fatalf("recovered nonce %d, want %d", recoveredNonce.Uint64(), smallNonce)
	}
}

// TestP256_IMPL_008_FaultedNonce demonstrates P256-IMPL-008.
func TestP256_IMPL_008_FaultedNonce(t *testing.T) {
	d := new(big.Int).SetBytes(testutil.Bytes(9207, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	pub, err := p256.BasePoint().ScalarMult(d)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("faulted nonce"))
	nonce := new(big.Int).SetBytes(testutil.Bytes(9208, 32))
	nonce.Mod(nonce, p256.Order())
	if nonce.Sign() == 0 {
		nonce.SetInt64(1)
	}
	delta := big.NewInt(1 << 10)
	faultedNonce := new(big.Int).Add(nonce, delta)
	faultedNonce.Mod(faultedNonce, p256.Order())
	if faultedNonce.Sign() == 0 {
		t.Fatal("test setup error: faulted nonce is zero")
	}

	r1, s1, err := p256.SignWithNonce(d, hash[:], nonce)
	if err != nil {
		t.Fatal(err)
	}
	r2, s2, err := p256.SignWithNonce(d, hash[:], faultedNonce)
	if err != nil {
		t.Fatal(err)
	}
	if !p256.Verify(pub, hash[:], r1, s1) || !p256.Verify(pub, hash[:], r2, s2) {
		t.Fatal("faulted signatures did not verify")
	}

	recovered, err := p256.RecoverPrivateKeyFromFaultedNonce(hash[:], r1, s1, hash[:], r2, s2, delta)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Cmp(d) != 0 {
		t.Fatal("faulted-nonce recovery returned the wrong private key")
	}
}

// TestP256_IMPL_007_InvalidCurve demonstrates P256-IMPL-007 with a=-3.
func TestP256_IMPL_007_InvalidCurve(t *testing.T) {
	for _, secret := range []int64{0, 1, 42, 96, 12345, 255254} {
		got, leaks, err := lab.P256StyleInvalidCurveAttack(big.NewInt(secret))
		if err != nil {
			t.Fatalf("secret %d: %v", secret, err)
		}
		if got.Int64() != secret {
			t.Fatalf("recovered %s, want %d (leaks: %+v)", got, secret, leaks)
		}
		if len(leaks) < 4 {
			t.Fatalf("expected multiple leaks, got %+v", leaks)
		}
	}
}
