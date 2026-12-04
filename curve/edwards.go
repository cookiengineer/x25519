package curve

import (
	"crypto/sha512"
	"errors"
	"math/big"
)

// Ed25519PublicKeyToX25519 converts a compressed Ed25519 public key to an
// X25519 u-coordinate using the birational map.
//
// The Ed25519 sign bit is deliberately ignored: two distinct Ed25519 public
// keys that differ only in the sign bit map to the same X25519 public key.
func Ed25519PublicKeyToX25519(pk []byte) ([]byte, error) {
	if len(pk) != 32 {
		return nil, errors.New("ed25519: invalid public key length")
	}
	c := make([]byte, 32)
	copy(c, pk)
	c[31] &= 0x7f
	y := DecodeLittleEndian(c)
	if y.Cmp(fieldP) >= 0 {
		return nil, errors.New("ed25519: non-canonical y-coordinate")
	}

	// Validate that x^2 = (y^2 - 1) / (d*y^2 + 1) has a solution.
	y2 := MulMod(y, y)
	num := SubMod(y2, big.NewInt(1))
	den := AddMod(MulMod(edwardsD, y2), big.NewInt(1))
	if den.Sign() == 0 {
		return nil, errors.New("ed25519: invalid point")
	}
	x2, err := DivMod(num, den)
	if err != nil {
		return nil, err
	}
	if _, ok := SqrtMod(x2); !ok {
		return nil, errors.New("ed25519: point is not on the curve")
	}

	// u = (1+y)/(1-y)
	num = AddMod(big.NewInt(1), y)
	den = SubMod(big.NewInt(1), y)
	if den.Sign() == 0 {
		return nil, errors.New("ed25519: identity point has no Montgomery u-coordinate")
	}
	u, err := DivMod(num, den)
	if err != nil {
		return nil, err
	}
	return EncodeU(u), nil
}

// X25519PublicKeyToEd25519 converts an X25519 u-coordinate to a compressed
// Ed25519 public key. The sign bit is forced to zero.
func X25519PublicKeyToEd25519(u []byte) ([]byte, error) {
	if len(u) != 32 {
		return nil, errors.New("x25519: invalid public key length")
	}
	m := DecodeU(u)
	num := SubMod(m, big.NewInt(1))
	den := AddMod(m, big.NewInt(1))
	if den.Sign() == 0 {
		return nil, errors.New("x25519: u=-1 has no Edwards y-coordinate")
	}
	y, err := DivMod(num, den)
	if err != nil {
		return nil, err
	}
	return EncodeU(y), nil
}

// Ed25519SeedToX25519 derives the standard X25519 private key from an Ed25519
// seed: SHA-512(seed)[0:32], clamped.
func Ed25519SeedToX25519(seed []byte) ([]byte, error) {
	if len(seed) != 32 {
		return nil, errors.New("ed25519: invalid seed length")
	}
	h := sha512.Sum512(seed)
	priv := make([]byte, 32)
	copy(priv, h[:32])
	return ClampScalar(priv), nil
}

// X25519KeyPairFromEd25519Seed derives an X25519 key pair from an Ed25519
// seed. This is useful for demonstrating cross-protocol key reuse.
func X25519KeyPairFromEd25519Seed(seed []byte) (privateKey, publicKey []byte, err error) {
	priv, err := Ed25519SeedToX25519(seed)
	if err != nil {
		return nil, nil, err
	}
	pub := X25519Raw(priv, EncodeU(big.NewInt(BaseU)))
	return priv, pub, nil
}
