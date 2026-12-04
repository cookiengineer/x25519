# Test vectors

## Wycheproof

`wycheproof/x25519_test.json` is vendored from Project Wycheproof
(https://github.com/C2SP/wycheproof). It contains 518 X25519 test vectors and is
distributed under the Apache License 2.0.

The tests treat the following flags as "must reject", matching Go's
`crypto/ecdh` behavior:

- `SmallPublicKey`
- `LowOrderPublic`
- `ZeroSharedSecret`

Twist, non-canonical and special public keys are accepted as required by
RFC 7748.

## RFC 7748

RFC 7748 vectors are embedded in `curve/vectors.go` and exercised by
`attacks/math/vectors_test.go`.
