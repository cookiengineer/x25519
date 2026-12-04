# Go compatibility notes

The audit targets Go 1.27 and the standard library implementations. The table
summarizes behavior observed in the tests and, where noted below, by source
inspection.

| API | Low-order public key | Non-canonical encoding | Twist point | Notes |
|---|---|---|---|---|
| `crypto/ecdh.X25519()` | `ECDH` returns an error | accepted | accepted | `NewPublicKey` accepts any 32 bytes |
| `crypto/hpke.DHKEM(ecdh.X25519())` | rejected | accepted | accepted | rejection happens during `ECDH` |
| `crypto/hpke.MLKEM768X25519()` | rejected if the X25519 component is low order | accepted | accepted | hybrid component |
| `crypto/tls` TLS 1.3 | rejected via `crypto/ecdh` | accepted | accepted | transcript-bound |
| `golang.org/x/crypto/curve25519.X25519` | returns an error | accepted | accepted | wrapper around `crypto/ecdh` |
| `golang.org/x/crypto/curve25519.ScalarMult` | writes 32 zero bytes | accepted | accepted | deprecated; caller must check |
| `golang.org/x/crypto/nacl/box` | **accepted; known shared key** | accepted | accepted | no validation |
| `golang.org/x/crypto/ssh` | rejected | accepted | accepted | `curve25519-sha256` uses `X25519` |

The `crypto/ecdh`, `curve25519`, `nacl/box`, and HPKE rows are exercised
directly by the implementation tests. TLS and SSH are integration tests: they
verify that the handshake negotiates X25519, but their low-order rejection is
established by source inspection of `crypto/ecdh`/`curve25519.X25519`, not by a
negative test in this repository. HPKE's non-canonical and twist acceptance is
inherited from `crypto/ecdh` and is likewise not separately exercised.

### P-256

| API | Invalid/infinity point | Compressed point | Non-canonical coordinate | Notes |
|---|---|---|---|---|
| `crypto/ecdh.P256()` | rejected | rejected | rejected | accepts uncompressed SEC1 points only |
| `crypto/ecdsa` with P-256 | n/a | n/a | n/a | sign/verify integration; randomized/hedged nonces since Go 1.26 |
| `crypto/tls` TLS 1.3 with P-256 | rejected via `crypto/ecdh` | rejected | rejected | integration test forces the group |
| `p256` reference package | rejected | accepted for decode | rejected | test-oriented, not constant time |

The `crypto/ecdh.P256` and `crypto/ecdsa` rows are exercised directly by
`attacks/implementation/p256_test.go`. The P-256 TLS row is an integration test.
The reference `p256` package is for validation and attack models; use
`crypto/ecdh`/`crypto/ecdsa` in production.

## Private-key serialization

`crypto/ecdh` stores the raw private-key bytes and applies clamping at use time.
Consequently, multiple raw private-key byte strings can produce the same public
key and the same shared secrets. Do not fingerprint private keys by raw bytes.

## FIPS mode

Go's `crypto/ecdh` X25519 is not available in FIPS 140-only mode. The HPKE
hybrid with ML-KEM may be available depending on the policy. This is outside
the scope of the attack tests, but it matters for deployment.

## Reproducing behavior

Run:

```bash
go test -v ./attacks/implementation/...
```

The tests print the observed behavior and the low-order/non-canonical cases.
