# Go compatibility notes

The audit targets Go 1.27 and the standard library implementations. The table
summarizes observed behavior from the tests.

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
