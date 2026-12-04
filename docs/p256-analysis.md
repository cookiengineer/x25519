# P-256 and the 256-bit elliptic-curve surface

The December 2026 NSA advisory de-emphasizes every ECDH/ECDSA curve other than
P-384 and P-521, and all EdDSA, without publishing a cryptanalytic attack. This
document records the P-256 assumptions that can be checked technically and the
attack classes that remain relevant independently of the advisory.

## P-256 parameters

P-256 (secp256r1) is a short-Weierstrass curve over

\[
p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1.
\]

The curve is

\[
y^2 = x^3 + a x + b,\qquad a = -3,
\]

with prime group order \(n\) and cofactor \(1\). The standard generator \(G\)
has order \(n\). The quadratic twist order is \(2p + 2 - n\); for P-256 it is
odd and generally composite, unlike the cofactor structure of Curve25519.

Consequences:

- every non-identity point on the main curve is already in the prime-order
  group, so there is no small-subgroup/cofactor attack on valid points;
- untrusted points still must be validated: infinity, non-canonical
  coordinates, compressed encodings, off-curve points, and points on a
  different curve must be rejected;
- P-256 ECDH uses full points (SEC1 uncompressed encodings) rather than x-only
  coordinates;
- P-256 ECDSA adds nonce-handling attacks that do not apply to X25519.

## Attack classes covered here

| ID | Scenario | What is demonstrated |
|---|---|---|
| `P256-MATH-001` | Parameters and cofactor | p/n primality, base order n, cofactor 1, twist order |
| `P256-MATH-002` | SEC1 encoding | compressed/uncompressed round trips; malformed and off-curve rejection |
| `P256-MATH-003` | Reference differential | affine reference versus `crypto/elliptic.P256` |
| `P256-MATH-004` | Invalid coordinates | infinity, off-curve, and non-canonical raw coordinates |
| `P256-IMPL-001` | `crypto/ecdh.P256` validation | rejects infinity, compressed, non-canonical, and off-curve keys |
| `P256-IMPL-002` | ECDSA integration | sign/verify and modified-message rejection |
| `P256-IMPL-003` | TLS 1.3 integration | forced P-256 handshake |
| `P256-IMPL-004` | Private scalars | zero and n rejected; n-1 accepted |
| `P256-IMPL-005` | ECDSA nonce reuse | recover d and k from two signatures sharing r |
| `P256-IMPL-006` | Small-nonce bias | brute-force a small nonce space and recover d |
| `P256-IMPL-007` | Invalid-curve attack | smooth-order curves with a = -3; CRT residues |
| `P256-IMPL-008` | Faulted ECDSA nonce | known additive nonce fault recovers d |
| `P256-PROTO-001` | Unauthenticated ECDH | MITM recovers both session keys |
| `P256-PROTO-002` | Signature malleability | `(r, s)` and `(r, n-s)` both verify |

These are implementation and protocol attacks. They do not establish a
cryptanalytic break of the P-256 group.

The timing and cache-line models in `timing/` and `lab/` are curve-agnostic:
variable-time scalar multiplication, secret-indexed windows, and table/cache
leakage apply to P-256 implementations as well. The existing `SIDE-*` scenarios
use toy ladders/tables rather than a real P-256 timing target; a production
P-256 review should apply the same methodology to the actual scalar-multiply
and ECDSA nonce/signing code.

## Curve-family comparison

| Family | Main order | Cofactor | Twist | Encoding | Validation | Signatures | Advisory status | Main audit classes |
|---|---:|---:|---|---|---|---|---|---|
| Curve25519/X25519 | ~252-bit prime | 8 | 4L′ | x-only | clamp + zero check | X25519 DH | not P-384/P-521; excluded | low-order, non-canonical, equivalent keys, timing, fault |
| Ed25519 | ~252-bit prime | 8 | n/a | compressed Edwards | verify equation/small order | EdDSA | EdDSA explicitly listed | cofactor, sign-bit alias, key reuse |
| P-256 | 256-bit prime | 1 | odd composite \(2p+2-n\) | SEC1 compressed/uncompressed | full point validation | ECDSA/ECDH | excluded by “other than P-384/P-521” | invalid curve, encoding, ECDSA nonce reuse/bias, fault, timing |
| secp256k1 | 256-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/Schnorr | excluded by category | same classes as P-256; not in Go stdlib |
| P-384 | 384-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/ECDH | explicitly allowed | same classes, larger margin |
| P-521 | 521-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/ECDH | explicitly allowed | same classes, larger margin |
| BLS12-381 | 255-bit subgroup | — | — | pairing groups | subgroup checks | BLS signatures | pairing-based, listed as non-approved | subgroup/cofactor, pairing-specific |

P-384, P-521, secp256k1, and pairing-based systems are documented here for
scope comparison. The implemented scenarios focus on P-256 plus the existing
Curve25519/Ed25519 work.

## Nonce attacks

ECDSA security depends on the nonce \(k\). If \(k\) repeats, two signatures with
the same \(r\) reveal

\[
k = \frac{e_1 - e_2}{s_1 - s_2} \bmod n,\qquad
d = \frac{s_1 k - e_1}{r} \bmod n.
\]

If \(k\) is drawn from a small space, a single signature is enough to brute-force
\(k\) and recover \(d\). Randomised or hedged signing, or RFC 6979 deterministic
nonces, are the mitigations. Go's `crypto/ecdsa` has used hedged signing since
Go 1.26, so the practical trigger is RNG failure or a non-standard
implementation, not the standard API under normal conditions.

## Guardrail

No catalog entry or test should claim that P-256 is cryptanalytically broken
based on this advisory. Use:

- `proven` for checked mathematical parameters and encodings;
- `mitigated` for validation behavior in safe APIs;
- `demonstrated` for runnable implementation/protocol attacks;
- `documented` for advisory claims, integration checks, and unverified
  policy conclusions.
