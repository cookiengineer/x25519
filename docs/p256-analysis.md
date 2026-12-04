# P-256 and the 256-bit elliptic-curve surface

This document records the P-256 assumptions that can be checked technically and
the attack classes that remain relevant independently of policy claims. The
checked-in scenarios cover parameter verification, implementation and protocol
misuse, nonce leakage, and real timing diagnostics.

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
| `P256-IMPL-009` | Partial nonce leakage (HNP) | 128 known high bits + 128 unknown low bits; LLL recovers d from 3 signatures |
| `P256-PROTO-001` | Unauthenticated ECDH | MITM recovers both session keys |
| `P256-PROTO-002` | Signature malleability | `(r, s)` and `(r, n-s)` both verify |
| `P256-SIDE-001` | ECDH key-pool timing | no significant difference observed; diagnostic |
| `P256-SIDE-002` | ECDH Hamming-weight timing | no significant difference observed; diagnostic |
| `P256-SIDE-003` | ECDSA signing timing | no significant difference observed; diagnostic |

These are implementation, protocol, and side-channel scenarios. They do not
establish a cryptanalytic break of the P-256 group.

The timing harness now includes real P-256 diagnostics for `crypto/ecdh.P256`
(two disjoint key pools and a low/high Hamming-weight comparison) and
deterministic `crypto/ecdsa` signing (two disjoint key pools). All three
returned negative results in the local test environment: no significant
difference was observed across the tested seeds. That is evidence of no
detected leak, not proof of constant-time behavior. An earlier
fixed-key-versus-pool ECDSA design was discarded because it measured cache
reuse rather than key-dependent timing.

## Curve-family comparison

| Family | Main order | Cofactor | Twist | Encoding | Validation | Signatures | Main audit classes |
|---|---:|---:|---|---|---|---|---|
| Curve25519/X25519 | ~252-bit prime | 8 | 4L′ | x-only | clamp + zero check | X25519 DH | low-order, non-canonical, equivalent keys, timing, fault |
| Ed25519 | ~252-bit prime | 8 | n/a | compressed Edwards | verify equation/small order | EdDSA | cofactor, sign-bit alias, key reuse |
| P-256 | 256-bit prime | 1 | odd composite \(2p+2-n\) | SEC1 compressed/uncompressed | full point validation | ECDSA/ECDH | invalid curve, encoding, ECDSA nonce reuse/bias/partial leakage, fault, timing |
| secp256k1 | 256-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/Schnorr | same classes as P-256; not in Go stdlib |
| P-384 | 384-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/ECDH | same classes, larger margin |
| P-521 | 521-bit prime | 1 | separate twist | SEC1 | full point validation | ECDSA/ECDH | same classes, larger margin |
| BLS12-381 | 255-bit subgroup | — | — | pairing groups | subgroup checks | BLS signatures | subgroup/cofactor, pairing-specific |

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
\(k\) and recover \(d\).

### Partial nonce leakage and the hidden number problem

If the attacker learns the high bits of each nonce, write

\[
k_i = a_i + b_i,\qquad 0 \le b_i < B,
\]

where \(a_i\) is known and \(b_i\) is the unknown low part. From the ECDSA
equation \(s_i k_i = e_i + r_i d \pmod n\),

\[
b_i \equiv (e_i - s_i a_i)s_i^{-1} + r_i s_i^{-1} d \pmod n.
\]

This is a hidden-number-problem instance. The implementation in `p256/hnp.go`
builds the standard lattice

\[
\begin{pmatrix}
n I_m & 0 & 0\\
t_1 \cdots t_m & B/n & 0\\
c_1 \cdots c_m & 0 & B
\end{pmatrix},
\]

where \(t_i = r_i s_i^{-1} \bmod n\) and
\(c_i = (e_i - s_i a_i)s_i^{-1} \bmod n\), and reduces it with LLL. The short
vector contains the unknown \(b_i\) values and \(d\).

`P256-IMPL-009` uses three full-width 256-bit nonces with 128 known high bits
and 128 unknown low bits. The solver recovers the private key and every nonce.
The negative control uses full-entropy nonces and fails. This is a nonce-leakage
attack, not a break of the P-256 group.

Mitigations: use RFC 6979 deterministic or hedged signing, never expose or bias
the nonce, and use a full-entropy CSPRNG. Go's `crypto/ecdsa` has used hedged
signing since Go 1.26, so the practical trigger is RNG failure, a broken
non-standard implementation, or actual nonce leakage—not the standard API under
normal conditions.

## Guardrail

No catalog entry or test should claim that P-256 is cryptanalytically broken.
Use:

- `proven` for checked mathematical parameters and encodings;
- `mitigated` for validation behavior in safe APIs;
- `demonstrated` for runnable implementation/protocol attacks;
- `documented` for diagnostics and integration checks.
