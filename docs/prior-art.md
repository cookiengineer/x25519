# Prior art and the SIKE comparison

## SIKE/SIDH

SIKE was an isogeny-based key encapsulation mechanism built on SIDH. SIDH
public keys include not only a secret isogeny but also the images of auxiliary
torsion points. In 2022, Castryck and Decru showed that these auxiliary images
allow efficient recovery of the secret isogeny using Kani's reducibility
criterion for isogenies from products of elliptic curves and genus-2 gluing.
Their Magma implementation broke SIKEp434 in about ten minutes on one core.

The lesson is not "all public-key projections are small." The lesson is that
publishing auxiliary torsion data can destroy the hardness assumption. X25519
does not publish auxiliary torsion data; it publishes one x-coordinate. There
is no analogous structural attack known.

## Small-subgroup attacks

A small-subgroup attack sends a point of small order instead of a legitimate
public key. Because the victim computes \(nQ\) and \(Q\) has small order,
\(nQ\) depends only on \(n \bmod \operatorname{ord}(Q)\). This was introduced
for multiplicative groups by Lim and Lee in 1997 and is covered by SafeCurves.

For X25519:

- the curve cofactor is 8, so a full-point attack could reveal \(n \bmod 8\);
- the twist cofactor is 4, so a full-point twist attack could reveal
  \(n \bmod 4\);
- X25519 returns only an x-coordinate, so a point and its negative are
  indistinguishable. On the order-8 point there are four observable output
  classes (about two bits); on the order-4 twist point there are two classes
  (about one bit);
- standard clamping makes the scalar a multiple of 8, so the leak is zero;
- the remaining discrete logarithm is in a group of order about \(2^{252}\).

A low-order attack on an unclamped implementation therefore leaks a small
number of bits, not the whole key. The toy test `X25519-IMPL-009` demonstrates
the candidate sets exactly.

## Invalid-curve attacks

Invalid-curve attacks (Biehl, Meyer, Müller, 2000) send points from other
curves that share the same short-Weierstrass `a` coefficient. The scalar
multiplication formulas do not use `b`, so the victim computes on the wrong
curve. By using curves with smooth orders, the attacker recovers the scalar
modulo many small primes and combines the residues with CRT.

Single-coordinate ladders are much less exposed: any x-coordinate that is not
on the Montgomery curve is on its quadratic twist (or both). Curve25519's twist
is twist-safe, so the attack reduces to the small-subgroup/twist analysis
above. The toy `X25519-IMPL-010` test demonstrates the full attack on a generic
short-Weierstrass implementation that does not validate points.

## Twist security

SafeCurves evaluates twist security and combined small-subgroup/twist attacks.
For Curve25519 the combined attack cost is about \(2^{124.3}\). This is close
to the standard rho security level and is considered safe.

## Side channels

The Montgomery ladder was designed to make constant-time implementations
easier. RFC 7748 §5.1 still warns that memory access patterns, field
arithmetic, and CPU instructions must not depend on secret bits. Genkin et al.
(2017) demonstrated microarchitectural side-channel attacks on real Curve25519
implementations. Constant-time source code is necessary but not sufficient;
the compiled code and hardware matter.

## Ed25519/X25519 key reuse

The XEdDSA specification describes how to use one key pair for X25519 DH and
Ed25519-compatible signatures safely. It uses domain separation and handles the
sign-bit issue. Using an Ed25519 seed directly for X25519 without such a design
links the keys and creates sign-bit aliases.

## Hybrid post-quantum KEMs

X-Wing (MLKEM768-X25519) combines ML-KEM-768 and X25519 with a hash-based
combiner. Go 1.27 exposes it through `crypto/hpke.MLKEM768X25519()`. A hybrid
is only as good as its combiner; a combiner that ignores one component
collapses the security level to that component.

## P-256 and the 2026 advisory

The December 2026 NSA advisory de-emphasizes ECDH/ECDSA curves other than P-384
and P-521, and all EdDSA, while recommending PQC. It does not publish a
technical attack or claim that P-256 is broken. The relevant implementation
history for P-256 is older and well understood: invalid-curve and invalid-point
attacks when validation is missing, ECDSA nonce reuse/bias, fault attacks, and
side channels. This repository's P-256 scenarios cover those classes and keep
the advisory interpretation separate from the technical results; see
[p256-analysis.md](p256-analysis.md).

## References

See [references.md](references.md) for the detailed bibliography.
