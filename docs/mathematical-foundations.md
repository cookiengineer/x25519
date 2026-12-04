# Mathematical foundations

## Field and curve

Curve25519 is defined over

\[
p = 2^{255}-19
\]

with the Montgomery curve

\[
E: v^2 = u^3 + A u^2 + u, \qquad A = 486662.
\]

`p` is prime and \(p \equiv 1 \pmod 4\). The curve has a cofactor of 8:

\[
\#E(\mathbb F_p) = 8L,
\]

where

\[
L = 2^{252} + 27742317777372353535851937790883648493
\]

is prime. The standard base point is \(u=9\), with

\[
v = 14781619447589544791020593568409986887264606134616475288964881837755586237401.
\]

It has order \(L\), not merely \(8L\).

## The quadratic twist

The non-trivial quadratic twist \(E'\) has order

\[
\#E'(\mathbb F_p) = 2p + 2 - 8L = 4L',
\]

where

\[
L' = 2^{253} - 55484635554744707071703875581767296995
\]

is prime. The twist cofactor is 4. Curve25519 is *twist-safe*: the largest
prime factor of the twist order is about \(2^{253}\), so a clamped scalar
(multiple of 8) removes the cofactor-4 component and leaves the large prime
subgroup. SafeCurves estimates the combined small-subgroup/twist attack cost
for Curve25519 at about \(2^{124.3}\).

## X25519 scalar decoding

RFC 7748 clamps a 32-byte little-endian scalar \(k\):

```text
k[0]  &= 248   // clear bits 0,1,2
k[31] &= 127   // clear bit 255
k[31] |= 64    // set bit 254
```

Thus

\[
k = 2^{254} + 8t, \qquad 0 \le t < 2^{251}.
\]

The scalar space therefore has \(2^{251}\) elements, not \(2^{256}\) and not a
small projection space. The clamping is what makes low-order curve and twist
components vanish:

\[
[8t]P = [t]([8]P) = \mathcal O
\]

for any point \(P\) whose order divides 8 (or divides 4 on the twist).

## Low-order points

The x-coordinate alone does not determine the sign of \(v\). The relevant
small-order classes are:

| canonical u | group | order |
|---|---|---|
| `0` | curve and twist | 2 |
| `1` | curve | 4 |
| `p-1` | twist | 4 |
| `325606250916557431795983626356110631294008115727848805560023387167927233504` | curve | 8 |
| `39382357235489614581723060781553021112529911719440698176882885853963445705823` | curve | 8 |

The identity is not represented by an affine u-coordinate. When a clamped
scalar is multiplied by any of these points, the ladder returns the identity,
which is encoded as the all-zero 32-byte string.

For an *unclamped* scalar, the x-coordinate still hides the sign: \(u(P) =
u(-P)\). On an order-8 point there are therefore four observable output classes
(about two bits), not a full \(k \bmod 8\) leak. On an order-4 twist point there
are two classes (about one bit). The toy lab test
`X25519-IMPL-009` enumerates these candidate sets.

The well-known libsodium blocklist also includes non-canonical encodings of
`0` and `1` (`p`, `p+1`) because those are accepted by RFC 7748.

## Non-canonical encodings

RFC 7748 requires X25519 implementations to:

1. mask the most significant bit of the final byte, and
2. accept values up to \(2^{255}-1\) and reduce them modulo \(p\).

Consequences:

- `u + p` is an equivalent encoding only when \(u+p < 2^{255}\), which means
  only very small canonical values (in practice \(u < 19\)).
- Setting bit 255 is always ignored, so every key has a high-bit-set alias.
- A blocklist that compares canonical byte strings can be bypassed with these
  aliases. Canonicalize first, or check the computed shared secret.

## Equivalent public keys

Because X25519 uses a clamped scalar \(k = 8t\), adding any low-order point
\(T\) with \(8T=\mathcal O\) gives

\[
[k](P+T) = [k]P + [k]T = [k]P.
\]

Therefore, for each public key \(P\), there are multiple distinct public-key
encodings \(P+T\) that produce exactly the same shared secret with every
clamped scalar. On the main curve there are 8 such points; on the twist, 4.

This is why RFC 7748 §7 warns that a public key used as an identifier, or
knowledge of a shared secret used as proof of ownership, can be ambiguous. The
KDF and authentication transcript must bind the canonical public keys and the
identities, not just the DH value.

## Ed25519 conversion

Curve25519 is birationally equivalent to edwards25519:

\[
-x^2 + y^2 = 1 + d x^2 y^2,
\]

with

\[
d = \frac{-121665}{121666} \bmod p.
\]

The birational maps are:

\[
(u,v) = \left(\frac{1+y}{1-y}, \sqrt{-486664}\frac{u}{x}\right),
\qquad
(x,y) = \left(\sqrt{-486664}\frac{u}{v}, \frac{u-1}{u+1}\right).
\]

For public-key conversion only the y-coordinate is needed:

\[
u = \frac{1+y}{1-y}.
\]

The Ed25519 compressed public key stores y plus a sign bit for x. The map to
X25519 ignores that sign bit. Consequently:

- two Ed25519 public keys that differ only in the sign bit map to the same
  X25519 public key;
- a revocation list keyed by Ed25519 bytes does not necessarily revoke the
  X25519 identity, and vice versa;
- using the same seed for Ed25519 signatures and X25519 DH links the two keys.

Use separate keys, or a construction designed for joint use such as XEdDSA.

## P-256

P-256 (secp256r1) is a short-Weierstrass curve

\[
y^2 = x^3 - 3x + b
\]

over \(p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1\). It has prime group order
\(n\) and cofactor 1, so every non-identity point on the main curve is in the
prime-order group. Unlike X25519, P-256 uses full SEC1 point encodings and
requires point validation; ECDSA adds nonce-reuse and nonce-bias attacks.
See [p256-analysis.md](p256-analysis.md) for parameters, encodings, and the
attack matrix.

## Security assumptions

X25519 is a Diffie-Hellman function on a prime-order group. Its security rests
on the hardness of the computational Diffie-Hellman problem in the subgroup of
order \(L\). Pollard rho gives about \(2^{126}\) work; there is no known
sub-exponential classical attack.

The x-coordinate identifies a point up to sign. This is fine for DH because
both signs produce the same shared x-coordinate, but protocol designers should
not treat the x-coordinate as a unique point identifier without accounting for
this.

## Why the SIKE/SIDH comparison does not apply

SIKE/SIDH published auxiliary torsion-point images in addition to the secret
isogeny. The Castryck-Decru attack uses those images, Kani's reducibility
criterion, and genus-2 gluing to recover the secret isogeny in polynomial time
(for SIKE parameters). That is a structural break of the published projection,
not a brute-force over a small space.

X25519 publishes one Montgomery x-coordinate. It has no auxiliary torsion
images, no isogeny walk, and no small component other than the order-8/order-4
cofactor that clamping removes. The correct comparison is:

- SIKE/SIDH: auxiliary data made the secret projection recoverable.
- X25519: the public projection is a single element of a large prime-order
  group; the only small projection is the cofactor, and clamping neutralizes
  it.

## Side channels

The Montgomery ladder performs the same sequence of field operations for every
scalar. RFC 7748 recommends a constant-time conditional swap. However, the
ladder alone does not guarantee constant-time behavior:

- field multiplication, inversion and reduction must not branch on secret data;
- memory access patterns must not depend on scalar bits;
- the compiler and CPU must not introduce secret-dependent branches;
- higher-level code must not leak through error paths or variable-time parsing.

Go's `crypto/ecdh` X25519 implementation uses constant-time field elements and a
constant-time swap. The tests in this repository can demonstrate the principle
with a branch-trace model, but they cannot prove the absence of a hardware
side channel. Use code review and specialized tools for that.

## Fault attacks

A fault in the scalar, ladder state or field arithmetic can produce a faulty
public key or shared secret that leaks information about the secret. Real fault
attacks require physical access or a compromised execution environment. The
repository includes only a toy demonstration on a small scalar space.

## Quantum

Shor's algorithm breaks X25519 on a sufficiently large quantum computer.
Post-quantum migration should use a hybrid construction such as
MLKEM768-X25519 (X-Wing), and must use a proper combiner that binds both
secrets and the ciphertext/public-key context.
