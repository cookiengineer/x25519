# X25519 attack catalog

Generated from `docs/attack-catalog.json` by `cmd/cataloggen`. Do not edit by hand.

Status meanings: `proven` is a mathematical/regression result, `demonstrated` is a runnable PoC, `mitigated` is a negative test against a safe implementation, and `documented` is literature-only or diagnostic-only.

## X25519-MATH-001 — Group order, cofactor and base-point order

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_001_GroupParameters`

**Preconditions**

- reference arithmetic only

**Attack**

Verify p, the curve order 8L, the twist order 4L', and the order L of the base point.

**Expected result**

The parameters match RFC 7748 and the base point has prime order L.

**Mitigation**

- Use the standard parameters without modification.

**References**

- RFC 7748
- Bernstein 2006

## X25519-MATH-002 — Twist order and twist safety

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_002_Twist`

**Preconditions**

- reference arithmetic only

**Attack**

Verify the quadratic twist parameters, the 4L' order formula, and that a sampled twist point is annihilated by the claimed order.

**Expected result**

The standard 4L' parameters, primality of L', and point annihilation are checked. This is a known-parameter/regression check, not an independent point-counting proof.

**Mitigation**

- Use a twist-secure curve such as Curve25519 or reject twist points.

**References**

- SafeCurves twist security
- RFC 7748

## X25519-MATH-013 — Invalid-curve attacks are limited to the quadratic twist

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_013_InvalidCurveLimitedToTwist`

**Preconditions**

- x-only Montgomery ladder
- no full-point input

**Attack**

Try to supply a point from an unrelated curve. An x-only u-coordinate is always on Curve25519 or its quadratic twist.

**Expected result**

Only the twist is reachable, and Curve25519's twist is twist-safe; there is no SIKE-style auxiliary-torsion projection.

**Mitigation**

- Use x-only X25519 or validate full points in generic EC code.

**References**

- SafeCurves invalid-curve attacks
- RFC 7748 §7

## X25519-MATH-003 — Scalar clamping and 251-bit scalar space

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_003_Clamping`

**Preconditions**

- RFC 7748 scalar decoding

**Attack**

Verify that clamping clears bits 0-2 and 255, sets bit 254, and leaves 251 free bits.

**Expected result**

A clamped scalar is 2^254 + 8t with t < 2^251.

**Mitigation**

- Rely on the specified clamping; do not use raw scalar bytes as identifiers.

**References**

- RFC 7748 §5

## X25519-MATH-004 — Low-order point classification

- **Layer:** math
- **Status:** proven
- **Severity:** low
- **Tier:** 1
- **Test:** `TestX25519_MATH_004_LowOrder`

**Preconditions**

- x-only Montgomery arithmetic

**Attack**

Enumerate all points of order dividing 8 on the curve and order dividing 4 on the twist.

**Expected result**

Orders 2, 4 and 8 exist; clamped X25519 maps all of them to zero.

**Mitigation**

- Reject all-zero shared secrets.
- Validate peer public keys against a blocklist or derived check.

**References**

- RFC 7748 §6.1
- libsodium small-order blocklist

## X25519-MATH-005 — Zero shared secret from low-order input

- **Layer:** math
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_MATH_005_ZeroSharedSecret`

**Preconditions**

- protocol accepts an attacker-supplied public key
- zero output is not rejected

**Attack**

Send a low-order point; the clamped scalar produces the all-zero shared secret.

**Expected result**

The attacker knows the shared secret without any private key.

**Mitigation**

- Abort if the X25519 output is all zero.
- Bind the shared secret to a transcript and identity.

**References**

- RFC 7748 §6.1
- SafeCurves small-subgroup attacks

## X25519-MATH-006 — Non-canonical encodings and high-bit masking

- **Layer:** math
- **Status:** proven
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_MATH_006_NonCanonical`

**Preconditions**

- attacker can choose the public-key byte encoding

**Attack**

Use u+p, high-bit-set, or other accepted encodings that map to the same field element.

**Expected result**

X25519 accepts them and computes the same shared secret; naive byte blocklists can be bypassed.

**Mitigation**

- Canonicalize before comparison
- Check the derived shared secret, not only the input bytes.
- Bind the original encoded key in the transcript.

**References**

- RFC 7748 §5
- RFC 7748 §7

## X25519-MATH-007 — Equivalent public keys via low-order addition

- **Layer:** math
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_MATH_007_EquivalentPublicKeys`

**Preconditions**

- clamped scalar
- protocol treats a public key as an identity

**Attack**

Add a low-order point T to a public key P; P+T has a different encoding but the same shared secret.

**Expected result**

Multiple distinct public keys are equivalent under X25519.

**Mitigation**

- Include canonical public keys and identities in the KDF.
- Do not use a shared secret alone as proof of ownership.

**References**

- RFC 7748 §7

## X25519-MATH-008 — Ed25519/Montgomery conversion and sign-bit aliasing

- **Layer:** math
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_MATH_008_EdwardsConversion`

**Preconditions**

- same seed used for Ed25519 and X25519
- public key conversion

**Attack**

Convert an Ed25519 public key to X25519; flipping the Ed25519 sign bit yields a different Ed25519 key with the same X25519 identity.

**Expected result**

The conversion is not injective and links the two key formats.

**Mitigation**

- Use XEdDSA or separate keys.
- Bind the original key type and encoding in the protocol.

**References**

- XEdDSA specification
- RFC 7748 §4.1

## X25519-MATH-009 — RFC 7748 and Wycheproof vectors

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_009_RFC7748`

**Preconditions**

- vendored test vectors

**Attack**

Differential and regression testing against RFC 7748 and Project Wycheproof.

**Expected result**

The reference ladder and crypto/ecdh agree on all accepted vectors. The 1,000,000-iteration RFC vector is available as an opt-in test via X25519_SLOW=1.

**Mitigation**

- Run the vectors on every change.

**References**

- RFC 7748 §5.2
- Project Wycheproof x25519_test.json

## X25519-MATH-010 — Reference ladder differential and fuzz testing

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_MATH_010_ReferenceLadder`

**Preconditions**

- reference ladder
- crypto/ecdh

**Attack**

Fuzz arbitrary 32-byte scalars and points and compare the reference ladder with crypto/ecdh.

**Expected result**

No panics and no disagreement on accepted inputs.

**Mitigation**

- Use the standard library in production.

**References**

- RFC 7748 §5

## X25519-MATH-011 — Private-key byte aliasing

- **Layer:** math
- **Status:** demonstrated
- **Severity:** low
- **Tier:** 1
- **Test:** `TestX25519_MATH_011_PrivateKeyAliasing`

**Preconditions**

- raw private-key bytes used as an identifier

**Attack**

Clamping ignores the low three bits and the top two bits (bit 254 is forced to 1); 32 raw keys map to one scalar.

**Expected result**

Raw private-key fingerprints are not stable identifiers.

**Mitigation**

- Use the public key or a derived key ID, not raw private bytes.

**References**

- RFC 7748 §5

## X25519-MATH-012 — Reduced key space is brute-forceable

- **Layer:** math
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_MATH_012_ReducedKeySpace`

**Preconditions**

- non-standard implementation with a small scalar space

**Attack**

Brute-force a 16-bit scalar space in the deliberately unclamped toy ladder.

**Expected result**

A small projection space is fatal; the real 2^251 space is not.

**Mitigation**

- Use full-size random scalars and the standard clamping rule.

**References**

- Bernstein 2006
- RFC 7748 §7

## X25519-IMPL-001 — Legacy ScalarMult silently returns zero

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_IMPL_001_LegacyScalarMult`

**Preconditions**

- golang.org/x/crypto/curve25519.ScalarMult

**Attack**

Pass a low-order point; ScalarMult writes 32 zero bytes instead of returning an error.

**Expected result**

Callers that do not check for zero accept a known shared secret.

**Mitigation**

- Use curve25519.X25519 or crypto/ecdh and check the error.

**References**

- Go x/crypto/curve25519 documentation

## X25519-IMPL-002 — Canonical low-order blocklist bypass

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_IMPL_002_BlocklistBypass`

**Preconditions**

- blocklist compares exact canonical bytes

**Attack**

Use a non-canonical or high-bit-set encoding of a low-order point.

**Expected result**

The blocklist misses the value while X25519 still produces zero.

**Mitigation**

- Canonicalize first or reject based on the computed shared secret.

**References**

- RFC 7748 §5
- RFC 7748 §7

## X25519-IMPL-003 — Proof of ownership transfers across equivalent public keys

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestX25519_IMPL_003_EquivalentKeyProofReuse`

**Preconditions**

- equivalent public keys
- protocol uses shared-secret knowledge as proof of ownership

**Attack**

Reuse Bob's proof for his public key B with an equivalent public key B' = B+T.

**Expected result**

The proof verifies for a different public key byte string.

**Mitigation**

- Bind canonical public keys and identities in the transcript.

**References**

- RFC 7748 §7

## X25519-IMPL-004 — nacl/box accepts low-order recipient keys

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_IMPL_004_BoxLowOrder`

**Preconditions**

- golang.org/x/crypto/nacl/box
- attacker-controlled or buggy recipient public key

**Attack**

Encrypt to a low-order recipient key; the shared key is zero, so anyone can decrypt.

**Expected result**

The ciphertext is not confidential.

**Mitigation**

- Reject low-order public keys before using box.
- Use crypto/ecdh or HPKE with explicit validation.

**References**

- Go x/crypto/nacl/box
- RFC 7748 §6.1

## X25519-IMPL-005 — HPKE DHKEM(X25519) rejects low-order keys

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_IMPL_005_HPKEDHKEM`

**Preconditions**

- crypto/hpke

**Attack**

Attempt to encapsulate to a low-order X25519 recipient key.

**Expected result**

HPKE rejects the operation.

**Mitigation**

- Keep using crypto/hpke and check errors.

**References**

- RFC 9180
- Go crypto/hpke

## X25519-IMPL-006 — HPKE MLKEM768-X25519 rejects low-order X25519 components

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_IMPL_006_HPKEHybrid`

**Preconditions**

- crypto/hpke hybrid KEM

**Attack**

Construct a hybrid public key with a valid ML-KEM key and a low-order X25519 component.

**Expected result**

HPKE rejects the hybrid key.

**Mitigation**

- Use the standard hybrid KEM and check errors.

**References**

- X-Wing draft
- Go crypto/hpke

## X25519-IMPL-007 — TLS 1.3 X25519 integration

- **Layer:** implementation
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_IMPL_007_TLS13`

**Preconditions**

- crypto/tls
- TLS 1.3

**Attack**

Force an X25519 TLS 1.3 handshake and verify the negotiated group.

**Expected result**

The standard stack negotiates X25519 successfully. Low-order rejection is inherited from crypto/ecdh but is not directly exercised by this integration test.

**Mitigation**

- Use the standard TLS stack and verify certificates.

**References**

- RFC 8446
- RFC 8446 §4.2.8.2

## X25519-IMPL-008 — SSH curve25519-sha256 integration

- **Layer:** implementation
- **Status:** documented
- **Severity:** info
- **Tier:** 2
- **Test:** `TestX25519_IMPL_008_SSH`

**Preconditions**

- golang.org/x/crypto/ssh

**Attack**

Exercise a curve25519-sha256 key exchange. The test uses an insecure host-key callback and does not test low-order rejection.

**Expected result**

The standard SSH stack completes an X25519 handshake. Low-order rejection comes from curve25519.X25519 by source inspection, but this integration test does not exercise it.

**Mitigation**

- Use the standard SSH stack and verify host keys.

**References**

- RFC 8731
- Go x/crypto/ssh

## X25519-IMPL-009 — Unclamped scalar leaks k mod 8 up to sign

- **Layer:** lab
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_IMPL_009_UnclampedSmallSubgroup`

**Preconditions**

- implementation forgot scalar clamping
- attacker can choose peer public key

**Attack**

Send an order-8 point and enumerate the x-coordinate candidate classes.

**Expected result**

At most about two bits leak from the order-8 x-coordinate (four classes); the twist order-4 point gives one bit. This is not a full key recovery against standard X25519.

**Mitigation**

- Always apply RFC 7748 clamping.

**References**

- SafeCurves small-subgroup attacks
- RFC 7748 §5

## X25519-IMPL-010 — Invalid-curve attack on a generic Weierstrass toy

- **Layer:** lab
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestX25519_IMPL_010_InvalidCurve`

**Preconditions**

- generic short-Weierstrass scalar multiplication
- no point validation
- smooth-order attack curves

**Attack**

Send points from other curves with the same a coefficient; recover the scalar modulo small primes and combine with CRT.

**Expected result**

Full recovery of the toy 7-bit scalar.

**Mitigation**

- Use x-only X25519 or validate full points.
- Use twist-safe curves.

**References**

- Biehl-Meyer-Müller 2000
- SafeCurves invalid-curve attacks

## X25519-IMPL-011 — Toy fault injection and scalar recovery

- **Layer:** lab
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestX25519_IMPL_011_FaultInjection`

**Preconditions**

- attacker can induce a scalar fault
- toy scalar space

**Attack**

Flip one scalar bit and brute-force the small scalar from correct/faulty public keys.

**Expected result**

Fault pairs leak scalar information; real X25519 requires a much stronger attack.

**Mitigation**

- Use fault-resistant hardware and verify outputs.

**References**

- Fault attacks on elliptic curves

## X25519-IMPL-012 — Branch-trace and timing harness

- **Layer:** lab
- **Status:** demonstrated
- **Severity:** low
- **Tier:** 2
- **Test:** `TestX25519_IMPL_012_BranchTrace`

**Preconditions**

- implementation with secret-dependent branches

**Attack**

Record ladder branch traces and compare fixed vs scalar-dependent behavior; optionally measure crypto/ecdh timings.

**Expected result**

Naive cswap traces depend on the scalar; constant-time traces do not. Timing results are diagnostic only.

**Mitigation**

- Use constant-time field arithmetic and cswap.
- Review assembly and run dudect/ctgrind-style tools.

**References**

- RFC 7748 §5.1
- Genkin et al. 2017

## X25519-IMPL-013 — crypto/ecdh rejects low-order points

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_IMPL_013_ECDHRejectsLowOrder`

**Preconditions**

- crypto/ecdh

**Attack**

Pass a low-order public key to ECDH.

**Expected result**

ECDH returns an error.

**Mitigation**

- Use crypto/ecdh and check the error.

**References**

- Go crypto/ecdh

## X25519-IMPL-014 — crypto/ecdh accepts non-canonical and twist inputs

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_IMPL_014_ECDHAcceptsNonCanonical`

**Preconditions**

- crypto/ecdh

**Attack**

Pass non-canonical encodings of the same u-coordinate.

**Expected result**

They are accepted and produce the same shared secret.

**Mitigation**

- Canonicalize before using a key as an identifier.

**References**

- RFC 7748 §5
- Go crypto/ecdh

## X25519-PROTO-001 — Unauthenticated ECDH is vulnerable to MITM

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** critical
- **Tier:** 1
- **Test:** `TestX25519_PROTO_001_MITM`

**Preconditions**

- raw ECDH without peer authentication

**Attack**

Terminate two separate X25519 exchanges and relay messages.

**Expected result**

The attacker recovers both session keys.

**Mitigation**

- Authenticate ephemeral keys with signatures or a pre-shared key.
- Bind identities and transcripts.

**References**

- RFC 7748 §6
- TLS 1.3
- Noise

## X25519-PROTO-002 — Static DH is vulnerable to key-compromise impersonation

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_002_KCI`

**Preconditions**

- static DH authentication
- one long-term private key is compromised

**Attack**

Use the compromised private key with the peer's public key, or with an attacker-chosen rogue key, to compute the authentication tag.

**Expected result**

The attacker can compute the shared key and tag for any peer key and is accepted by the compromised party. The test demonstrates both the honest peer key and a rogue key.

**Mitigation**

- Use signed ephemeral DH and bind identities.

**References**

- KCI attacks
- MQV/HMQV literature

## X25519-PROTO-003 — Unknown key share from missing identity binding

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_003_UKS`

**Preconditions**

- signatures cover only ephemeral keys

**Attack**

Give the two parties different views of the peer identity, for example by mapping Mallory's directory entry to Alice's real key; both accept the same key.

**Expected result**

Alice thinks Bob is the peer while Bob thinks Mallory is. The test models the directory substitution explicitly.

**Mitigation**

- Include identities and full transcript in signatures and KDF.

**References**

- Blake-Wilson/Menezes UKS
- RFC 7748 §7

## X25519-PROTO-004 — Unknown key share via equivalent public key

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_PROTO_004_EquivalentKeyUKS`

**Preconditions**

- public key used as identity
- equivalent public key substitution

**Attack**

Replace Bob's public key with an equivalent key and use it as another identity.

**Expected result**

The same shared secret is reached under a different key byte string. The test demonstrates the algebraic equivalence; a full identity-confusion protocol is left as the documented consequence.

**Mitigation**

- Bind canonical public keys and identities in the KDF.

**References**

- RFC 7748 §7

## X25519-PROTO-005 — Low-order server key impersonation

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_005_LowOrderServer`

**Preconditions**

- client accepts a low-order server key
- client does not check zero output

**Attack**

Server sends a low-order point; client derives the known zero secret.

**Expected result**

Attacker predicts the client's session key.

**Mitigation**

- Reject zero shared secrets and validate peer keys.

**References**

- RFC 7748 §6.1

## X25519-PROTO-006 — Low-order client key predicts server session key

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_006_LowOrderClient`

**Preconditions**

- server accepts a low-order client key

**Attack**

Client sends a low-order point; server derives the known zero secret.

**Expected result**

Malicious client predicts the server's session key.

**Mitigation**

- Reject zero shared secrets and validate peer keys.

**References**

- RFC 7748 §6.1

## X25519-PROTO-007 — Ephemeral key reuse breaks forward secrecy

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_007_EphemeralReuse`

**Preconditions**

- RNG failure or static ephemeral key

**Attack**

Reuse the same ephemeral private key across sessions.

**Expected result**

The session key repeats.

**Mitigation**

- Generate a fresh ephemeral key per session with a CSPRNG.

**References**

- RFC 7748 §6

## X25519-PROTO-008 — KDF without transcript binds keys across sessions

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_PROTO_008_TranscriptBinding`

**Preconditions**

- same static keys
- KDF omits transcript

**Attack**

Derive the same key in different sessions.

**Expected result**

Old ciphertexts can be replayed or cross-session keys collide.

**Mitigation**

- Include a transcript hash, nonces and identities in HKDF.

**References**

- RFC 9180
- TLS 1.3 key schedule

## X25519-PROTO-009 — Missing role labels enable reflection

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_PROTO_009_Reflection`

**Preconditions**

- same key in both directions
- same nonce sequence

**Attack**

Reflect a ciphertext back to its sender.

**Expected result**

The sender's receive path accepts its own message.

**Mitigation**

- Derive direction-specific keys.
- Bind roles and message direction.

**References**

- Protocol reflection attacks

## X25519-PROTO-010 — Flawed hybrid combiner ignores the PQ component

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestX25519_PROTO_010_FlawedHybridCombiner`

**Preconditions**

- hybrid protocol with a combiner that uses only X25519

**Attack**

Force the X25519 contribution to zero or known; the PQ contribution is ignored.

**Expected result**

The hybrid collapses to X25519.

**Mitigation**

- Use a standard hybrid KEM combiner such as X-Wing.

**References**

- X-Wing draft
- RFC 9180

## X25519-PROTO-011 — Ed25519/X25519 key reuse and sign-bit aliasing

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestX25519_PROTO_011_KeyReuse`

**Preconditions**

- one seed used for signing and DH

**Attack**

Link the Ed25519 and X25519 keys; flip the Ed25519 sign bit to create an alias with the same X25519 identity.

**Expected result**

Revocation and identity binding can be bypassed.

**Mitigation**

- Use XEdDSA or separate keys.
- Bind key type and encoding.

**References**

- XEdDSA specification

## X25519-PROTO-012 — HPKE base mode low-order recipient

- **Layer:** protocol
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_PROTO_012_HPKEBaseLowOrder`

**Preconditions**

- crypto/hpke DHKEM(X25519)

**Attack**

Seal to a low-order recipient public key.

**Expected result**

HPKE rejects the key.

**Mitigation**

- Use crypto/hpke and check errors.

**References**

- RFC 9180

## X25519-PROTO-013 — Signed ephemeral ECDH mitigates MITM, KCI and UKS

- **Layer:** protocol
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestX25519_PROTO_013_SignedECDHMitigation`

**Preconditions**

- signed ephemeral keys
- identities and transcript bound

**Attack**

Attempt to substitute identities or signatures.

**Expected result**

Verification fails.

**Mitigation**

- Bind identities, ephemeral keys and protocol labels in signatures and KDF.

**References**

- SIGMA
- TLS 1.3
- Noise

## X25519-SIDE-001 — Per-step variable-time ladder leaks scalar bits

- **Layer:** timing
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_SIDE_001_LeakyLadderBitRecovery`

**Preconditions**

- fine-grained local timing or branch observation
- variable-time ladder

**Attack**

Record per-bit timings of a ladder whose work depends on the scalar bit; average repeats and classify each bit.

**Expected result**

The full 8-bit toy scalar is recovered. All non-constant Hamming weights are covered by deterministic traces; all-zero and all-one secrets require an explicit threshold because the trace has no internal contrast.

**Mitigation**

- Use a constant-time conditional swap and constant-time field arithmetic.

**References**

- RFC 7748 §5.1
- Genkin et al. 2017

## X25519-SIDE-002 — Total-time Hamming-weight leak reduces the key space

- **Layer:** timing
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_SIDE_002_HammingWeightLeak`

**Preconditions**

- double-and-add loop with set-bit-dependent work
- remote timing observation

**Attack**

Measure total scalar-multiplication time and classify the Hamming weight of the secret.

**Expected result**

The candidate key space shrinks from 256 to C(8,w); for weight 4 that is 70 keys.

**Mitigation**

- Use a fixed operation sequence, blinding, and constant-time arithmetic.

**References**

- Kocher 1996
- Brumley-Boneh 2003

## X25519-SIDE-003 — Secret-indexed window table leaks nibbles

- **Layer:** timing
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_SIDE_003_WindowTableLookup`

**Preconditions**

- secret-dependent table index
- observable per-lookup timing or cache state

**Attack**

Recover each nibble from per-lookup timing of a 16-entry table; the reproducible test uses the deterministic window-table duration model with noise.

**Expected result**

The full 16-bit toy secret is recovered from noisy per-nibble timings.

**Mitigation**

- Avoid secret table indices; use constant-time selection or a fixed-window comb with masked loads.

**References**

- Bernstein 2005 cache-timing
- Genkin et al. 2017

## X25519-SIDE-004 — Chosen-input timing oracle recovers the scalar

- **Layer:** timing
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_SIDE_004_ChosenInputRecovery`

**Preconditions**

- attacker can choose an input mask
- timing depends on secret bits selected by the mask

**Attack**

Query one-hot inputs and test whether each query is slower than the zero input.

**Expected result**

The full 8-bit toy secret is recovered despite Gaussian and uniform noise.

**Mitigation**

- Remove input-dependent secret branches and use constant-time execution.

**References**

- Kocher 1996
- dudect methodology

## X25519-SIDE-005 — Constant-time ladder negative control

- **Layer:** timing
- **Status:** mitigated
- **Severity:** info
- **Tier:** 2
- **Test:** `TestE2E_SIDE_005_ConstantTimeControl`

**Preconditions**

- fixed operation sequence
- constant-time conditional swap

**Attack**

Apply the same per-bit timing analysis to a constant-work ladder.

**Expected result**

The timing spread is small and the bit-recovery attack has no signal.

**Mitigation**

- Keep the operation sequence and memory access pattern secret-independent.

**References**

- RFC 7748 §5.1

## X25519-SIDE-006 — Dudect-style measurement of crypto/ecdh X25519

- **Layer:** timing
- **Status:** documented
- **Severity:** info
- **Tier:** 2
- **Test:** `TestE2E_SIDE_006_CryptoECDHDudect`

**Preconditions**

- local measurement environment
- many samples

**Attack**

Compare a fixed X25519 private key with a pool of random private keys using Welch t, p-value, effect size and bootstrap CI.

**Expected result**

Diagnostic only. A significant result would be a finding; a non-significant result does not prove constant-time behavior.

**Mitigation**

- Use constant-time implementations and review the compiled code; use dudect/ctgrind for assurance.

**References**

- dudect
- Reparaz et al. 2017
- Genkin et al. 2017

## X25519-SIDE-007 — Timing harness validation

- **Layer:** timing
- **Status:** proven
- **Severity:** info
- **Tier:** 2
- **Test:** `TestE2E_SIDE_007_HarnessValidation`

**Preconditions**

- simulated distributions with known properties

**Attack**

Run A/A and A/B trials through the statistical harness.

**Expected result**

A/A false positives stay near the nominal rate and a known mean shift is detected reliably.

**Mitigation**

- Validate any side-channel harness before trusting its results.

**References**

- dudect
- TVLA

## X25519-RNG-001 — Weak ephemeral RNG allows full session-key recovery

- **Layer:** randomness
- **Status:** demonstrated
- **Severity:** critical
- **Tier:** 1
- **Test:** `TestE2E_RNG_001_WeakEphemeralRNG`

**Preconditions**

- ephemeral private key has low entropy
- attacker observes the public key

**Attack**

Brute-force the small seed space, match the public key, recover the ephemeral private key and derive the session key.

**Expected result**

A 12-bit seed space is recovered in well under a second; a 16-bit space is only 65,536 candidates.

**Mitigation**

- Use a CSPRNG
- Detect fork/snapshot RNG reuse
- Run entropy health tests
- Use fresh ephemeral keys

**References**

- NIST SP 800-90B
- RFC 7748 §6

## X25519-RNG-002 — Fork or snapshot RNG reuse repeats session keys

- **Layer:** randomness
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestE2E_RNG_002_ForkSnapshotReuse`

**Preconditions**

- VM snapshot, fork, or cloned container restores RNG state

**Attack**

Two sessions generate identical ephemeral keys; recorded traffic from one session decrypts with the other session's state. The test models the RNG-state reuse by supplying the same private-key bytes.

**Expected result**

Forward secrecy is lost and recorded ciphertext is replayed.

**Mitigation**

- Mix fresh OS entropy after fork/snapshot
- Use fork-safe RNG APIs
- Rotate ephemeral keys

**References**

- CVE-2008-0166 Debian OpenSSL RNG
- NIST SP 800-90B

## X25519-FAULT-001 — Faulted zero-check re-enables low-order attacks

- **Layer:** fault
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_FAULT_001_ZeroCheckBypass`

**Preconditions**

- attacker can fault the shared-secret validation

**Attack**

Skip or corrupt the all-zero check after a low-order peer key is processed.

**Expected result**

The known zero shared secret is accepted and the attacker decrypts the session.

**Mitigation**

- Use redundant checks and fault detection
- Reject low-order keys before use
- Use hardware with fault countermeasures

**References**

- Fault attacks on elliptic curves
- RFC 7748 §6.1

## X25519-FAULT-002 — Toy differential fault analysis recovers a scalar

- **Layer:** fault
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_FAULT_002_ScalarFaultRecovery`

**Preconditions**

- attacker can inject a scalar fault and observe correct/faulty outputs

**Attack**

Flip one scalar bit and brute-force the small toy scalar from the output pair.

**Expected result**

The toy scalar is recovered; a real X25519 fault attack requires a precise hardware fault model.

**Mitigation**

- Fault-resistant hardware
- Verify outputs
- Use redundant scalar multiplication

**References**

- Biehl-Meyer-Müller 2000
- Differential fault analysis literature

## X25519-PROTO-015 — Hybrid downgrade strips the post-quantum component

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_PROTO_015_HybridDowngrade`

**Preconditions**

- negotiation allows classical-only fallback
- attacker can modify the offer

**Attack**

Remove the MLKEM768-X25519 suite from the client offer so the server selects X25519.

**Expected result**

The connection succeeds with classical-only security; a future quantum attacker can harvest and decrypt.

**Mitigation**

- Require hybrid suites
- Authenticate the negotiation
- Do not allow silent classical fallback

**References**

- X-Wing draft
- RFC 9180

## X25519-PROTO-016 — Cross-protocol key reuse and sign-bit alias

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestE2E_PROTO_016_CrossProtocolKeyReuse`

**Preconditions**

- same seed used for Ed25519 and X25519
- revocation or identity list keyed by Ed25519 bytes

**Attack**

Link the two key formats and flip the Ed25519 sign bit to create a new byte string with the same X25519 identity.

**Expected result**

The alias is not revoked but still maps to the same X25519 key.

**Mitigation**

- Use separate keys or XEdDSA
- Bind key type and encoding in identities

**References**

- XEdDSA specification

## X25519-PROTO-017 — Key-share replay reuses a session key

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_PROTO_017_KeyShareReplay`

**Preconditions**

- no ephemeral freshness or nonce binding

**Attack**

Replay the same key shares in a new session and reuse the previous session key.

**Expected result**

Recorded ciphertext opens in the replayed session.

**Mitigation**

- Fresh ephemeral keys per session
- Bind nonces and transcript
- Reject replayed key shares

**References**

- TLS 1.3 transcript binding
- Noise protocol framework

## X25519-PROTO-018 — Missing key confirmation hides a key mismatch

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_PROTO_018_MissingKeyConfirmation`

**Preconditions**

- handshake returns success before key confirmation

**Attack**

Give the parties different transcripts so they derive different keys but both believe the handshake succeeded.

**Expected result**

The mismatch is detected only when application traffic fails.

**Mitigation**

- Add explicit key confirmation
- Bind the transcript into the KDF
- Authenticate the handshake

**References**

- SIGMA
- TLS 1.3
- Noise

## X25519-PROTO-019 — Raw shared-secret downgrade removes transcript separation

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_PROTO_019_RawSharedSecretDowngrade`

**Preconditions**

- protocol permits a raw-X25519 mode

**Attack**

Force the raw mode and use the shared secret directly as a channel key across sessions.

**Expected result**

The key repeats and recorded ciphertext decrypts.

**Mitigation**

- Always derive keys with HKDF and a transcript
- Do not negotiate raw shared-secret modes

**References**

- RFC 9180
- TLS 1.3 key schedule

## X25519-IMPL-015 — Generic invalid-curve fallback recovers a scalar

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_IMPL_015_GenericInvalidCurve`

**Preconditions**

- full-point generic EC API
- no curve validation
- same short-Weierstrass a coefficient

**Attack**

Send points from smooth-order curves with different b coefficients and combine residues with CRT.

**Expected result**

The toy secret is recovered modulo lcm(3,5,7,13,2) = 2730. The test uses a secret below that bound, so the recovered value is exact for the test case.

**Mitigation**

- Use x-only X25519
- Validate full points
- Use twist-safe curves

**References**

- Biehl-Meyer-Müller 2000
- SafeCurves invalid-curve attacks

## X25519-IMPL-016 — Weak passphrase-derived private key

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_IMPL_016_WeakPassphrase`

**Preconditions**

- private key derived from a low-entropy passphrase
- offline attacker

**Attack**

Run a dictionary attack against the derived X25519 public key.

**Expected result**

The passphrase and private key are recovered.

**Mitigation**

- Use a memory-hard KDF with a strong salt
- Enforce passphrase entropy
- Use hardware-backed keys

**References**

- Argon2
- scrypt
- PBKDF2

## X25519-MATH-014 — No feasible classical primitive break

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestE2E_MATH_014_PrimitiveBreakInfeasible`

**Preconditions**

- correct X25519 implementation

**Attack**

Attempt discrete-log or brute-force recovery of the clamped scalar.

**Expected result**

The subgroup is about 2^252 and Pollard rho is about 2^126; the clamped scalar space is 2^251. This is a parameter/known-result check, not a proof of hardness.

**Mitigation**

- None needed for the primitive; migrate to hybrids for quantum resistance

**References**

- RFC 7748 §7
- SafeCurves

## X25519-MATH-015 — x-only invalid-curve attack is limited to the twist

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestE2E_MATH_015_XOnlyInvalidCurve`

**Preconditions**

- x-only Montgomery ladder

**Attack**

Try to supply a point from an unrelated curve.

**Expected result**

Every x-coordinate is on Curve25519 or its quadratic twist, and the twist is twist-safe. The test samples this identity rather than enumerating the field.

**Mitigation**

- Use x-only X25519 or validate full points

**References**

- SafeCurves invalid-curve attacks
- RFC 7748 §7

## X25519-MATH-016 — Low-order x-only leak is bounded

- **Layer:** math
- **Status:** proven
- **Severity:** low
- **Tier:** 1
- **Test:** `TestE2E_MATH_016_LowOrderLeakBound`

**Preconditions**

- unclamped scalar
- attacker can choose the peer point

**Attack**

Use an order-8 point to recover the scalar residue.

**Expected result**

The x-coordinate identifies k modulo 8 only up to sign; the candidate set has at most four entries and cannot recover the full key. The test checks one representative secret; the bound is mathematical.

**Mitigation**

- Always clamp the scalar

**References**

- SafeCurves small-subgroup attacks
- RFC 7748 §5

## X25519-SIDE-008 — Cache-line attack model on table-based implementations

- **Layer:** timing
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_SIDE_008_CacheLineProbe`

**Preconditions**

- secret-indexed table
- co-resident cache attacker
- cache observation model; real hardware access for a physical attack

**Attack**

Model a line-aligned secret-indexed table and Prime+Probe-style hit/miss timing; recover the secret cache line.

**Expected result**

The secret cache line is recovered from noisy observations. This is a model; real eviction-set attacks require hardware support.

**Mitigation**

- Avoid secret table indices
- Use constant-time selection
- Use a constant-time implementation

**References**

- Genkin et al. 2017
- Bernstein 2005 cache-timing

## X25519-FAULT-003 — Faulted scalar clamp exposes small-subgroup residues

- **Layer:** fault
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_FAULT_003_ClampBypass`

**Preconditions**

- attacker can skip the clamp step
- unclamped scalar
- attacker can choose the peer point

**Attack**

Use an order-8 point after bypassing the clamp; recover the scalar residue modulo 8.

**Expected result**

The clamped path returns zero; the faulted path exposes x-only candidate classes.

**Mitigation**

- Protect the clamp step with fault detection
- Use a constant-time implementation with redundant checks

**References**

- RFC 7748 §5
- SafeCurves small-subgroup attacks

## X25519-FAULT-004 — Safe-error oracle recovers scalar bits

- **Layer:** fault
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_FAULT_004_SafeError`

**Preconditions**

- attacker can fault conditional operations
- dummy operations are used for zero bits

**Attack**

Inject a fault into each conditional operation; masked faults indicate zero bits and observable faults indicate one bits.

**Expected result**

The full toy secret byte is recovered.

**Mitigation**

- Avoid secret-dependent dummy operations
- Use balanced, constant-time code and fault detection

**References**

- Safe-error attacks
- Fault analysis literature

## X25519-PROTO-020 — Key rotation/revocation failure accepts historical keys

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_PROTO_020_KeyRotationFailure`

**Preconditions**

- registry records revocation but lookup ignores it
- historical keys retained

**Attack**

Continue using a revoked old key after rotation.

**Expected result**

The old key is still accepted.

**Mitigation**

- Make revocation authoritative in the lookup path
- Remove historical keys
- Add rotation regression tests

**References**

- Key management best practices

## X25519-PROTO-021 — Harvest-now-decrypt-later against classical-only traffic

- **Layer:** protocol
- **Status:** documented
- **Severity:** high
- **Tier:** 2
- **Test:** `TestE2E_PROTO_021_HarvestNowDecryptLater`

**Preconditions**

- recorded X25519 traffic
- future quantum attacker

**Attack**

Record traffic now; a future quantum computer recovers the ephemeral private key and decrypts it. The test simulates the break by supplying the recovered private key.

**Expected result**

Classical-only traffic is decryptable after the simulated future break; hybrid KEMs are the mitigation. This is a model, not a present-day cryptanalytic result.

**Mitigation**

- Deploy hybrid post-quantum KEMs
- Avoid long-lived classical-only confidentiality

**References**

- NIST post-quantum migration
- X-Wing draft

## X25519-IMPL-017 — Error behavior fingerprints X25519 implementations

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** low
- **Tier:** 2
- **Test:** `TestE2E_IMPL_017_ErrorOracleFingerprinting`

**Preconditions**

- attacker can send twist/non-canonical/low-order inputs and observe acceptance

**Attack**

Probe the implementation with edge-case keys and classify its validation policy.

**Expected result**

The probe produces a stable fingerprint for Go's crypto/ecdh policy. The same edge-case probe can distinguish strict, twist-accepting, non-canonical-accepting and low-order-accepting implementations, but this test only exercises crypto/ecdh.

**Mitigation**

- Use a consistent validation policy
- Avoid leaking implementation-specific errors

**References**

- RFC 7748 §7
- Wycheproof edge cases

## X25519-IMPL-018 — Key-type confusion accepts Ed25519 bytes as X25519

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 2
- **Test:** `TestE2E_IMPL_018_KeyTypeConfusion`

**Preconditions**

- 32-byte key material crosses protocol or API boundaries
- key type is not bound

**Attack**

Use a 32-byte Ed25519 public key as an X25519 public key.

**Expected result**

The API accepts it and performs X25519, silently confusing the key type.

**Mitigation**

- Bind key type and algorithm in certificates, wire formats and KDF context

**References**

- XEdDSA
- Key type confusion literature

## P256-MATH-001 — P-256 group parameters and cofactor

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_MATH_001_Parameters`

**Preconditions**

- reference arithmetic only

**Attack**

Verify p, a, b, n, cofactor 1, the base-point order n, and the twist order 2p+2-n.

**Expected result**

The P-256 parameters match the standard and the main group has prime order.

**Mitigation**

- Use the standard P-256 parameters without modification.

**References**

- FIPS 186-5
- SEC 2
- RFC 6090

## P256-MATH-002 — SEC1 point encoding and validation

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_MATH_002_Encoding`

**Preconditions**

- SEC1 compressed and uncompressed encodings

**Attack**

Round-trip valid points and feed infinity, wrong lengths, unknown prefixes, non-canonical coordinates, and off-curve points.

**Expected result**

Valid encodings round-trip; malformed, non-canonical, infinity, and off-curve encodings are rejected.

**Mitigation**

- Validate prefix, length, coordinate range, and curve equation before use.

**References**

- SEC 1 v2.0
- RFC 5480

## P256-MATH-003 — Reference arithmetic differential testing

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_MATH_003_Differential`

**Preconditions**

- reference affine arithmetic
- crypto/elliptic

**Attack**

Compare reference P-256 scalar multiplication with crypto/elliptic.P256 on deterministic scalars.

**Expected result**

The reference and standard-library implementations agree.

**Mitigation**

- Use a reviewed implementation in production.

**References**

- FIPS 186-5
- Go crypto/elliptic

## P256-MATH-004 — P-256 invalid coordinate handling

- **Layer:** math
- **Status:** proven
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_MATH_004_InvalidCoordinates`

**Preconditions**

- affine point representation

**Attack**

Pass infinity, off-curve points, and non-canonical raw coordinates to the reference validator.

**Expected result**

Validate rejects them; NewPoint canonicalization is not a substitute for validation.

**Mitigation**

- Call Validate on untrusted points before arithmetic.

**References**

- SEC 1 v2.0
- FIPS 186-5

## P256-IMPL-001 — crypto/ecdh P-256 rejects invalid points

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_IMPL_001_ECDHValidation`

**Preconditions**

- crypto/ecdh
- P-256

**Attack**

Pass infinity, compressed, non-canonical, and off-curve public keys to crypto/ecdh.P256.

**Expected result**

crypto/ecdh rejects invalid encodings and accepts valid uncompressed points.

**Mitigation**

- Use crypto/ecdh and check every error.

**References**

- FIPS 186-5
- Go crypto/ecdh

## P256-IMPL-002 — P-256 ECDSA sign and verify integration

- **Layer:** implementation
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_IMPL_002_ECDSA`

**Preconditions**

- crypto/ecdsa
- P-256

**Attack**

Sign a message and attempt verification with a modified message.

**Expected result**

Valid signatures verify; modified messages are rejected. This is an integration check, not a proof of nonce security.

**Mitigation**

- Use crypto/ecdsa and a secure RNG; never reuse nonces.

**References**

- FIPS 186-5
- Go crypto/ecdsa

## P256-IMPL-003 — TLS 1.3 P-256 integration

- **Layer:** implementation
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_IMPL_003_TLS13`

**Preconditions**

- crypto/tls
- TLS 1.3
- P-256

**Attack**

Force a TLS 1.3 handshake with P-256 and verify the negotiated group.

**Expected result**

The standard stack negotiates P-256 and completes the handshake.

**Mitigation**

- Use the standard TLS stack and verify certificates.

**References**

- RFC 8446
- NIST SP 800-56A

## P256-IMPL-004 — P-256 private scalar bounds

- **Layer:** implementation
- **Status:** mitigated
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256_IMPL_004_ScalarBounds`

**Preconditions**

- crypto/ecdh
- P-256

**Attack**

Supply zero, n, and n-1 as private scalars.

**Expected result**

Zero and n are rejected; n-1 is accepted.

**Mitigation**

- Let the standard API validate private scalars.

**References**

- FIPS 186-5
- NIST SP 800-56A

## P256-IMPL-005 — ECDSA nonce reuse recovers the P-256 private key

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestP256_IMPL_005_NonceReuse`

**Preconditions**

- ECDSA signature generation
- same nonce used twice

**Attack**

Sign two different messages with the same nonce and recover the private key from the shared r value.

**Expected result**

The private key and nonce are recovered.

**Mitigation**

- Use RFC 6979 deterministic or hedged nonces; never reuse a nonce.

**References**

- FIPS 186-5
- RFC 6979
- PS3 nonce-reuse history

## P256-IMPL-006 — Small-nonce bias recovers the P-256 private key

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestP256_IMPL_006_SmallNonce`

**Preconditions**

- ECDSA signature generation
- nonce drawn from a small space

**Attack**

Brute-force a small nonce range against one signature and recover the private key.

**Expected result**

The private key is recovered when the nonce space is small enough.

**Mitigation**

- Use full-entropy nonces; use deterministic or hedged signing.

**References**

- FIPS 186-5
- RFC 6979

## P256-IMPL-007 — Invalid-curve attack with P-256's a = -3

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestP256_IMPL_007_InvalidCurve`

**Preconditions**

- generic short-Weierstrass implementation
- no point validation
- same a coefficient

**Attack**

Send smooth-order points from curves with a = -3 and combine residues with CRT.

**Expected result**

The toy secret is recovered modulo 3*5*7*11*13*17 = 255255.

**Mitigation**

- Validate points including the curve equation and subgroup; use standard ECDH.

**References**

- Biehl-Meyer-Muller 2000
- Jager-Schwenk-Somorovsky 2015

## P256-IMPL-008 — Faulted ECDSA nonce recovers the P-256 private key

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestP256_IMPL_008_FaultedNonce`

**Preconditions**

- ECDSA signature generation
- known additive fault in nonce generation

**Attack**

Obtain signatures under nonces k and k+delta with known delta and solve the ECDSA equations for d.

**Expected result**

The private key is recovered from the faulty/correct signature pair.

**Mitigation**

- Detect and abort on faulted nonce generation; use hedged/deterministic nonces and fault countermeasures.

**References**

- Biehl-Meyer-Muller 2000
- FIPS 186-5
- RFC 6979

## P256-PROTO-001 — Unauthenticated P-256 ECDH is vulnerable to MITM

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 1
- **Test:** `TestP256_PROTO_001_MITM`

**Preconditions**

- raw P-256 ECDH without authentication

**Attack**

Terminate two P-256 exchanges and relay messages.

**Expected result**

The attacker recovers both session keys.

**Mitigation**

- Authenticate ephemeral keys and bind identities and transcripts.

**References**

- NIST SP 800-56A
- RFC 8446

## P256-PROTO-002 — ECDSA signature malleability on P-256

- **Layer:** protocol
- **Status:** demonstrated
- **Severity:** medium
- **Tier:** 1
- **Test:** `TestP256_PROTO_002_SignatureMalleability`

**Preconditions**

- ECDSA signatures
- protocol treats signature bytes as unique

**Attack**

Replace (r, s) with (r, n-s).

**Expected result**

Both signatures verify, so byte-based replay or identity checks can be bypassed.

**Mitigation**

- Enforce canonical low-s signatures; bind the transcript; do not use signature bytes as unique identity.

**References**

- FIPS 186-5
- BIP 62

## P256-IMPL-009 — Partial-nonce leakage recovers the P-256 private key

- **Layer:** implementation
- **Status:** demonstrated
- **Severity:** high
- **Tier:** 2
- **Test:** `TestP256PartialNonceHNP`

**Preconditions**

- ECDSA signature generation
- nonce high bits leak or are predictable
- enough signatures under the same key

**Attack**

Model full-width nonces with 128 known high bits and 128 unknown low bits; solve the hidden-number problem with LLL over three signatures and recover the private key.

**Expected result**

The private key and all nonces are recovered; full-entropy nonces defeat the same solver.

**Mitigation**

- Use RFC 6979 deterministic or hedged signing; never expose or bias the nonce; use a full-entropy CSPRNG.

**References**

- Boneh-Venkatesan 1996
- Nguyen-Shparlinski 2002
- Breitner-Heninger 2019
- RFC 6979

## P256-SIDE-001 — P-256 ECDH key-pool timing diagnostic

- **Layer:** timing
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256ECDHTiming`

**Preconditions**

- local timing observation
- crypto/ecdh.P256
- comparable key pools

**Attack**

Compare crypto/ecdh.P256 ECDH timings across two disjoint private-key pools to look for key-dependent timing.

**Expected result**

No significant difference was observed across the tested seeds; this is a diagnostic and does not prove constant-time behavior.

**Mitigation**

- Use the standard constant-time API; re-run on the target hardware before drawing conclusions.

**References**

- dudect
- Go crypto/ecdh

## P256-SIDE-002 — P-256 ECDH Hamming-weight timing diagnostic

- **Layer:** timing
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256ECDHWeightTiming`

**Preconditions**

- local timing observation
- crypto/ecdh.P256
- low- and high-weight scalars

**Attack**

Compare crypto/ecdh.P256 ECDH timings for low-Hamming-weight and high-Hamming-weight private scalars.

**Expected result**

No significant difference was observed across the tested seeds; this targets double-and-add leakage but does not prove constant-time behavior.

**Mitigation**

- Use constant-time scalar multiplication without secret-dependent branches or table indices.

**References**

- dudect
- Go crypto/ecdh

## P256-SIDE-003 — P-256 ECDSA signing timing diagnostic

- **Layer:** timing
- **Status:** documented
- **Severity:** info
- **Tier:** 1
- **Test:** `TestP256ECDSATiming`

**Preconditions**

- local timing observation
- crypto/ecdsa
- deterministic RFC 6979 signing

**Attack**

Compare deterministic crypto/ecdsa signing timings across two disjoint private-key pools.

**Expected result**

No significant difference was observed across the tested seeds; this is a diagnostic and does not prove constant-time behavior.

**Mitigation**

- Use the standard library and re-run the diagnostic on the target hardware; do not treat a single run as proof.

**References**

- RFC 6979
- Go crypto/ecdsa

