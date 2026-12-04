# Executive summary

This audit exercises X25519 at four layers: the primitive, Go
implementations, key-exchange protocols, and timing/fault side channels.

## Bottom line

X25519 itself is not broken. It is a prime-order-group Diffie-Hellman
primitive with a well-understood security level of roughly 126 bits against
Pollard rho. The cofactor of 8 is handled by scalar clamping, and Curve25519 is
twist-safe. There is no small, brute-forceable projection space analogous to
the auxiliary-torsion data that broke SIKE/SIDH.

The real failures found by the scenarios are:

1. **Low-order points and zero shared secrets.** Implementations or protocols
   that accept attacker-supplied public keys without rejecting the all-zero
   output can be forced onto a known key. `crypto/ecdh` and `crypto/hpke` are
   safe; `golang.org/x/crypto/nacl/box` is not, and the deprecated
   `curve25519.ScalarMult` silently zeroes.
2. **Blocklist bypass.** A blocklist that compares only canonical low-order
   byte strings is bypassed by non-canonical encodings and high-bit variants
   that RFC 7748 requires implementations to accept.
3. **Equivalent public keys.** For any clamped scalar, adding a low-order point
   to a public key gives a different key encoding with the same shared secret.
   Protocols that use key bytes as identity or rely on shared-secret knowledge
   as proof of ownership can be confused.
4. **Protocol composition.** Raw ECDH has no authentication. Static DH is
   vulnerable to key-compromise impersonation. Missing identity binding gives
   unknown key shares. Missing transcript binding gives cross-session key
   reuse. Missing direction labels allow reflection. Flawed hybrid combiners
   collapse to X25519.
5. **Key-format reuse.** An Ed25519 seed can be converted to an X25519 key.
   The conversion ignores the Ed25519 sign bit, so two Ed25519 public keys can
   share one X25519 identity.
6. **Timing leakage.** Variable-time ladders, set-bit-dependent loops and
   secret-indexed tables leak enough timing information to recover toy keys.
   The harness also provides an opt-in dudect-style measurement for
   `crypto/ecdh`; no significant difference was observed in the local test
   environment, which is not proof of constant-time behavior.
7. **Weak randomness.** A 12-bit ephemeral seed was brute-forced to recover the
   session key. Fork/snapshot RNG reuse repeated keys and allowed replay of
   recorded traffic.
8. **Faults.** A faulted zero-check accepted a low-order key; a faulted clamp
   exposed small-subgroup residues; safe-error and correct/faulty output pairs
   recovered scalar bits.
9. **Downgrade and replay.** Stripping the post-quantum component, negotiating
   a raw shared-secret mode, replaying key shares, or omitting key confirmation
   all produced practical session-key or identity failures.
10. **Key management and type confusion.** Revoked historical keys remained
    valid, Ed25519 bytes were accepted as X25519, and validation errors
    fingerprinted the implementation. Harvest-now-decrypt-later showed why
    classical-only traffic is not future-proof.

## What is not claimed

- No new cryptanalysis of Curve25519.
- No recovery of a full X25519 private key from a low-order-point attack on a
  correctly clamped scalar. On an unclamped scalar, the x-only output leaks at
  most \(k \bmod 8\) up to sign (about two bits), not the whole key.
- No proof of constant-time behavior from unit tests. The timing harness is a
  diagnostic.
- No practical fault attack against Go's `crypto/ecdh`; the fault scenario is a
  toy demonstration.

## Highest-value defensive rules

- Use `crypto/ecdh` or `crypto/hpke` and check every error.
- Reject all-zero shared secrets.
- Canonicalize or, better, bind the exact public key and identity in the KDF.
- Use ephemeral keys, signed transcripts, and direction-specific keys.
- Do not use the same key for Ed25519 signatures and X25519 DH unless you use a
  construction designed for it, such as XEdDSA.
- If you build a hybrid, use a standard combiner such as X-Wing
  (`MLKEM768-X25519`), not an ad-hoc XOR or X25519-only combiner, and do not
  allow silent classical fallback.
- Use a CSPRNG, detect fork/snapshot RNG reuse, and avoid weak
  passphrase-derived private keys.
- Bind key type and algorithm in identities and wire formats; make revocation
  authoritative in the lookup path.
- Use fault detection where physical fault injection is in scope.
