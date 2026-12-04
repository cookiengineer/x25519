# Mitigations

## Primitive use

- Use `crypto/ecdh.X25519()`, `crypto/ecdh.P256()`, or `crypto/hpke` rather
  than implementing X25519/P-256 yourself.
- Let the API clamp the scalar. Do not use the raw private-key bytes as an
  identifier.
- Do not use `curve25519.ScalarMult` unless you explicitly check for the
  all-zero output.
- Reject all-zero shared secrets.
- Treat the X25519 output as a shared secret, not as an encryption key. Run it
  through HKDF or an equivalent KDF.

## Key validation

- Reject low-order public keys. The simplest robust check is to reject an
  all-zero X25519 output.
- If you maintain a blocklist, canonicalize the input first, or compare the
  derived shared secret rather than the byte string.
- Do not assume the peer public key is on the main curve. X25519 intentionally
  accepts twist points; the twist is safe. But do not feed the same bytes into
  a generic short-Weierstrass API without validation.
- Do not use a public key byte string as a unique identity without binding the
  original encoding and key type.
- Bind the key type and algorithm in certificates, wire formats and KDF context.
- Make revocation authoritative in the lookup path; do not retain accepted
  historical keys after rotation.

## Protocol design

- Authenticate ephemeral keys with signatures or a pre-shared key.
- Include identities, roles, protocol labels, both public keys, nonces and the
  full transcript in signatures and the KDF.
- Derive direction-specific keys.
- Use fresh ephemeral keys for every session and a secure CSPRNG.
- Reject replayed key shares and bind nonces into the transcript.
- Provide key confirmation and explicit error handling.
- Do not negotiate a raw shared-secret mode; always run HKDF with a transcript.
- Do not rely on static DH alone for authentication; it is vulnerable to KCI.
- Do not use the shared secret alone as proof of ownership; it is transferable
  and does not bind identity.

## P-256 and ECDSA

- Validate full points: infinity, coordinate range, curve equation, and
  supported SEC1 encoding. Do not rely on a parser to reject off-curve points.
- Use P-256 ECDH only through a reviewed API that performs these checks.
- For ECDSA, never reuse a nonce. Use RFC 6979 deterministic nonces or a
  hedged/randomized signer with a strong RNG.
- Never expose, bias, or truncate nonce bits. Partial high-bit leakage is
  enough for hidden-number-problem recovery from a few signatures; full-entropy
  nonces defeat the LLL solver.
- Enforce canonical low-`s` signatures if signature bytes are used as
  identities or replay tokens; otherwise `(r, s)` and `(r, n-s)` are both
  valid.
- Treat a nonce as a secret scalar; do not expose it to fault injection or
  variable-time scalar multiplication without countermeasures.

## Ed25519 and X25519 key reuse

- Prefer separate keys for signing and DH.
- If joint use is required, use XEdDSA, which is designed for it.
- Bind the key type and encoding in the protocol.
- Remember that the Ed25519 sign bit is ignored by the X25519 conversion, so
  two Ed25519 public keys can map to one X25519 identity.

## Hybrids

- Use a standard hybrid KEM such as MLKEM768-X25519 (X-Wing).
- Include both secrets, both public keys/ciphertexts, and a domain-separation
  label in the combiner.
- Do not use an X25519-only or XOR-only combiner.
- Require the hybrid suite; do not allow silent classical fallback.
- Authenticate the negotiation and bind the selected suite into the transcript.
- Use the standard library `crypto/hpke` implementation when possible.

## Side channels

- Use a constant-time X25519 implementation.
- Review the field arithmetic, conditional swap, error paths and memory access
  patterns.
- Do not branch on secret scalar bits, shared secrets or private keys.
- Use dudect, ctgrind/Valgrind, or hardware-specific analysis for real
  assurance. Unit tests and timing logs are not proof.

## Faults

- Use hardware with fault detection if the threat model includes physical
  attackers.
- Verify public keys and shared secrets before use.
- Detect and abort on inconsistent results.
- Do not expose raw fault outputs to attackers.

## Randomness

- Use a CSPRNG, not a seedable general-purpose PRNG, for ephemeral keys.
- Mix fresh OS entropy after `fork`, VM snapshot/restore, or container clone.
- Run entropy health tests and fail closed if the source is degraded.
- Never derive X25519 private keys directly from a low-entropy passphrase with
  a single fast hash; use a memory-hard KDF and a strong salt.
- Rotate ephemeral keys per session and reject replayed key shares.

## Operational

- Rotate static keys; prefer ephemeral keys.
- Do not reuse nonces with AEAD.
- Do not reuse ephemeral keys across sessions.
- Log and monitor handshake failures; repeated invalid keys can indicate an
  active attack.
- Keep the Go toolchain and `x/crypto` up to date.
