# Testing methodology

## Evidence levels

Each catalog entry has a status:

- **proven** — a mathematical property or regression vector is checked
  directly. Example: group order, clamping invariants, RFC 7748 vectors.
- **demonstrated** — a runnable PoC succeeds against a deliberately flawed
  implementation or protocol. Example: low-order key in `nacl/box`, MITM on raw
  ECDH.
- **mitigated** — a runnable negative test shows that a safe implementation
  rejects the attack. Example: `crypto/ecdh` rejects low-order points, HPKE
  rejects low-order hybrid components.
- **documented** — a literature-only, diagnostic-only, or hardware-dependent
  scenario, or one whose impact is covered by another test. These are marked so
  the report does not overclaim.

## Reproducibility

- Tests that need fixed inputs use `testutil.Reader(seed)`, a fixed PCG stream.
- Tests that exercise randomized APIs assert invariants rather than exact
  output values.
- Test vectors are vendored under `testdata/`; tests do not use the network.
- Attack private keys and seeds are public test data.
- The reference arithmetic uses `math/big` and is intentionally slow. It is for
  auditing, not production.

## Test categories

### P-256 tests (`p256`, `attacks/math`, `attacks/implementation`, `attacks/lab`, `attacks/protocol`)

- parameter, cofactor and twist-order checks,
- SEC1 compressed/uncompressed encoding and point validation,
- differential arithmetic against `crypto/elliptic.P256`,
- `crypto/ecdh.P256` invalid-point rejection,
- P-256 ECDSA sign/verify integration,
- ECDSA nonce reuse and small-nonce recovery,
- partial-nonce HNP recovery with LLL over three signatures,
- invalid-curve attack with \(a=-3\),
- P-256 MITM and signature malleability,
- opt-in real `crypto/ecdh.P256` key-pool and Hamming-weight timing diagnostics,
- opt-in real `crypto/ecdsa` deterministic-signing timing diagnostic.

These tests use the `P256-*` catalog IDs. They verify implementation, protocol,
and side-channel scenarios; they do not claim a cryptanalytic break of P-256.
The HNP scenario requires leaked or biased nonce bits. The real timing
diagnostics are opt-in (`P256_TIMING=1`) and returned negative results in the
local environment.

### Mathematical tests (`attacks/math`)

- parameter and group-order assertions,
- twist order and twist safety,
- clamping and scalar-space size,
- low-order classification,
- non-canonical encoding equivalence,
- equivalent public keys,
- Ed25519 conversion,
- RFC 7748 and Wycheproof vectors,
- differential/fuzz comparison with `crypto/ecdh`.

### Implementation tests (`attacks/implementation`)

- `crypto/ecdh` low-order and non-canonical behavior,
- `crypto/hpke` DHKEM and hybrid low-order rejection,
- `crypto/tls` X25519 handshake,
- `golang.org/x/crypto/curve25519` behavior,
- `golang.org/x/crypto/nacl/box` low-order recipient failure.

### Protocol tests (`attacks/protocol`)

- MITM,
- KCI,
- UKS with and without identity binding,
- equivalent-key UKS,
- low-order server and client keys,
- ephemeral reuse,
- transcript binding,
- reflection,
- flawed hybrid combiner,
- Ed25519/X25519 key reuse.

### Lab tests (`attacks/lab`)

- unclamped small-subgroup residue recovery,
- reduced key-space brute force,
- invalid-curve attack on a toy short-Weierstrass curve,
- toy fault injection,
- branch-trace and timing diagnostics.

### End-to-end tests (`e2e-tests`)

These are narrative reproductions of the most important scenarios. They log
what the attacker recovered so a reader can follow the attack. Coverage
includes:

- protocol attacks: MITM, KCI, UKS, reflection, key-share replay, missing key
  confirmation, raw-secret downgrade, hybrid downgrade,
- implementation attacks: low-order keys, non-canonical blocklists, equivalent
  keys, weak passphrases, generic invalid-curve fallback, key-type confusion
  and validation fingerprinting,
- randomness attacks: weak ephemeral seeds and fork/snapshot reuse,
- fault attacks: zero-check bypass, faulted clamp, safe-error and toy scalar
  fault recovery,
- timing attacks: ladder bits, Hamming weight, table lookup, chosen input,
  constant-time control, cache-line model, `crypto/ecdh` diagnostic, harness
  validation,
- key management: rotation/revocation failure and harvest-now-decrypt-later,
- limit tests: primitive break infeasibility, x-only invalid-curve limit, and
  the bounded low-order leak.

## Fuzzing

```bash
make fuzz
make fuzz-p256
```

`FuzzX25519` compares the reference ladder with `crypto/ecdh` for arbitrary
32-byte scalars and points and checks for panics or error mismatches.
`FuzzP256ScalarMult` compares the P-256 reference arithmetic with
`crypto/elliptic.P256` for arbitrary scalar byte strings.

The RFC 7748 1,000,000-iteration vector is opt-in because the `math/big`
reference ladder is deliberately slow:

```bash
X25519_SLOW=1 go test -v ./attacks/math -run TestX25519_MATH_009_IteratedMillion
```

## Timing

```bash
make timing-fast    # fast timing attack scenarios, no crypto/ecdh
make timing         # all timing scenarios, including crypto/ecdh
make timing-ecdh    # only the crypto/ecdh dudect-style diagnostic
make timing-strict  # local |Welch t| > 10 failure threshold
```

The `timing/` package provides a reusable measurement harness with Welch t,
two-sided p-values, Cohen's d, Mann-Whitney U, bootstrap confidence intervals,
outlier trimming, batching and warm-up. `timing.Simulate` adds deterministic
noise for attack-model experiments.

The e2e scenarios cover:

- `X25519-SIDE-001` — per-step variable-time ladder bit recovery,
- `X25519-SIDE-002` — total-time Hamming-weight leakage,
- `X25519-SIDE-003` — secret-indexed window table lookup,
- `X25519-SIDE-004` — noisy chosen-input scalar recovery,
- `X25519-SIDE-005` — constant-time negative control,
- `X25519-SIDE-006` — `crypto/ecdh` dudect-style diagnostic,
- `X25519-SIDE-007` — harness A/A and A/B validation,
- `X25519-SIDE-008` — Prime+Probe-style cache-line model.

The simulated scenarios are deterministic. The real `crypto/ecdh` measurement
is opt-in and non-failing by default. See
[timing-analysis.md](timing-analysis.md) for methodology and limitations.

For real assurance, use:

- code review of the compiled implementation,
- `dudect`-style statistical testing with many samples and randomized inputs,
- `ctgrind`/Valgrind for secret-dependent branches and memory accesses,
- hardware-specific analysis and known-answer tests.

## Adding a scenario

1. Add an entry to `docs/attack-catalog.json`.
2. Add a test with the ID in its doc comment.
3. Run `make docs` and `make audit`.

`TestAttackCatalogCoverage` uses `go/parser` to verify that every non-documented
catalog entry has a test, that the referenced test's doc comment contains the
catalog ID, and that every test ID appears in the catalog. It also checks that
each `e2e-tests` file name maps back to its catalog ID and that every e2e
catalog entry points at the expected `<layer>_<number>_test.go` file.
