# x25519 / P-256 audit

A reproducible audit harness for X25519, P-256, their Go implementations, and
key-exchange protocols built on top of them.

This repository contains:

- a reference collection of X25519 and P-256 attack and misuse scenarios, each
  with a runnable Go test;
- a small reusable Go library (`curve`, `p256`, `lab`, `protocol`, `timing`)
  that others can import to re-run, extend, or re-implement the same
  experiments.

It is **not** a claim that X25519 or P-256 is broken. There is no known
practical key-recovery attack against correctly implemented and correctly used
X25519 or P-256. The interesting failures are in implementation APIs, key
validation, nonce handling, and protocol composition.

The P-256 scenarios cover parameter verification, invalid points and curves,
ECDSA nonce reuse, bias and partial leakage, and real timing diagnostics. See
[`docs/p256-analysis.md`](docs/p256-analysis.md) for the scope.

## Quick start

```bash
make audit       # regenerate docs, go vet, run all tests
make test        # go test ./...
make e2e         # verbose end-to-end scenarios
make fuzz        # 30s X25519 differential fuzz run
make fuzz-p256   # 30s P-256 differential fuzz run
make timing-fast # fast timing attack scenarios
make timing      # all timing scenarios, including crypto/ecdh
make timing-strict # local timing threshold enforcement
make timing-p256 # real P-256 ECDH/ECDSA timing diagnostics
```

The full test suite is offline. Fixed vectors are vendored under `testdata/`.
The randomized tests use deterministic readers or assert properties rather than
specific values. Most timing scenarios are deterministic models; the real
wall-clock scenarios (`X25519-SIDE-001`, `X25519-SIDE-005`, and the `P256-SIDE-*`
diagnostics) are environment-dependent and may need an idle machine. End-to-end
files are named after their catalog ID suffix.

See the [e2e-tests/README.md](e2e-tests/README.md) for more details.

## Audit Scope

### 1. Mathematical Correctness

The reference code in `curve/` verifies:

- \(p = 2^{255}-19\) is prime.
- Curve25519 has order \(8L\), with
  \(L = 2^{252} + 27742317777372353535851937790883648493\).
- The twist has order \(4L'\), with
  \(L' = 2^{253} - 55484635554744707071703875581767296995\).
- The base point has order \(L\).
- Clamping leaves 251 bits of scalar entropy:
  \(k = 2^{254} + 8t\), \(t < 2^{251}\).
- Low-order points have order 2, 4 or 8 on the curve and divide 4 on the twist.
- RFC 7748, Wycheproof, Ed25519 conversion, and ladder differential tests pass.

The reference code in `p256/` verifies:

- the NIST P-256 prime, \(a=-3\), prime group order \(n\), and cofactor 1;
- the base point has order \(n\);
- the twist order is \(2p+2-n\);
- SEC1 compressed and uncompressed point encodings round-trip;
- infinity, non-canonical coordinates, off-curve points, and malformed
  encodings are rejected;
- affine scalar multiplication agrees with `crypto/elliptic.P256`.

### 2. Implementation Misuse

The audit tests the actual Go packages:

- `crypto/ecdh` rejects low-order output, accepts twist and non-canonical inputs (as RFC 7748 requires).
- `crypto/hpke` rejects low-order X25519 keys in DHKEM and in the MLKEM768-X25519 hybrid.
- `golang.org/x/crypto/curve25519` and `X25519` rejects low-order points, while the deprecated `ScalarMult` silently writes zero.
- `golang.org/x/crypto/nacl/box` does not validate low-order recipient keys. A box sealed to a low-order key can be opened by anyone.
- `crypto/tls` and its X25519 TLS 1.3 integration regression test.
- `crypto/ecdh.P256` rejects infinity, compressed, non-canonical, and
  off-curve public keys, and rejects zero/out-of-range private scalars.
- P-256 ECDSA nonce reuse and small-nonce bias recover the private key in the
  toy constructions; Go's `crypto/ecdsa` uses randomized/hedged nonces.
- P-256 ECDSA partial nonce leakage: 128 known high bits and 128 unknown low
  bits per nonce recover the private key from three signatures via HNP/LLL.
  Full-entropy nonces defeat the same solver.
- Real P-256 timing diagnostics: two ECDH key pools, a low/high Hamming-weight
  ECDH comparison, and deterministic ECDSA signing across two key pools. No
  significant difference was observed in the local environment; this is a
  negative diagnostic, not proof of constant-time behavior.
- P-256 ECDSA signatures are malleable as `(r, s)` versus `(r, n-s)`.
- `crypto/tls` and its P-256 TLS 1.3 integration regression test.

### 3. Protocol Composition

The `protocol/` package contains small complete constructions used to
demonstrate:

- MITM against unauthenticated ECDH,
- key-compromise impersonation against static DH,
- unknown key share when identities are not bound,
- unknown key share via equivalent public keys,
- low-order server/client key attacks,
- ephemeral key reuse,
- missing transcript binding,
- reflection when direction keys are not separated,
- flawed hybrid combiners and hybrid downgrade,
- Ed25519/X25519 key reuse and sign-bit aliasing,
- unauthenticated P-256 ECDH MITM,
- P-256 ECDSA signature malleability,
- key-share replay, missing key confirmation and raw-secret downgrade,
- key rotation/revocation failure and key-type confusion,
- weak ephemeral RNG and fork/snapshot reuse,
- faulted zero-check, faulted clamp and safe-error attacks,
- harvest-now-decrypt-later and cache-line leakage models.

### 4. Timing Analysis

The `timing/` package provides a reusable two-class timing harness with Welch
t, two-sided p-values, Cohen's d, Mann-Whitney U, bootstrap confidence
intervals, outlier trimming, batching and warm-up. The end-to-end scenarios
cover:

- per-step variable-time ladder bit recovery,
- total-time Hamming-weight leakage and key-space reduction,
- secret-indexed window table lookup leakage,
- noisy chosen-input scalar recovery,
- a constant-time negative control,
- a dudect-style diagnostic against `crypto/ecdh`,
- a Prime+Probe-style cache-line model,
- A/A and A/B validation of the harness itself.

The deterministic scenarios run normally. The real `crypto/ecdh` measurement is
opt-in via `X25519_TIMING=1`.

See [docs/timing-analysis.md](docs/timing-analysis.md) for more details.

## Key findings

| Finding | Impact | Status |
|---|---|---|
| X25519 primitive | No known practical break; ~2^126 rho security | Not vulnerable |
| P-256 primitive | No public break; ~2^128 rho security; cofactor 1 | Not vulnerable |
| P-256 invalid point / invalid curve | No-validation implementations leak scalar residues | Demonstrated |
| P-256 ECDSA nonce reuse | Reused nonce recovers the private key | Demonstrated |
| P-256 ECDSA small nonce | Small nonce space recovers the private key | Demonstrated |
| P-256 ECDSA partial nonce (HNP) | 128 known high bits + 128 unknown low bits recover the key from 3 signatures | Demonstrated |
| P-256 timing diagnostics | No significant ECDH key-pool, Hamming-weight, or ECDSA signing difference observed | Negative/diagnostic |
| P-256 ECDSA malleability | `(r, s)` and `(r, n-s)` both verify | Demonstrated |
| Weak ephemeral RNG | Full session-key recovery from a 12-bit seed | Demonstrated |
| Fork/snapshot RNG reuse | Repeated session keys, replay of recorded traffic | Demonstrated |
| Low-order points + no zero check | Known shared secret, impersonation/decryption | Demonstrated |
| Faulted zero-check | Low-order key accepted after a glitch | Demonstrated |
| Faulted clamp / safe-error | Small-subgroup residues or scalar bits leak | Demonstrated |
| Canonical blocklist only | Bypassed by non-canonical/high-bit encodings | Demonstrated |
| `nacl/box` low-order recipient | Anyone can decrypt | Demonstrated |
| Equivalent public keys \(P+T\) | Same DH secret under different key bytes; UKS risk | Demonstrated |
| Static DH authentication | Key-compromise impersonation | Demonstrated |
| Missing identity binding | Unknown key share | Demonstrated |
| Missing transcript binding | Cross-session key reuse/replay | Demonstrated |
| Key-share replay | Replayed key shares reuse a session key | Demonstrated |
| Key rotation failure | Revoked historical keys remain valid | Demonstrated |
| Raw shared-secret downgrade | No transcript separation; replay | Demonstrated |
| Flawed hybrid combiner | Hybrid collapses to X25519 | Demonstrated |
| Hybrid downgrade | PQ component stripped from negotiation | Demonstrated |
| Weak passphrase-derived key | Offline dictionary recovers the private key | Demonstrated |
| Cross-protocol key reuse | Ed25519 sign-bit alias bypasses byte-keyed revocation | Demonstrated |
| Key-type confusion | Ed25519 bytes silently accepted as X25519 | Demonstrated |
| Error fingerprinting | Implementation validation policy is observable | Demonstrated (`crypto/ecdh`) |
| Harvest-now-decrypt-later | Classical traffic falls to a future quantum attacker | Simulated |
| Cache-line side channel | Prime+Probe-style model recovers the secret line | Demonstrated |
| Timing leaks | Toy ladder/table/weight attacks recover keys; `crypto/ecdh` diagnostic | Demonstrated/diagnostic |
| Go `crypto/ecdh`/`crypto/hpke` | Low-order keys rejected | Mitigated |

See [`docs/attack-matrix.md`](docs/attack-matrix.md) for the generated matrix and
[`docs/attack-catalog.md`](docs/attack-catalog.md) for full descriptions.

Reproduce the headline findings:

```bash
go test -v ./attacks/implementation -run 'BoxLowOrder|BlocklistBypass|HPKE|P256'
go test -v ./attacks/protocol -run 'MITM|KCI|UKS|LowOrder|Transcript|Reflection|P256'
go test -v ./attacks/lab -run 'Unclamped|InvalidCurve|Fault|BranchTrace|P256'
go test -v ./attacks/lab -run 'P256PartialNonceHNP'
go test -v ./attacks/math -run 'P256'
P256_TIMING=1 go test -v ./attacks/implementation -run 'P256ECDH|P256ECDSA'
go test -v ./e2e-tests/...
```

## Library Usage

`curve`, `p256`, and `lab` are deliberately **not** constant time and must
never protect production secrets. Use `crypto/ecdh`, `crypto/ecdsa`, and
`crypto/hpke` for production code.

```go
import (
    "github.com/cookiengineer/x25519/curve"
    "github.com/cookiengineer/x25519/p256"
    "github.com/cookiengineer/x25519/protocol"
    "github.com/cookiengineer/x25519/timing"
)
```

## Attack Scenarios

1. Add an entry to `docs/attack-catalog.json`.
2. Add a test whose doc comment contains the ID:

   ```go
   // TestX25519_PROTO_099_Example demonstrates X25519-PROTO-099.
   func TestX25519_PROTO_099_Example(t *testing.T) { ... }
   ```

3. For an e2e test scenario, name the file after the ID suffix, for example
   `X25519-PROTO-099` becomes `e2e-tests/proto_099_test.go`.
4. Run `make docs` and `make audit`.

`attacks/catalog/catalog_test.go` parses the catalog and the test files with
`go/parser` and fails if documentation and tests drift apart.

## Safety and Attack Scope

All attack code runs locally against deliberately flawed toy constructions or
against public test vectors. Nothing in this repository is a weaponized exploit.

The goal is to make the failure modes easy to reproduce and hard to misinterpret.

Timing scenarios are models or local diagnostics. Unit tests cannot prove
constant-time behavior. See [docs/timing-analysis.md](docs/timing-analysis.md)
for the limitations and the recommended external tooling such as dudect or ctgrind.

## Disclaimer

DeepSeek has been used to generate the `docs/` and to verify attack scenarios,
and to fix my buggy prototypical implementations.

Some of my personal implementations might be flawed in logic and assumptions.

I'm not a cryptographic expert, and neither claim to be. This project has been
created out of personal curiosity about potential flaws in using X25519
cryptography in practice.

**Treat this project as a research project, and nothing else.**

## Further Reading

I really recommend to read the following articles and codebases if you want
to know more about the topic. Heavily recommend the filippo's blog, too.

- [Go 1.20 Cryptography](https://words.filippo.io/go-1-20-cryptography/)
- [The NIST Elliptic Curves Seed Bounty Has Been Claimed](https://words.filippo.io/seeds-solved/)
- [What to make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)
- [Fiat-Go Formal Verification Codebase](https://github.com/mit-plv/fiat-crypto/tree/master/fiat-go)
- [CVE-2022-23806](https://nvd.nist.gov/vuln/detail/cve-2022-23806)

## License

This project is released under the MIT License.
See [LICENSE](./LICENSE.txt) for details.
