# Documentation index

- [Executive summary](executive-summary.md)
- [Threat model](threat-model.md)
- [Mathematical foundations](mathematical-foundations.md)
- [P-256 and the 256-bit elliptic-curve surface](p256-analysis.md)
- [Protocol analysis](protocol-analysis.md)
- [Timing analysis](timing-analysis.md)
- [Mitigations](mitigations.md)
- [Go compatibility notes](compatibility.md)
- [Prior art and the SIKE comparison](prior-art.md)
- [Testing methodology](testing-methodology.md)
- [Generated attack matrix](attack-matrix.md)
- [Generated attack catalog](attack-catalog.md)
- [References](references.md)

The generated files are produced from `attack-catalog.json` by
`cmd/cataloggen`:

```bash
make docs
```

The catalog and the runnable tests are kept in sync by
`attacks/catalog/catalog_test.go`.
