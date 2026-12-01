# Shorline

**Find the crypto Shor's algorithm will break.**

**An open-source scanner that finds quantum-vulnerable cryptography and maps it to the NIST and US federal post-quantum migration deadlines.**

[![ci](https://github.com/Forrest-Jones/shorline/actions/workflows/ci.yml/badge.svg)](https://github.com/Forrest-Jones/shorline/actions/workflows/ci.yml)
[![shorline-scan](https://github.com/Forrest-Jones/shorline/actions/workflows/shorline-scan.yml/badge.svg)](https://github.com/Forrest-Jones/shorline/actions/workflows/shorline-scan.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Shorline builds a cryptographic inventory. It scans **source code, certificates and keys, dependencies, and the TLS/SSH endpoints you list**. Each finding is scored with Mosca's inequality and comes with its NIST replacement: ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). The output is a **CycloneDX 1.6 CBOM**, **SARIF** for GitHub code scanning, and an **executive report**. It is a single Go binary with a GitHub Action, and it can fail pull requests that add *new* quantum-vulnerable crypto.

The name is a nod to Peter Shor, whose 1994 algorithm breaks RSA, Diffie-Hellman and elliptic-curve cryptography on a large enough quantum computer. *(Formerly named pqcmap; a legacy `.pqcmap.yml` policy file is still read if no `.shorline.yml` exists.)*

**Docs, landing page and sample reports from real repositories:** <https://forrest-jones.github.io/shorline/>

## Why this exists

- **NIST IR 8547 (final, Oct 2026):** RSA, ECDSA, EdDSA, (EC)DH and MQV are **deprecated after 2030** and **disallowed after 2035**.
- **NSM-10 / OMB M-23-02:** federal agencies must submit an **annual inventory** of quantum-vulnerable cryptographic systems through 2035.
- **EO 14412 / OMB M-26-15 (2026):** high-value and high-impact federal systems must move key establishment to PQC by **2030-12-31** and signatures by **2031-12-31**. The memo calls for automated, continuously updated inventories that feed a **CBOM**.
- **NSA CNSA 2.0 / CNSSP 15:** CNSA 2.0 is required in new National Security System acquisitions from **2027-01-01** and mandated by **2031-12-31**.
- **Harvest now, decrypt later:** traffic recorded today under RSA or ECDH key exchange can be decrypted once a cryptographically relevant quantum computer (CRQC) exists.

Every date above is cited in [docs/STANDARDS.md](docs/STANDARDS.md).

## What it scans

| Surface | What Shorline reports |
|---|---|
| **Source code**: Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++, C#, Rust | 118 rules covering OpenSSL/BoringSSL, Go `crypto/*`, JCA/JCE, BouncyCastle, JJWT/Nimbus, Node `crypto`, WebCrypto, jsonwebtoken, node-forge, pyca/cryptography, PyCryptodome, paramiko, liboqs, ring, RustCrypto, rustls, .NET and libsodium. Each finding has file:line:column, algorithm, key size or curve (when it can be determined), library and confidence. It also recognizes **PQC already in use** (ML-KEM, ML-DSA, X25519MLKEM768) and the classical half of hybrid KEMs. |
| **Certificates and keys**: PEM, DER, PKCS#12, JKS (public portions), OpenSSH keys, `authorized_keys`, `known_hosts` | Algorithm, key size and curve, subject/issuer, validity, signature hash, SHA-256 fingerprint. Unknown algorithms are identified by OID (Ed448, X448, RSASSA-PSS, ML-DSA, ML-KEM, SLH-DSA). **Private keys are parsed only to learn their type; key material is never written out.** |
| **Network**: TLS and SSH endpoints you pass explicitly | TLS versions; negotiated suite and group; each hybrid group probed separately (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`); TLS 1.2 suites (RSA key transport, 3DES, RC4); full certificate chain. For SSH: KEXINIT (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), weak KEX and ciphers, and real host-key sizes. |
| **Dependencies**: go.mod/go.sum, requirements/pyproject/poetry/uv/Pipfile, package(-lock).json, pom.xml/Gradle, Cargo.toml/lock, .csproj | 55-entry crypto-library knowledge base showing whether the pinned version supports ML-KEM/ML-DSA, with a source for each version claim. |

## Outputs

| File | Format | For |
|---|---|---|
| `cbom.cdx.json` | **CycloneDX 1.6 CBOM** (`cryptographic-asset` components with `cryptoProperties`: algorithm, certificate, related-crypto-material and protocol, plus evidence occurrences). CI validates it against the official schema. | Inventory and compliance tooling, M-23-02/M-26-15 reporting |
| `shorline.sarif` | **SARIF 2.1.0** with `security-severity`, stable `partialFingerprints` and help text that cites the replacement standard | GitHub code scanning and any SARIF viewer |
| `report.html` / `report.md` | Executive report: readiness %, Mosca assumptions, regulatory timeline, inventory by algorithm, prioritized findings, endpoints, certificates, dependencies | CISOs, auditors, migration planning |
| `shorline.json` | Native findings with risk scores | Scripting |

## Quick start

```bash
go install github.com/Forrest-Jones/shorline/cmd/shorline@latest

shorline scan .                                        # code + certs/keys + dependencies
shorline scan ./src --tls api.example.com --ssh bastion.example.com   # plus endpoints you own
shorline scan . --shelf-life 25 --migration-years 7 --crqc-year 2033  # your own Mosca assumptions
shorline baseline .                                    # accept today's findings
shorline scan . --fail --baseline .shorline-baseline.json   # CI: fail only on NEW vulnerable crypto
shorline rules                                         # list detection rules
```

> **Authorized use only.** `--tls` and `--ssh` perform ordinary client handshakes (no exploitation, no fuzzing, no authentication attempts). They only scan the targets you name. Only scan systems you own or are explicitly permitted to test.

## GitHub Action

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write     # to upload SARIF
jobs:
  shorline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Forrest-Jones/shorline@main
        with:
          path: .
          baseline: .shorline-baseline.json   # optional: only new findings fail
          fail: "true"
```

The action builds Shorline, scans, uploads SARIF to code scanning, attaches all reports as a `shorline-report` artifact, writes a summary to the job page, and fails the job on policy violations. Its outputs are `findings`, `needs-action`, `readiness` and `sarif`. This repository runs the action on itself ([shorline-scan.yml](.github/workflows/shorline-scan.yml)) with [its own policy](.shorline.yml), including expiring exceptions for the TLS prober that deliberately offers TLS 1.0.

## Risk model

Findings are scored 0-100 and bucketed into critical, high, medium, low or info:

- **Key establishment and encryption** (RSA, ECDH, X25519, DH) are exposed to harvest-now-decrypt-later. With **X** = data shelf life, **Y** = migration time and **Z** = years to a CRQC, any X + Y > Z gap raises the score (Mosca). X can be set per path, for example `services/payments/**: 25`.
- **Signatures** (RSA, ECDSA, EdDSA, DSA) cannot be forged retroactively. Their score depends on whether migration finishes before the CRQC and whether certificates stay valid past 2030 or 2035.
- **Classically broken** algorithms (DES, 3DES, RC4, MD5/SHA-1) are flagged because they are insecure today.
- Adjustments: keys under 112-bit strength score higher; test code, comments and low-confidence matches score lower (they are not hidden); network exposure scores slightly higher.

The default Z (CRQC in 2035) is the NSM-10 planning horizon, **not a prediction**. Set yours in [`.shorline.yml`](docs/POLICY.md).

## Sample results on real open-source repositories

These were scanned on 2026-11-30 with default settings. Full HTML reports, CBOMs and SARIF are on the [docs site](https://forrest-jones.github.io/shorline/#samples).

| Repository | Commit | Findings | Need action | Critical/High | Readiness | Top quantum-vulnerable algorithms |
|---|---|---:|---:|---:|---:|---|
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | `0e9ccb91e0f9` | 59 | 54 | 0 / 7 | 8% | RSA sig 16, ECDSA 11, EdDSA 9, RSA 7 |
| [jwtk/jjwt](https://github.com/jwtk/jjwt) | `fb71496164c7` | 135 | 135 | 0 / 0 | 0% | ECDSA 49, RSA sig 49, EdDSA 14 |
| [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | `b924272f2919` | 50 | 50 | 0 / 0 | 0% | RSA sig 22, ECDSA 13, RSA 10, SHA-1 2 |
| [golang-jwt/jwt](https://github.com/golang-jwt/jwt) | `2f702c793f34` | 85 | 85 | 0 / 0 | 0% | RSA sig 60, ECDSA 18, EdDSA 3 |
| [rustls/rustls](https://github.com/rustls/rustls) | `aee794bac850` | 273 | 203 | 1 / 64 | 23% | ECDSA 71, RSA sig 66, RSA 23 |
| Network: `forrest-jones.github.io:443` (TLS) + `github.com:22` (SSH), scanned from the CI `network-sample` job | n/a | 9 | 7 | 0 / 2 | 22% | TLS: hybrid **X25519MLKEM768 accepted**, but TLS 1.2 still offers `TLS_RSA_WITH_AES_128_GCM_SHA256`. SSH: negotiates **mlkem768x25519-sha256**; host keys Ed25519/ECDSA P-256/RSA-3072 |

What this shows:

- **JWT libraries** come out with zero critical/high findings even though nearly everything they contain is quantum-vulnerable. JOSE signatures are not exposed to harvest-now-decrypt-later, so the urgent risk is low. They still have to move to ML-DSA before 2030-2035.
- **paramiko** already ships `kex_mlkem.py` (mlkem768x25519). Shorline marks its X25519 calls as the classical half of a hybrid, while `kex_curve25519.py` and `kex_ecdh_nist.py` are flagged high as quantum-vulnerable key exchange.
- **rustls** scores the highest readiness. It already uses X25519MLKEM768 and ML-DSA, and the remaining high findings are mostly RSA/ECDSA test keys and HPKE ECDH suites.

## How it compares

| | Shorline | [CBOMkit / sonar-cryptography](https://github.com/cbomkit) (PQCA, open source) | IBM Quantum Safe Explorer | Keyfactor AgileSec | SandboxAQ AQtive Guard |
|---|---|---|---|---|---|
| Cost / license | Free, Apache-2.0 | Free, Apache-2.0 | Commercial | Commercial | Commercial |
| Source code | 7 languages, pattern-based | Java, Python, Go with **data-flow analysis** (more precise) | Major languages | Yes | Yes |
| Certs / keys / keystores | Yes | Limited | Code-focused | Yes | Yes |
| Live TLS/SSH probing incl. hybrid PQC groups | Yes | No | No | Yes (plus network traffic) | Yes (plus network traffic) |
| Dependency PQC-readiness | Yes | No | Partial | Yes | Yes |
| CycloneDX 1.6 CBOM | Yes | Yes (the reference implementation) | Yes | Yes | Yes |
| SARIF + GitHub Action + baseline gating | **Yes, CI-native** | Via SonarQube | No | Integrations | Integrations |
| Federal timeline / Mosca scoring | Yes | No | Risk view | Risk prioritization | Compliance evidence |
| Runtime, cloud KMS, binaries, endpoint agents | **No** | No | No | Yes | Yes |

**Where Shorline fits:** it is the free, open, CI-native first pass. Run it on every pull request to stop new quantum-vulnerable crypto, and use it to produce a CBOM and a federal-timeline report today. Enterprise platforms cover runtime, binaries, cloud and network-traffic discovery across a whole estate, with remediation workflows, which Shorline does not attempt. CBOMkit's data-flow analysis is more precise for Java, Python and Go. Shorline trades that precision for breadth (seven languages plus certificates, dependencies and live endpoints) and a single binary.

## Honest scope and limitations

- **Pattern-based static analysis, no data flow.** Algorithms or key sizes chosen at runtime (for example from config) show up as "unknown size". Custom wrapper libraries can hide calls. Treat results as the automated first pass of an inventory, to be reviewed by an engineer.
- **False positives exist**, for example MD5 used as a non-security checksum. These are scored medium rather than high, and you can record them as exceptions with an expiry date.
- **No binary, container, cloud KMS or HSM inventory**, and no passive traffic analysis.
- **JKS:** only certificates are read. Private-key entries stay encrypted and are never decrypted.
- Dependency claims are only as current as [`libs.go`](internal/depscan/libs.go). Unverified libraries are reported as "review", never as safe.

## Related: real quantum hardware demo

[qday-radar](https://github.com/Forrest-Jones/qday-radar) is a separate learning project that ran textbook Shor's (factoring 15) and Grover circuits on IBM quantum hardware. It shows that today's machines are nowhere near breaking RSA-2048. The reason to migrate now is harvest-now-decrypt-later and migration lead time, not current hardware. Shorline is the practical tool. qday-radar is only an illustration.

## Development

```bash
go test -race ./...                  # 48 test functions across 10 packages: multi-language fixtures, live local TLS/SSH servers, schema checks
go build ./cmd/shorline
python scripts/validate_reports.py out/   # validate CBOM/SARIF against official schemas (needs jsonschema)
```

Layout: `internal/codescan` (rules), `internal/certscan`, `internal/netscan`, `internal/depscan`, `internal/kb` (algorithm and standards knowledge base), `internal/risk` (Mosca), `internal/policy`, `internal/report` (CBOM, SARIF, HTML, Markdown).

Contributions of new rules are welcome. Please include a fixture line in `testdata/code/<lang>/` and an assertion in `internal/codescan/scan_test.go`.

## License

Apache-2.0. Author: Forrest Jones.
