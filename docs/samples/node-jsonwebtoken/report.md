# Post-Quantum Cryptography Readiness Report: auth0/node-jsonwebtoken

Generated 2026-12-01 02:59 UTC by [Shorline](https://github.com/Forrest-Jones/shorline) v0.1.0.
- **commit:** b924272f29192e12926b5414546f7c5bfcc9579d
- **repository:** https://github.com/auth0/node-jsonwebtoken

## Executive summary

| Metric | Value |
|---|---|
| Findings needing action | **50** of 50 |
| Critical / High / Medium / Low | 0 / 0 / 10 / 39 |
| Quantum readiness (crypto findings already PQC or hybrid) | **0%** |
| Source files / key & cert files / dependencies scanned | 46 / 17 / 24 |
| Quantum-vulnerable certificates valid past 2030 | 0 |

**Risk model (Mosca's inequality).** Data protected today by quantum-vulnerable key establishment is at risk when *shelf life (X) + migration time (Y) > time to a cryptanalytically relevant quantum computer (Z)*. This report assumes X = 10 years, Y = 5 years, CRQC in 2035 (Z = 8.0 years). These are planning assumptions, not predictions; set them in `.shorline.yml`.

## Regulatory timeline

| Date | Source | Requirement |
|---|---|---|
| 2022-05-04 | NSM-10 | US goal: mitigate as much quantum risk as feasible by 2035; annual inventories of quantum-vulnerable systems. |
| 2022-11-18 | OMB M-23-02 | Agencies submit a prioritized cryptographic inventory to ONCD and CISA every year through 2035. |
| 2024-08-13 | FIPS 203 / 204 / 205 | ML-KEM, ML-DSA and SLH-DSA published as final standards; NIST: "can and should be put into use now". |
| 2026-06-22 | EO 14412 | Federal HVAs/high-impact systems: PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31; CISA/NIST to define minimum CBOM elements. |
| 2026-06 | OMB M-26-15 | Risk-prioritized migration, objective 2030-12-31; automated, continuously updated inventory feeding a CBOM; TLS 1.3 by 2030-01-02. |
| 2026-10-27 | NIST IR 8547 (final) | Quantum-vulnerable RSA, ECDSA, EdDSA, (EC)DH, MQV: deprecated after 2030, disallowed after 2035. |
| 2027-01-01 | CNSA 2.0 / CNSSP 15 | National Security Systems: CNSA 2.0 required in all new acquisitions. |
| 2030-12-31 | CNSA 2.0 / CNSSP 15 | NSS equipment that cannot support CNSA 2.0 phased out; NIST deprecation of quantum-vulnerable algorithms begins after 2030. |
| 2031-12-31 | CNSA 2.0 / CNSSP 15 | CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) mandated for NSS. |
| 2035 | NSM-10 / NIST IR 8547 | Quantum-vulnerable public-key algorithms disallowed under NIST standards; federal migration target. |

## Cryptographic inventory by algorithm

| Algorithm | Status | Occurrences | Max risk | Found in | Migrate to | Standards |
|---|---|---:|---:|---|---|---|
| RSA | quantum-vulnerable | 32 | 54 (medium) | certificate, code, key | ML-KEM-768 (FIPS 203) for encryption/key transport; ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| SHA-1 | classically-broken | 2 | 30 (low) | certificate | SHA-384/SHA-512 (CNSA 2.0) or SHA-256 | [SP-800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) |
| ECDSA | quantum-vulnerable | 13 | 27 (low) | code, key | ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0 | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS-205](https://csrc.nist.gov/pubs/fips/205/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| DSA | quantum-vulnerable | 2 | 27 (low) | key | ML-DSA-65 (FIPS 204) | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [SP-800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| Unknown | unknown | 1 | 5 (info) | key |  |  |

## Top priority findings

| # | Risk | Algorithm | Location | Finding | Why |
|---:|---|---|---|---|---|
| 1 | 54 medium | RSA-1024 | `test/async_sign.tests.js:64` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). (test code) |
| 2 | 54 medium | RSA-1024 | `test/async_sign.tests.js:73` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). (test code) |
| 3 | 54 medium | RSA-1024 | `test/rsa-public-key.tests.js:19` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). (test code) |
| 4 | 54 medium | RSA-1024 | `test/rsa-public-key.tests.js:29` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). (test code) |
| 5 | 45 medium | RSA-2048 | `test/jwt.hs.tests.js:12` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 6 | 45 medium | RSA-2048 | `test/jwt.malicious.tests.js:19` | Key pair generation (node:crypto) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 7 | 45 medium | RSA-2048 | `test/priv.pem:1` | RSA private key (PKCS#1) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 8 | 45 medium | RSA-2048 | `test/rsa-private.pem:1` | RSA private key (PKCS#1) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 9 | 45 medium | RSA-2048 | `test/rsa-public-key.pem:1` | RSA public key (PKCS#1) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 10 | 45 medium | RSA-2048 | `test/rsa-public.pem:1` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 11 | 30 low | SHA-1 | `test/invalid_pub.pem:1` | Certificate signed with SHA1-RSA | Broken for collision resistance today; acceptable only for non-security checksums. Verify usage. (test code) |
| 12 | 30 low | SHA-1 | `test/pub.pem:1` | Certificate signed with SHA1-RSA | Broken for collision resistance today; acceptable only for non-security checksums. Verify usage. (test code) |
| 13 | 27 low | RSA | `test/async_sign.tests.js:57` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 14 | 27 low | RSA | `test/async_sign.tests.js:66` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 15 | 27 low | RSA | `test/async_sign.tests.js:75` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 16 | 27 low | RSA | `test/async_sign.tests.js:81` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 17 | 27 low | DSA | `test/dsa-private.pem:1` | DSA private key | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 18 | 27 low | DSA | `test/dsa-public.pem:1` | Public key | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 19 | 27 low | ECDSA | `test/ecdsa-public-invalid.pem:1` | Public key | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 20 | 27 low | ECDSA | `test/ecdsa-public.pem:1` | Public key | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 21 | 27 low | RSA-2048 | `test/invalid_pub.pem:1` | X.509 certificate: *.auth0.com | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 22 | 27 low | RSA | `test/issue_70.tests.js:10` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 23 | 27 low | RSA | `test/jwt.malicious.tests.js:15` | JWT signing algorithm (jsonwebtoken/jose) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 24 | 27 low | ECDSA-P-256 | `test/prime256v1-private.pem:1` | EC private key (SEC1) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |
| 25 | 27 low | RSA-2048 | `test/pub.pem:1` | X.509 certificate: O=Internet Widgits Pty Ltd,ST=Some-State,C=AU | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). (test code) |

## Certificates

| Subject | Key | Signature | Expires | Location | Risk |
|---|---|---|---|---|---|
| CN=*.auth0.com | RSA-2048 | SHA1-RSA | 2026-12-26 | `test/invalid_pub.pem:1` | 27 |
| O=Internet Widgits Pty Ltd,ST=Some-State,C=AU | RSA-2048 | SHA1-RSA | 2016-12-21 (expired) | `test/pub.pem:1` | 27 |

## Standards cited

- **NSA CNSA 2.0 (advisory 2022, FAQ v2.2 Oct 2026; CNSSP 15)** (2026-10): National Security Systems: CNSA 2.0 in all new acquisitions from 2027-01-01; non-capable equipment phased out by 2030-12-31; CNSA 2.0 mandated by 2031-12-31. Requires ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS. <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- **Executive Order 14412: Securing the Nation Against Advanced Cryptographic Attacks** (2026-06-22): HVAs and high-impact systems must use PQC for key establishment by 2030-12-31 and for signatures by 2031-12-31; CISA/NIST to define minimum CBOM elements. <https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf>
- **FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)** (2024-08-13): Approved post-quantum key establishment. NIST recommends ML-KEM-768 as the default parameter set (IR 8547). <https://csrc.nist.gov/pubs/fips/203/final>
- **FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)** (2024-08-13): Primary post-quantum digital signature. <https://csrc.nist.gov/pubs/fips/204/final>
- **FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)** (2024-08-13): Conservative hash-based post-quantum signature (larger, slower; good for firmware/roots of trust). <https://csrc.nist.gov/pubs/fips/205/final>
- **NIST IR 8547: Transition to Post-Quantum Cryptography Standards (final)** (2026-10-27): Quantum-vulnerable RSA, ECDSA, EdDSA, (EC)DH and MQV are deprecated after 2030 and disallowed under NIST standards after 2035. <https://csrc.nist.gov/pubs/ir/8547/final>
- **National Security Memorandum 10** (2022-05-04): Sets 2035 as the goal for mitigating quantum risk; requires agencies to inventory quantum-vulnerable cryptographic systems annually. <https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf>
- **OMB M-23-02: Migrating to Post-Quantum Cryptography** (2022-11-18): Annual prioritized inventory of CRQC-vulnerable cryptographic systems (algorithm, key length, service, vendor, data lifetime) to ONCD and CISA through 2035. <https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf>
- **OMB M-26-15: Execution of the Migration to Post-Quantum Cryptography** (2026-06): Risk-prioritized migration, objective 2030-12-31; recommends automated, continuously updated inventory (SCA/SBOM, SAST, network scanning) feeding a CBOM; TLS 1.3 by 2030-01-02. <https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf>
- **NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths** (): Defines acceptable/deprecated/disallowed; SHA-1 signatures, 3DES, and keys below 112-bit strength are disallowed. <https://csrc.nist.gov/pubs/sp/800/131/a/r2/final>

## Method and limitations

Shorline uses pattern-based static analysis of crypto API calls, parses certificate/key files, reads dependency manifests, and performs standard client handshakes against endpoints you list. It does not follow data flow, so key sizes and algorithms chosen at runtime may show as "unknown", and wrapper libraries may hide calls. Findings marked *test* or low confidence are down-weighted, not removed. Treat this report as the automated first pass of an inventory, to be reviewed by an engineer.
