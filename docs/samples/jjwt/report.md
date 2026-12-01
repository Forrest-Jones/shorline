# Post-Quantum Cryptography Readiness Report: jwtk/jjwt

Generated 2026-12-01 02:59 UTC by [Shorline](https://github.com/Forrest-Jones/shorline) v0.1.0.
- **commit:** fb71496164c71442d08adec4571d9616ed5e1b8d
- **repository:** https://github.com/jwtk/jjwt

## Executive summary

| Metric | Value |
|---|---|
| Findings needing action | **135** of 135 |
| Critical / High / Medium / Low | 0 / 0 / 23 / 112 |
| Quantum readiness (crypto findings already PQC or hybrid) | **0%** |
| Source files / key & cert files / dependencies scanned | 644 / 39 / 44 |
| Quantum-vulnerable certificates valid past 2030 | 13 |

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
| RSA | quantum-vulnerable | 56 | 54 (medium) | certificate, code, key | ML-KEM-768 (FIPS 203) for encryption/key transport; ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| ECDSA | quantum-vulnerable | 49 | 45 (medium) | certificate, code, key | ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0 | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS-205](https://csrc.nist.gov/pubs/fips/205/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| X25519 | quantum-vulnerable | 6 | 45 (medium) | certificate, key | Hybrid X25519MLKEM768 (keeps X25519, adds ML-KEM-768) | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| EdDSA | quantum-vulnerable | 14 | 39 (low) | certificate, code, key | ML-DSA-65 (FIPS 204) | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| ECC | quantum-vulnerable | 2 | 23 (low) | code | ML-KEM (FIPS 203) / ML-DSA (FIPS 204) depending on use | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |

## Top priority findings

| # | Risk | Algorithm | Location | Finding | Why |
|---:|---|---|---|---|---|
| 1 | 54 medium | RSA-1024 | `impl/src/test/groovy/io/jsonwebtoken/impl/security/RsaSignatureAlgorithmTest.groovy:104` | Key pair generation (JCA) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). (test code) |
| 2 | 45 medium | ECDSA-P-521 | `api/src/main/java/io/jsonwebtoken/SignatureAlgorithm.java:118` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 3 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:38` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 4 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:39` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 5 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:40` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 6 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:41` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 7 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:42` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 8 | 45 medium | RSA | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:43` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 9 | 45 medium | ECDSA-P-256 | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:44` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 10 | 45 medium | ECDSA-P-384 | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:45` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 11 | 45 medium | ECDSA-P-521 | `impl/src/main/java/io/jsonwebtoken/impl/security/StandardSecureDigestAlgorithms.java:46` | JWT signing algorithm (JJWT/Nimbus) | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). |
| 12 | 45 medium | RSA-2048 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS256.pkcs8.pem:16` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 13 | 45 medium | RSA-2048 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS256.pub.pem:16` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 14 | 45 medium | RSA-3072 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS384.pkcs8.pem:16` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 15 | 45 medium | RSA-3072 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS384.pub.pem:16` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 16 | 45 medium | RSA-4096 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS512.pkcs8.pem:16` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 17 | 45 medium | RSA-4096 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS512.pub.pem:16` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 18 | 45 medium | X25519-255 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X25519.crt.pem:16` | X.509 certificate: OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 19 | 45 medium | X25519-255 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X25519.pkcs8.pem:16` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 20 | 45 medium | X25519-255 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X25519.pub.pem:16` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 21 | 45 medium | X25519-X448 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X448.crt.pem:16` | X.509 certificate: OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 22 | 45 medium | X25519-X448 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X448.pkcs8.pem:16` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 23 | 45 medium | X25519-X448 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X448.pub.pem:16` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). (test code) |
| 24 | 39 low | ECDSA-P-256 | `impl/src/test/resources/io/jsonwebtoken/impl/security/ES256.crt.pem:16` | X.509 certificate: OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). Certificate is valid past 2035, when NIST disallows quantum-vulnerable signatures. (test code) |
| 25 | 39 low | ECDSA-P-384 | `impl/src/test/resources/io/jsonwebtoken/impl/security/ES384.crt.pem:16` | X.509 certificate: OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (2035). Certificate is valid past 2035, when NIST disallows quantum-vulnerable signatures. (test code) |

## Certificates

| Subject | Key | Signature | Expires | Location | Risk |
|---|---|---|---|---|---|
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | X25519-255 | Ed25519 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X25519.crt.pem:16` | 45 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | X25519-X448 | 0 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/X448.crt.pem:16` | 45 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | ECDSA-P-256 | ECDSA-SHA256 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/ES256.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | ECDSA-P-384 | ECDSA-SHA256 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/ES384.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | ECDSA-P-521 | ECDSA-SHA256 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/ES512.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | EdDSA-Ed25519 | Ed25519 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/Ed25519.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | EdDSA-Ed448 | 0 | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/Ed448.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-2048 | SHA256-RSAPSS | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/PS256.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-3072 | SHA384-RSAPSS | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/PS384.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-4096 | SHA512-RSAPSS | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/PS512.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-2048 | SHA256-RSA | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS256.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-3072 | SHA256-RSA | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS384.crt.pem:16` | 39 |
| OU=jjwt,O=jsonwebtoken.io,L=San Francisco,ST=California,C=US | RSA-4096 | SHA256-RSA | 3023-09-06 | `impl/src/test/resources/io/jsonwebtoken/impl/security/RS512.crt.pem:16` | 39 |

## Cryptographic dependencies

| Package | Version | Ecosystem | PQC status | Manifest | Note |
|---|---|---|---|---|---|
| io.jsonwebtoken:jjwt | 0.14.0-SNAPSHOT | maven | Classical-only crypto library: io.jsonwebtoken:jjwt | `bom/pom.xml:40` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api | 0.14.0-SNAPSHOT | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `bom/pom.xml:45` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api |  | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `extensions/gson/pom.xml:37` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api |  | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `extensions/jackson/pom.xml:37` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api |  | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `extensions/orgjson/pom.xml:37` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api |  | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `impl/pom.xml:39` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api | ${project.version} | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `pom.xml:163` | Classical JOSE algorithms. |
| io.jsonwebtoken:jjwt-api |  | maven | Classical-only crypto library: io.jsonwebtoken:jjwt-api | `tdjar/pom.xml:40` | Classical JOSE algorithms. |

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
