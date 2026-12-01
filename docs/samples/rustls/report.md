# Post-Quantum Cryptography Readiness Report: rustls/rustls

Generated 2026-12-01 02:59 UTC by [Shorline](https://github.com/Forrest-Jones/shorline) v0.1.0.
- **commit:** aee794bac850812124db7c65e564a2535d27126f
- **repository:** https://github.com/rustls/rustls

## Executive summary

| Metric | Value |
|---|---|
| Findings needing action | **203** of 273 |
| Critical / High / Medium / Low | 1 / 64 / 115 / 19 |
| Quantum readiness (crypto findings already PQC or hybrid) | **23%** |
| Source files / key & cert files / dependencies scanned | 172 / 168 / 363 |
| Quantum-vulnerable certificates valid past 2030 | 35 |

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
| RSA | quantum-vulnerable | 89 | 91 (critical) | certificate, code, key | ML-KEM-768 (FIPS 203) for encryption/key transport; ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| ECDH | quantum-vulnerable | 8 | 76 (high) | code | Hybrid X25519MLKEM768 now, ML-KEM-768/1024 (FIPS 203) | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| X25519 | quantum-vulnerable | 7 | 76 (high) | code | Hybrid X25519MLKEM768 (keeps X25519, adds ML-KEM-768) | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| ECDSA | quantum-vulnerable | 71 | 65 (high) | certificate, code, key | ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0 | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS-205](https://csrc.nist.gov/pubs/fips/205/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| EdDSA | quantum-vulnerable | 13 | 65 (high) | certificate, code, key | ML-DSA-65 (FIPS 204) | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final), [NSM-10](https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf), [OMB-M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf), [OMB-M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf), [EO-14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| SHA-1 | classically-broken | 1 | 50 (medium) | certificate | SHA-384/SHA-512 (CNSA 2.0) or SHA-256 | [SP-800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) |
| AES-128 | quantum-weakened | 13 | 20 (low) | code | AES-256 (required by CNSA 2.0; NIST still accepts AES-128) | [CNSA-2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), [IR-8547](https://csrc.nist.gov/pubs/ir/8547/final) |
| X25519MLKEM768 | hybrid-pqc | 31 | 0 (info) | code |  | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA | quantum-resistant | 13 | 0 (info) | code |  | [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final) |
| AES-256 | quantum-resistant | 12 | 0 (info) | code |  |  |
| ML-KEM | quantum-resistant | 1 | 0 (info) | code |  | [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final) |

## Top priority findings

| # | Risk | Algorithm | Location | Finding | Why |
|---:|---|---|---|---|---|
| 1 | 91 critical | RSA-1024 | `bogo/keys/rsa_1024_key.pem:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). Key size is below 112-bit classical strength (already disallowed by SP 800-131A). |
| 2 | 76 high | RSA-2048 | `bogo/keys/key.pem:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 3 | 76 high | RSA-2048 | `bogo/keys/rsa_chain_key.pem:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 4 | 76 high | ECDH | `rustls-aws-lc-rs/src/hpke/mod.rs:687` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 5 | 76 high | ECDH | `rustls-aws-lc-rs/src/hpke/mod.rs:688` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 6 | 76 high | ECDH | `rustls-aws-lc-rs/src/hpke/mod.rs:694` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 7 | 76 high | ECDH | `rustls-aws-lc-rs/src/hpke/mod.rs:695` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 8 | 76 high | X25519-255 | `rustls-aws-lc-rs/src/hpke/mod.rs:708` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 9 | 76 high | X25519-255 | `rustls-aws-lc-rs/src/hpke/mod.rs:725` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 10 | 76 high | X25519-255 | `rustls-aws-lc-rs/src/hpke/mod.rs:743` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 11 | 76 high | X25519-255 | `rustls-ring/src/kx.rs:88` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 12 | 76 high | ECDH | `rustls-ring/src/kx.rs:103` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 13 | 76 high | ECDH | `rustls-ring/src/kx.rs:111` | Key agreement (ring) (ring) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 14 | 76 high | RSA-2048 | `test-ca/rsa-2048/ca.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 15 | 76 high | RSA-2048 | `test-ca/rsa-2048/client.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 16 | 76 high | RSA-2048 | `test-ca/rsa-2048/client.spki.pem:1` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 17 | 76 high | RSA-2048 | `test-ca/rsa-2048/end.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 18 | 76 high | RSA-2048 | `test-ca/rsa-2048/end.spki.pem:1` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 19 | 76 high | RSA-2048 | `test-ca/rsa-2048/inter.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 20 | 76 high | RSA-3072 | `test-ca/rsa-3072/ca.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 21 | 76 high | RSA-3072 | `test-ca/rsa-3072/client.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 22 | 76 high | RSA-3072 | `test-ca/rsa-3072/client.spki.pem:1` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 23 | 76 high | RSA-3072 | `test-ca/rsa-3072/end.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 24 | 76 high | RSA-3072 | `test-ca/rsa-3072/end.spki.pem:1` | Public key | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |
| 25 | 76 high | RSA-3072 | `test-ca/rsa-3072/inter.key:1` | Private key (PKCS#8) | Mosca: shelf life 10y + migration 5y > 8.1y to CRQC (2035). Traffic/data recorded today stays exposed ~6.9y (harvest-now-decrypt-later). |

## Certificates

| Subject | Key | Signature | Expires | Location | Risk |
|---|---|---|---|---|---|
| CN=Amazon Root CA 1,O=Amazon,C=US | RSA-2048 | SHA256-RSA | 2037-12-31 | `rustls-test/benches/data/cert-arstechnica.2.der` | 65 |
| CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | RSA-2048 | SHA256-RSA | 2038-01-15 | `rustls-test/benches/data/cert-duckduckgo.2.der` | 65 |
| CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=… | ECDSA-P-256 | ECDSA-SHA384 | 2036-03-21 | `rustls-test/benches/data/cert-github.1.der` | 65 |
| CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=G… | ECDSA-P-384 | ECDSA-SHA384 | 2038-01-18 | `rustls-test/benches/data/cert-github.2.der` | 65 |
| CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=G… | ECDSA-P-384 | ECDSA-SHA384 | 2038-01-18 | `rustls-test/benches/data/cert-wapo.2.der` | 65 |
| CN=ponytown ECDSA p256 CA | ECDSA-P-256 | ECDSA-SHA256 | 4096-01-01 | `test-ca/ecdsa-p256/ca.der` | 65 |
| CN=ponytown client | ECDSA-P-256 | ECDSA-SHA256 | 4096-01-01 | `test-ca/ecdsa-p256/client.der` | 65 |
| CN=testserver.com | ECDSA-P-256 | ECDSA-SHA256 | 4096-01-01 | `test-ca/ecdsa-p256/end.der` | 65 |
| CN=ponytown ECDSA p256 level 2 intermediate | ECDSA-P-256 | ECDSA-SHA256 | 4096-01-01 | `test-ca/ecdsa-p256/inter.der` | 65 |
| CN=ponytown ECDSA p384 CA | ECDSA-P-384 | ECDSA-SHA384 | 4096-01-01 | `test-ca/ecdsa-p384/ca.der` | 65 |
| CN=ponytown client | ECDSA-P-384 | ECDSA-SHA384 | 4096-01-01 | `test-ca/ecdsa-p384/client.der` | 65 |
| CN=testserver.com | ECDSA-P-384 | ECDSA-SHA384 | 4096-01-01 | `test-ca/ecdsa-p384/end.der` | 65 |
| CN=ponytown ECDSA p384 level 2 intermediate | ECDSA-P-384 | ECDSA-SHA384 | 4096-01-01 | `test-ca/ecdsa-p384/inter.der` | 65 |
| CN=ponytown ECDSA p521 CA | ECDSA-P-521 | ECDSA-SHA512 | 4096-01-01 | `test-ca/ecdsa-p521/ca.der` | 65 |
| CN=ponytown client | ECDSA-P-521 | ECDSA-SHA512 | 4096-01-01 | `test-ca/ecdsa-p521/client.der` | 65 |
| CN=testserver.com | ECDSA-P-521 | ECDSA-SHA512 | 4096-01-01 | `test-ca/ecdsa-p521/end.der` | 65 |
| CN=ponytown ECDSA p521 level 2 intermediate | ECDSA-P-521 | ECDSA-SHA512 | 4096-01-01 | `test-ca/ecdsa-p521/inter.der` | 65 |
| CN=ponytown EdDSA CA | EdDSA-Ed25519 | Ed25519 | 4096-01-01 | `test-ca/eddsa/ca.der` | 65 |
| CN=ponytown client | EdDSA-Ed25519 | Ed25519 | 4096-01-01 | `test-ca/eddsa/client.der` | 65 |
| CN=testserver.com | EdDSA-Ed25519 | Ed25519 | 4096-01-01 | `test-ca/eddsa/end.der` | 65 |
| CN=ponytown EdDSA level 2 intermediate | EdDSA-Ed25519 | Ed25519 | 4096-01-01 | `test-ca/eddsa/inter.der` | 65 |
| CN=ponytown RSA 2048 CA | RSA-2048 | SHA256-RSA | 4096-01-01 | `test-ca/rsa-2048/ca.der` | 65 |
| CN=ponytown client | RSA-2048 | SHA256-RSA | 4096-01-01 | `test-ca/rsa-2048/client.der` | 65 |
| CN=testserver.com | RSA-2048 | SHA256-RSA | 4096-01-01 | `test-ca/rsa-2048/end.der` | 65 |
| CN=ponytown RSA 2048 level 2 intermediate | RSA-2048 | SHA256-RSA | 4096-01-01 | `test-ca/rsa-2048/inter.der` | 65 |
| CN=ponytown RSA 3072 CA | RSA-3072 | SHA384-RSA | 4096-01-01 | `test-ca/rsa-3072/ca.der` | 65 |
| CN=ponytown client | RSA-3072 | SHA384-RSA | 4096-01-01 | `test-ca/rsa-3072/client.der` | 65 |
| CN=testserver.com | RSA-3072 | SHA384-RSA | 4096-01-01 | `test-ca/rsa-3072/end.der` | 65 |
| CN=ponytown RSA 3072 level 2 intermediate | RSA-3072 | SHA384-RSA | 4096-01-01 | `test-ca/rsa-3072/inter.der` | 65 |
| CN=ponytown RSA 4096 CA | RSA-4096 | SHA512-RSA | 4096-01-01 | `test-ca/rsa-4096/ca.der` | 65 |
| CN=ponytown client | RSA-4096 | SHA512-RSA | 4096-01-01 | `test-ca/rsa-4096/client.der` | 65 |
| CN=testserver.com | RSA-4096 | SHA512-RSA | 4096-01-01 | `test-ca/rsa-4096/end.der` | 65 |
| CN=ponytown RSA 4096 level 2 intermediate | RSA-4096 | SHA512-RSA | 4096-01-01 | `test-ca/rsa-4096/inter.der` | 65 |
| O=bogo-rsa1024 | RSA-1024 | SHA1-RSA | 2027-08-26 | `bogo/keys/rsa_1024_cert.pem:1` | 60 |
| CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | RSA-2048 | SHA256-RSA | 2031-03-29 | `rustls-test/benches/data/cert-duckduckgo.1.der` | 55 |
| CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | RSA-2048 | SHA256-RSA | 2031-03-29 | `rustls-test/benches/data/cert-reddit.1.der` | 55 |
| O=bogo | RSA-2048 | SHA256-RSA | 2027-08-26 | `bogo/keys/cert.pem:1` | 45 |
| O=bogo-p256 | ECDSA-P-256 | ECDSA-SHA1 | 2027-08-26 | `bogo/keys/ecdsa_p256_cert.pem:1` | 45 |
| O=bogo-p384 | ECDSA-P-384 | ECDSA-SHA1 | 2027-08-26 | `bogo/keys/ecdsa_p384_cert.pem:1` | 45 |
| O=bogo-chain | RSA-2048 | SHA256-RSA | 2027-08-26 | `bogo/keys/rsa_chain_cert.pem:1` | 45 |
| O=Internet Widgits Pty Ltd,ST=Some-State,C=AU | RSA-2048 | SHA256-RSA | 2027-08-26 | `bogo/keys/rsa_chain_cert.pem:18` | 45 |
| CN=*.arstechnica.com | RSA-2048 | SHA256-RSA | 2026-08-23 (expired) | `rustls-test/benches/data/cert-arstechnica.0.der` | 45 |
| CN=Amazon RSA 2048 M03,O=Amazon,C=US | RSA-2048 | SHA256-RSA | 2030-08-23 | `rustls-test/benches/data/cert-arstechnica.1.der` | 45 |
| CN=*.duckduckgo.com,O=Duck Duck Go\, Inc.,L=Paoli,ST=Pennsylvania,C=US | RSA-2048 | SHA256-RSA | 2026-12-20 | `rustls-test/benches/data/cert-duckduckgo.0.der` | 45 |
| CN=github.com | ECDSA-P-256 | ECDSA-SHA256 | 2026-04-05 (expired) | `rustls-test/benches/data/cert-github.0.der` | 45 |
| CN=www.google.com | ECDSA-P-256 | SHA256-RSA | 2026-04-06 (expired) | `rustls-test/benches/data/cert-google.0.der` | 45 |
| CN=WR2,O=Google Trust Services,C=US | RSA-2048 | SHA256-RSA | 2029-02-20 | `rustls-test/benches/data/cert-google.1.der` | 45 |
| CN=GTS Root R1,O=Google Trust Services LLC,C=US | RSA-4096 | SHA256-RSA | 2028-01-28 | `rustls-test/benches/data/cert-google.2.der` | 45 |
| CN=news.ycombinator.com | ECDSA-P-256 | ECDSA-SHA384 | 2026-04-11 (expired) | `rustls-test/benches/data/cert-hn.0.der` | 45 |
| CN=E8,O=Let's Encrypt,C=US | ECDSA-P-384 | SHA256-RSA | 2027-03-12 | `rustls-test/benches/data/cert-hn.1.der` | 45 |
| CN=*.reddit.com,O=REDDIT\, INC.,L=San Francisco,ST=California,C=US | RSA-2048 | SHA256-RSA | 2026-05-22 (expired) | `rustls-test/benches/data/cert-reddit.0.der` | 45 |
| CN=rust-lang.org | RSA-2048 | SHA256-RSA | 2026-04-24 (expired) | `rustls-test/benches/data/cert-rustlang.0.der` | 45 |
| CN=R12,O=Let's Encrypt,C=US | RSA-2048 | SHA256-RSA | 2027-03-12 | `rustls-test/benches/data/cert-rustlang.1.der` | 45 |
| CN=servo.org | ECDSA-P-256 | ECDSA-SHA256 | 2026-04-24 (expired) | `rustls-test/benches/data/cert-servo.0.der` | 45 |
| CN=WE1,O=Google Trust Services,C=US | ECDSA-P-256 | ECDSA-SHA384 | 2029-02-20 | `rustls-test/benches/data/cert-servo.1.der` | 45 |
| CN=GTS Root R4,O=Google Trust Services LLC,C=US | ECDSA-P-384 | SHA256-RSA | 2028-01-28 | `rustls-test/benches/data/cert-servo.2.der` | 45 |
| CN=stackoverflow.com | ECDSA-P-256 | ECDSA-SHA384 | 2026-03-22 (expired) | `rustls-test/benches/data/cert-stackoverflow.0.der` | 45 |
| CN=E8,O=Let's Encrypt,C=US | ECDSA-P-384 | SHA256-RSA | 2027-03-12 | `rustls-test/benches/data/cert-stackoverflow.1.der` | 45 |
| CN=x.com | RSA-2048 | SHA256-RSA | 2026-04-23 (expired) | `rustls-test/benches/data/cert-twitter.0.der` | 45 |
| CN=R13,O=Let's Encrypt,C=US | RSA-2048 | SHA256-RSA | 2027-03-12 | `rustls-test/benches/data/cert-twitter.1.der` | 45 |
| CN=www.washingtonpost.com,O=WP Company LLC,ST=District of Columbia,C=U… | ECDSA-P-256 | ECDSA-SHA384 | 2026-10-05 (expired) | `rustls-test/benches/data/cert-wapo.0.der` | 45 |
| CN=Entrust OV TLS Issuing ECC CA 2,O=Entrust Limited,C=CA | ECDSA-P-384 | ECDSA-SHA384 | 2027-12-10 | `rustls-test/benches/data/cert-wapo.1.der` | 45 |
| CN=*.wikipedia.org | ECDSA-P-256 | ECDSA-SHA384 | 2026-03-08 (expired) | `rustls-test/benches/data/cert-wikipedia.0.der` | 45 |
| CN=E8,O=Let's Encrypt,C=US | ECDSA-P-384 | SHA256-RSA | 2027-03-12 | `rustls-test/benches/data/cert-wikipedia.1.der` | 45 |

## Cryptographic dependencies

| Package | Version | Ecosystem | PQC status | Manifest | Note |
|---|---|---|---|---|---|
| ring | 0.17.14 | cargo | Classical-only crypto library: ring | `Cargo.lock:1676` | No ML-KEM/ML-DSA. |
| ring | 0.17 | cargo | Classical-only crypto library: ring | `Cargo.toml:75` | No ML-KEM/ML-DSA. |
| aws-lc-rs | 1.19.0 | cargo | Crypto library: aws-lc-rs | `Cargo.lock:199` | Provides ML-KEM in recent versions; verify your version and feature flags. |
| openssl | 0.10.82 | cargo | Crypto library: openssl | `Cargo.lock:1383` | PQC depends on the linked system OpenSSL (3.5+). |
| aws-lc-rs | 1.18 | cargo | Crypto library: aws-lc-rs | `Cargo.toml:55` | Provides ML-KEM in recent versions; verify your version and feature flags. |
| openssl | 0.10 | cargo | Crypto library: openssl | `Cargo.toml:70` | PQC depends on the linked system OpenSSL (3.5+). |
| rustls | 0.23.46 | cargo | rustls 0.23.46 supports PQC (>= 0.23.27) | `Cargo.lock:1714` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `Cargo.lock:1729` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `fuzz/Cargo.lock:86` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `rustls-aws-lc-rs/Cargo.toml:21` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `rustls-post-quantum/Cargo.toml:14` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `rustls-provider-test/Cargo.toml:11` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `rustls-ring/Cargo.toml:18` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |
| rustls | 0.24.0-dev.3 | cargo | rustls 0.24.0-dev.3 supports PQC (>= 0.23.27) | `rustls-util/Cargo.toml:14` | X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature. |

## Already quantum-safe

- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:13`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:22`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:23`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:26`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:29`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:35`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:51`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:54`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:103`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:107`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:113`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:117`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:154`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/benches/benchmarks.rs:168`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/examples/client.rs:5`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:20`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:29`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:38`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:40`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:41`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:44`
- ML-KEM (quantum-resistant) at `rustls-aws-lc-rs/src/kx.rs:132`
- X25519-255 (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:245`
- ECDH (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:260`
- ECDH (hybrid-pqc) at `rustls-aws-lc-rs/src/kx.rs:268`
- X25519MLKEM768 (hybrid-pqc) at `rustls-aws-lc-rs/src/lib.rs:240`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:347`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:348`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:349`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:354`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:359`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:360`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:361`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:367`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:368`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:369`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:375`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:376`
- ML-DSA (quantum-resistant) at `rustls-aws-lc-rs/src/sign.rs:377`
- AES-256 (quantum-resistant) at `rustls-aws-lc-rs/src/tls12.rs:209`
- AES-256 (quantum-resistant) at `rustls-aws-lc-rs/src/tls13.rs:153`
- AES-256 (quantum-resistant) at `rustls-ring/src/tls12.rs:183`
- AES-256 (quantum-resistant) at `rustls-ring/src/tls13.rs:140`
- AES-256 (quantum-resistant) at `rustls-test/src/lib.rs:1490`
- AES-256 (quantum-resistant) at `rustls-test/src/lib.rs:1497`
- AES-256 (quantum-resistant) at `rustls-test/src/lib.rs:1510`
- AES-256 (quantum-resistant) at `rustls-test/src/lib.rs:1517`
- X25519MLKEM768 (hybrid-pqc) at `rustls-test/tests/api/api.rs:1332`
- AES-256 (quantum-resistant) at `rustls-test/tests/api/crypto.rs:242`
- AES-256 (quantum-resistant) at `rustls-test/tests/api/crypto.rs:303`
- AES-256 (quantum-resistant) at `rustls-test/tests/api/crypto.rs:316`
- X25519MLKEM768 (hybrid-pqc) at `rustls-test/tests/api/resume.rs:214`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/crypto/kx/mod.rs:171`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/crypto/kx/mod.rs:570`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/crypto/kx/mod.rs:594`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/manual/defaults.rs:19`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/manual/defaults.rs:21`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/manual/defaults.rs:25`
- X25519MLKEM768 (hybrid-pqc) at `rustls/src/manual/features.rs:19`
- AES-256 (quantum-resistant) at `rustls/src/suites.rs:175`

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
