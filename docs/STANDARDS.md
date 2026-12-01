# Standards, dates and sources

Every date Shorline prints comes from the primary sources below. They were checked on 2026-11-30. If a source changes, update `internal/kb/kb.go` and `internal/report/data.go` and this file together.

## NIST algorithm standards

| Standard | Published | What it is | Source |
|---|---|---|---|
| FIPS 203, ML-KEM | 2024-08-13 | Module-lattice key encapsulation. NIST IR 8547 recommends ML-KEM-768 as the default. | <https://csrc.nist.gov/pubs/fips/203/final> |
| FIPS 204, ML-DSA | 2024-08-13 | Module-lattice digital signatures (primary PQC signature). | <https://csrc.nist.gov/pubs/fips/204/final> |
| FIPS 205, SLH-DSA | 2024-08-13 | Stateless hash-based signatures (conservative choice, larger and slower). | <https://csrc.nist.gov/pubs/fips/205/final> |
| FN-DSA (FIPS 206), HQC | in development | Not yet published as of 2026-11; Shorline does not recommend them. | <https://csrc.nist.gov/projects/post-quantum-cryptography> |

NIST: the three FIPS "can and should be put into use now".

## Transition schedule: NIST IR 8547 (final, 2026-10-27)

- Quantum-vulnerable digital signatures (RSA, ECDSA, EdDSA) and key establishment ((EC)DH, MQV, RSA) are **deprecated after 2030** and **disallowed after 2035** under NIST standards and guidelines.
- "Deprecated" means it may still be used if the data owner accepts the risk. "Disallowed" means it may no longer be used for that purpose.
- IR 8547 is an informative report. The binding federal deadlines come from EO 14412 and OMB M-26-15 (below).
- Source: <https://csrc.nist.gov/pubs/ir/8547/final> and <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>

## US federal policy

| Instrument | Date | Requirement relevant to an inventory tool | Source |
|---|---|---|---|
| NSM-10 | 2022-05-04 | Goal of mitigating as much quantum risk as feasible by 2035. Agencies deliver an annual inventory of IT systems still vulnerable to a CRQC. | <https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf> |
| OMB M-23-02 | 2022-11-18 | Prioritized inventory of CRQC-vulnerable cryptographic systems, due 2023-05-04 and every year after through 2035, to ONCD and CISA. Covers high-impact systems, HVAs and data that must stay sensitive. | <https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf> |
| EO 14412 | 2026-06-22 | HVAs and high-impact systems must use PQC for key establishment by 2030-12-31 and for signatures by 2031-12-31. CISA and NIST are to publish minimum CBOM elements within 270 days. | <https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf> |
| OMB M-26-15 | 2026-06 | Risk-prioritized migration with an objective of 2030-12-31. Recommends an automated, continuously updated inventory (SCA/SBOM, SAST/DAST, network scanning) that feeds a CBOM. TLS 1.3 by 2030-01-02. | <https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf> |

## National Security Systems: NSA CNSA 2.0

The 2022 advisory gave "support/prefer" and "exclusively use" years for each technology. For example, web browsers, servers and cloud are 2025/2033, and networking equipment is 2026/2030. Since then, CNSSP 15 set earlier binding dates, as the NSA CNSA 2.0 FAQ (v2.2, October 2026) explains:

- **2027-01-01**: CNSA 2.0 is required in all new NSS acquisitions.
- **2030-12-31**: NSS equipment that cannot support CNSA 2.0 is phased out.
- **2031-12-31**: CNSA 2.0 algorithms are mandated. These are ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, and LMS/XMSS for firmware.

Sources: <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF> and <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>

## Library support claims (dependency scanner)

| Claim | Source |
|---|---|
| Go 1.24 adds `crypto/mlkem` and makes X25519MLKEM768 the default in `crypto/tls`. Go 1.26 adds SecP256r1MLKEM768/SecP384r1MLKEM1024. Go 1.27 adds `crypto/mldsa`. | <https://go.dev/doc/go1.27>, `go doc crypto/tls.Config` |
| pyca/cryptography: ML-KEM/ML-DSA in 47.0.0 on AWS-LC/BoringSSL builds, and in 48.0.0 with OpenSSL 3.5+ (standard wheels). | <https://cryptography.io/en/latest/changelog/> |
| Bouncy Castle Java 1.79 adds final FIPS 203/204 ML-KEM and ML-DSA. | <https://www.ejbca.org/resources/bouncy-castle-java-version-1-79/> |
| rustls 0.23.27+ offers X25519MLKEM768 with the aws-lc-rs provider. | <https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html> |
| Node.js: ML-DSA from 24.6.0 and ML-KEM from 24.7.0. | <https://nodejs.org/en/blog/release/v24.7.0> |

Any library whose PQC support we could not verify is reported as `DEP-REVIEW`, not as PQC-capable.

## Risk model

Shorline uses Mosca's inequality (M. Mosca, "Cybersecurity in an era with quantum computers: will we be ready?", IEEE Security & Privacy, 2018): if **X + Y > Z**, data protected today is at risk. X is how long the data must stay confidential, Y is how long migration takes, and Z is the time until a CRQC exists. The default Z (CRQC in 2035) is the NSM-10 planning horizon. It is not a forecast. Set your own value in `.shorline.yml`.
