# Detection rules

Generated with `shorline rules`. Rule IDs are stable and appear in SARIF as `RULE-ID/ALGORITHM`.

## Source code rules

| Rule | Language | Library | Confidence | Detects |
|---|---|---|---|---|
| `PY-CRYPTOGRAPHY-RSA-KEYGEN` | python | pyca/cryptography | high | RSA key generation |
| `PY-CRYPTOGRAPHY-EC-KEYGEN` | python | pyca/cryptography | high | Elliptic-curve key generation |
| `PY-CRYPTOGRAPHY-ECDSA` | python | pyca/cryptography | high | ECDSA signature |
| `PY-CRYPTOGRAPHY-ECDH` | python | pyca/cryptography | high | ECDH key agreement |
| `PY-CRYPTOGRAPHY-ED25519` | python | pyca/cryptography | high | EdDSA key |
| `PY-CRYPTOGRAPHY-X25519` | python | pyca/cryptography | high | X25519 key agreement |
| `PY-CRYPTOGRAPHY-DH` | python | pyca/cryptography | high | Finite-field DH parameters |
| `PY-CRYPTOGRAPHY-DSA` | python | pyca/cryptography | high | DSA key generation |
| `PY-CRYPTOGRAPHY-RSA-PADDING` | python | pyca/cryptography | medium | RSA padding (encryption or signature) |
| `PY-CRYPTOGRAPHY-MLKEM` | python | pyca/cryptography | high | ML-KEM (post-quantum) |
| `PY-CRYPTOGRAPHY-MLDSA` | python | pyca/cryptography | high | ML-DSA (post-quantum) |
| `PY-PYCRYPTODOME-RSA` | python | PyCryptodome | high | RSA key generation |
| `PY-PYCRYPTODOME-RSA-IMPORT` | python | PyCryptodome | medium | RSA key import |
| `PY-PYCRYPTODOME-ECC` | python | PyCryptodome | high | ECC key generation |
| `PY-PYCRYPTODOME-DSA` | python | PyCryptodome | high | DSA key generation |
| `PY-PYCRYPTODOME-OAEP` | python | PyCryptodome | high | RSA encryption/signature |
| `PY-PYCRYPTODOME-DSS` | python | PyCryptodome | medium | DSS/ECDSA signature |
| `PY-PYCRYPTODOME-3DES` | python | PyCryptodome | high | Triple-DES cipher |
| `PY-PYCRYPTODOME-DES` | python | PyCryptodome | high | DES cipher |
| `PY-PYCRYPTODOME-RC4` | python | PyCryptodome | high | RC4 cipher |
| `PY-PYCRYPTODOME-SHA1` | python | PyCryptodome | medium | SHA-1 hash |
| `PY-PYCRYPTODOME-MD5` | python | PyCryptodome | high | MD5 hash |
| `PY-HASHLIB-MD5` | python | hashlib | high | MD5 hash |
| `PY-HASHLIB-SHA1` | python | hashlib | high | SHA-1 hash |
| `PY-RSA-NEWKEYS` | python | python-rsa | high | RSA key generation |
| `PY-PARAMIKO-KEY` | python | paramiko | high | SSH key type |
| `PY-OQS-KEM` | python | liboqs-python | high | liboqs KEM |
| `PY-OQS-SIG` | python | liboqs-python | high | liboqs signature |
| `GO-RSA-KEYGEN` | go | crypto/rsa | high | RSA key generation |
| `GO-RSA-KEYGEN-VAR` | go | crypto/rsa | high | RSA key generation |
| `GO-RSA-SIGN` | go | crypto/rsa | high | RSA signature |
| `GO-RSA-ENCRYPT` | go | crypto/rsa | high | RSA encryption |
| `GO-ECDSA` | go | crypto/ecdsa | high | ECDSA |
| `GO-ECDH` | go | crypto/ecdh | high | ECDH key agreement |
| `GO-X25519` | go | crypto/ecdh | high | X25519 key agreement |
| `GO-ED25519` | go | crypto/ed25519 | high | Ed25519 signature |
| `GO-DSA` | go | crypto/dsa | high | DSA |
| `GO-MD5` | go | crypto/md5 | high | MD5 hash |
| `GO-SHA1` | go | crypto/sha1 | high | SHA-1 hash |
| `GO-3DES` | go | crypto/des | high | Triple-DES cipher |
| `GO-DES` | go | crypto/des | high | DES cipher |
| `GO-RC4` | go | crypto/rc4 | high | RC4 cipher |
| `GO-AES` | go | crypto/aes | medium | AES cipher (key size set at runtime) |
| `GO-TLS-LEGACY` | go | crypto/tls | medium | TLS 1.0/1.1 allowed |
| `GO-TLS-HYBRID` | go | crypto/tls | high | Hybrid PQC TLS group configured |
| `GO-MLKEM` | go | crypto/mlkem | high | ML-KEM (post-quantum) |
| `GO-MLDSA` | go | crypto/mldsa | high | ML-DSA (post-quantum) |
| `GO-CIRCL-PQC` | go | cloudflare/circl | medium | CIRCL post-quantum import |
| `GO-JWT` | go | golang-jwt | high | JWT signing algorithm |
| `GO-SSH-KEYALGO` | go | x/crypto/ssh | medium | SSH key algorithm |
| `JAVA-JCA-KEYPAIRGEN` | java | JCA | high | Key pair generation |
| `JAVA-JCA-SIGNATURE` | java | JCA | high | Signature algorithm |
| `JAVA-JCA-CIPHER` | java | JCA | high | Cipher transformation |
| `JAVA-JCA-KEYAGREEMENT` | java | JCA | high | Key agreement |
| `JAVA-JCA-DIGEST` | java | JCA | high | Weak message digest |
| `JAVA-JCA-KEYFACTORY` | java | JCA | medium | Key import |
| `JAVA-JCA-KEM` | java | JCA | high | KEM |
| `JAVA-BC-CLASSICAL` | java | BouncyCastle | high | BouncyCastle lightweight API |
| `JAVA-BC-PQC` | java | BouncyCastle | high | BouncyCastle post-quantum |
| `JAVA-JWT` | java | JJWT/Nimbus | high | JWT signing algorithm |
| `JAVA-KEYSIZE-WEAK-EC` | java | JCA | high | Elliptic curve parameter |
| `JS-NODE-KEYPAIR` | javascript | node:crypto | high | Key pair generation |
| `JS-NODE-ECDH` | javascript | node:crypto | high | ECDH key agreement |
| `JS-NODE-DH` | javascript | node:crypto | high | Diffie-Hellman |
| `JS-NODE-RSA-ENCRYPT` | javascript | node:crypto | high | RSA encryption |
| `JS-NODE-SIGN` | javascript | node:crypto | medium | Classical signature |
| `JS-NODE-HASH` | javascript | node:crypto | high | Weak hash |
| `JS-NODE-CIPHER` | javascript | node:crypto | high | Symmetric cipher |
| `JS-WEBCRYPTO` | javascript | WebCrypto | medium | WebCrypto algorithm |
| `JS-JWT-ALG` | javascript | jsonwebtoken/jose | high | JWT signing algorithm |
| `JS-FORGE` | javascript | node-forge | high | node-forge |
| `JS-ELLIPTIC` | javascript | elliptic | high | elliptic curve |
| `JS-NOBLE-PQC` | javascript | @noble/post-quantum | high | Post-quantum (noble) |
| `C-OPENSSL-RSA-KEYGEN` | c | OpenSSL | high | RSA key generation |
| `C-OPENSSL-RSA-OPS` | c | OpenSSL | high | RSA operation |
| `C-OPENSSL-EVP-RSA` | c | OpenSSL 3 | high | RSA key generation |
| `C-OPENSSL-RSA-BITS` | c | OpenSSL | high | RSA key size |
| `C-OPENSSL-PKEY-ID` | c | OpenSSL | high | EVP key type |
| `C-OPENSSL-PKEY-NAME` | c | OpenSSL 3 | high | EVP key type |
| `C-OPENSSL-EC-GEN` | c | OpenSSL | high | EC key |
| `C-OPENSSL-ECDSA` | c | OpenSSL | high | ECDSA |
| `C-OPENSSL-ECDH` | c | OpenSSL | high | ECDH |
| `C-OPENSSL-DH` | c | OpenSSL | high | Diffie-Hellman |
| `C-OPENSSL-DSA` | c | OpenSSL | high | DSA |
| `C-OPENSSL-MD5` | c | OpenSSL | high | MD5 hash |
| `C-OPENSSL-SHA1` | c | OpenSSL | high | SHA-1 hash |
| `C-OPENSSL-3DES` | c | OpenSSL | high | Triple-DES |
| `C-OPENSSL-DES` | c | OpenSSL | high | DES |
| `C-OPENSSL-RC4` | c | OpenSSL | high | RC4 |
| `C-OPENSSL-AES` | c | OpenSSL | high | AES cipher |
| `C-OPENSSL-GROUPS` | c | OpenSSL | high | TLS key-exchange groups |
| `C-SODIUM` | c | libsodium | high | libsodium |
| `C-LIBOQS` | c | liboqs | high | liboqs |
| `CS-RSA` | csharp | .NET | high | RSA |
| `CS-ECDSA` | csharp | .NET | high | ECDSA |
| `CS-ECDH` | csharp | .NET | high | ECDH |
| `CS-DSA` | csharp | .NET | high | DSA |
| `CS-MD5` | csharp | .NET | high | MD5 |
| `CS-SHA1` | csharp | .NET | high | SHA-1 |
| `CS-3DES` | csharp | .NET | high | Triple-DES |
| `CS-DES` | csharp | .NET | high | DES |
| `CS-AES` | csharp | .NET | medium | AES |
| `CS-PQC` | csharp | .NET 10 | high | Post-quantum (.NET) |
| `RS-RSA-KEYGEN` | rust | rsa crate | high | RSA key generation |
| `RS-RSA-OPS` | rust | rsa crate | high | RSA operation |
| `RS-RING-RSA` | rust | ring | high | RSA signature (ring) |
| `RS-RING-ECDSA` | rust | ring | high | ECDSA (ring) |
| `RS-RING-AGREEMENT` | rust | ring | high | Key agreement (ring) |
| `RS-ED25519` | rust | ring/ed25519-dalek | high | Ed25519 |
| `RS-X25519` | rust | x25519-dalek | high | X25519 |
| `RS-RUSTCRYPTO-ECDSA` | rust | RustCrypto | high | ECDSA |
| `RS-MD5` | rust | RustCrypto | high | MD5 |
| `RS-SHA1` | rust | RustCrypto | high | SHA-1 |
| `RS-3DES` | rust | RustCrypto | high | Triple-DES |
| `RS-AES128` | rust | RustCrypto | high | AES-128 |
| `RS-AES256` | rust | RustCrypto | high | AES-256 |
| `RS-PQC` | rust | RustCrypto/rustls | high | Post-quantum |
| `ANY-EMBEDDED-PRIVATE-KEY` | any |  | high | Private key embedded in source |

## Certificate and key rules

| Rule | Detects |
|---|---|
| `CERT-<ALG>` | X.509 certificate (PEM, DER, PKCS#12, JKS): public-key algorithm, key size/curve, subject, issuer, validity, signature algorithm, SHA-256 fingerprint |
| `CERT-WEAK-SIGHASH` | Certificate signed with SHA-1 or MD5 |
| `KEY-<ALG>` | Public/private key files (PKCS#1, PKCS#8, SEC1, SPKI, OpenSSH). Private key material is parsed only to learn algorithm and size and is never written to reports |
| `KEY-UNKNOWN` | Encrypted or unrecognized key material |
| `SSH-KEY-<ALG>` | `authorized_keys`, `known_hosts`, `*.pub` |

Unrecognized SubjectPublicKeyInfo / PKCS#8 algorithms are identified by OID (RSASSA-PSS, Ed448, X448, ML-DSA-44/65/87, ML-KEM-512/768/1024, SLH-DSA).

## Network rules (only for targets you pass with `--tls` / `--ssh`)

| Rule | Detects |
|---|---|
| `NET-TLS-HYBRID-PQC` | Server accepts a hybrid ML-KEM group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) or pure `MLKEM1024`. Each group is probed individually |
| `NET-TLS-NO-PQC-KEX` | Server accepted none of the ML-KEM groups |
| `NET-TLS-LEGACY-VERSION` / `NET-TLS-NO-TLS13` | TLS 1.0/1.1 accepted; TLS 1.3 unsupported |
| `NET-TLS-RSA-KEX` | TLS 1.2 RSA key-transport suites offered (no forward secrecy), with `--tls-ciphers` |
| `NET-TLS-WEAK-CIPHER` | 3DES / RC4 suites offered |
| `NET-CERT-<ALG>` | Every certificate in the served chain |
| `NET-SSH-HYBRID-PQC` | `mlkem768x25519-sha256` or `sntrup761x25519-sha512` offered |
| `NET-SSH-NO-PQC-KEX` | No post-quantum SSH key exchange offered |
| `NET-SSH-WEAK-KEX` / `NET-SSH-WEAK-CIPHER` | SHA-1 key exchange, 3DES/arcfour ciphers |
| `NET-SSH-HOSTKEY-<ALG>` | Each host key family, with the real key size (captured by completing key exchange; no authentication is attempted) |

## Dependency rules

| Rule | Meaning |
|---|---|
| `DEP-CLASSICAL` | Library offers only quantum-vulnerable public-key crypto |
| `DEP-UPGRADE` | Pinned version predates the library's ML-KEM/ML-DSA support |
| `DEP-PQC` | Version supports NIST PQC |
| `DEP-REVIEW` | Crypto library whose PQC support we could not verify, or an unresolved version |

Manifests: `go.mod`, `go.sum`, `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `pom.xml`, `build.gradle(.kts)`, `Cargo.toml`, `Cargo.lock`, `*.csproj`, `packages.config`. The library knowledge base is in [`internal/depscan/libs.go`](../internal/depscan/libs.go), with a source link for every version claim.
