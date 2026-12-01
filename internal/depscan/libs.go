package depscan

// Lib is a cryptography library in the dependency knowledge base.
type Lib struct {
	Ecosystem string
	Name      string
	// Kind: "pqc" (supports ML-KEM/ML-DSA), "classical" (no PQC), "conditional" (PQC from MinVersion), "review" (unverified).
	Kind       string
	MinVersion string
	Note       string
	Source     string
}

// Libs: PQC support claims are cited; where we could not verify a version we say "review".
var Libs = []Lib{
	// Go
	{"go", "go-toolchain", "conditional", "1.24", "Go 1.24 added crypto/mlkem and enables X25519MLKEM768 in crypto/tls by default; Go 1.27 adds crypto/mldsa.", "https://go.dev/doc/go1.27"},
	{"go", "github.com/cloudflare/circl", "pqc", "", "ML-KEM, ML-DSA and hybrid KEMs.", "https://github.com/cloudflare/circl"},
	{"go", "github.com/open-quantum-safe/liboqs-go", "pqc", "", "Bindings to liboqs.", "https://openquantumsafe.org"},
	{"go", "golang.org/x/crypto", "review", "", "Classical primitives (curve25519, nacl, ssh, openpgp); check SSH KEX configuration for mlkem768x25519-sha256.", ""},
	{"go", "github.com/golang-jwt/jwt", "classical", "", "JOSE signing (RS/PS/ES/EdDSA) is quantum-vulnerable; no standardized PQC JOSE algorithms in this library.", ""},
	{"go", "github.com/go-jose/go-jose", "classical", "", "Classical JOSE algorithms only.", ""},
	{"go", "github.com/lestrrat-go/jwx", "classical", "", "Classical JOSE algorithms only.", ""},
	// Python
	{"pypi", "cryptography", "conditional", "48.0.0", "ML-KEM and ML-DSA APIs (47.0.0 for AWS-LC/BoringSSL builds; 48.0.0 adds OpenSSL 3.5+, i.e. standard wheels).", "https://cryptography.io/en/latest/changelog/"},
	{"pypi", "pycryptodome", "classical", "", "No NIST PQC algorithms.", ""},
	{"pypi", "pycryptodomex", "classical", "", "No NIST PQC algorithms.", ""},
	{"pypi", "rsa", "classical", "", "Pure-Python RSA.", ""},
	{"pypi", "ecdsa", "classical", "", "Pure-Python ECDSA.", ""},
	{"pypi", "pyjwt", "classical", "", "Classical JOSE algorithms.", ""},
	{"pypi", "python-jose", "classical", "", "Classical JOSE algorithms.", ""},
	{"pypi", "paramiko", "review", "", "SSH library; verify available key-exchange algorithms.", ""},
	{"pypi", "pyopenssl", "review", "", "Wraps cryptography/OpenSSL; PQC depends on the linked OpenSSL (3.5+).", ""},
	{"pypi", "m2crypto", "review", "", "OpenSSL binding; PQC depends on the linked OpenSSL (3.5+).", ""},
	{"pypi", "liboqs-python", "pqc", "", "Open Quantum Safe bindings.", "https://openquantumsafe.org"},
	{"pypi", "oqs", "pqc", "", "Open Quantum Safe bindings.", "https://openquantumsafe.org"},
	{"pypi", "pqcrypto", "pqc", "", "PQC algorithm bindings.", ""},
	// npm
	{"npm", "node-forge", "classical", "", "Pure-JS RSA/X.509; no PQC.", ""},
	{"npm", "jsonwebtoken", "classical", "", "RS/PS/ES JWT signing is quantum-vulnerable.", ""},
	{"npm", "jose", "review", "", "JOSE library; check for ML-DSA (IETF draft) support in your version.", ""},
	{"npm", "elliptic", "classical", "", "Pure-JS ECC.", ""},
	{"npm", "node-rsa", "classical", "", "Pure-JS RSA.", ""},
	{"npm", "crypto-js", "classical", "", "Symmetric/hash only, includes MD5/SHA-1/3DES/RC4.", ""},
	{"npm", "tweetnacl", "classical", "", "X25519/Ed25519 only.", ""},
	{"npm", "@noble/curves", "classical", "", "Classical ECC.", ""},
	{"npm", "@noble/post-quantum", "pqc", "", "ML-KEM, ML-DSA, SLH-DSA.", "https://github.com/paulmillr/noble-post-quantum"},
	{"npm", "openpgp", "review", "", "Check PQC (ML-KEM) support status for your major version.", ""},
	// Maven
	{"maven", "org.bouncycastle:bcprov-jdk18on", "conditional", "1.79", "ML-KEM/ML-DSA (FIPS 203/204 final) from 1.79.", "https://www.ejbca.org/resources/bouncy-castle-java-version-1-79/"},
	{"maven", "org.bouncycastle:bcpkix-jdk18on", "conditional", "1.79", "PQC certificates/CMS alongside bcprov 1.79+.", "https://www.ejbca.org/resources/bouncy-castle-java-version-1-79/"},
	{"maven", "org.bouncycastle:bcprov-jdk15on", "classical", "", "End-of-life artifact line (last release 1.70) that predates FIPS 203/204; move to bcprov-jdk18on 1.79+.", ""},
	{"maven", "org.bouncycastle:bcprov-jdk15to18", "conditional", "1.79", "ML-KEM/ML-DSA from 1.79.", ""},
	{"maven", "io.jsonwebtoken:jjwt-api", "classical", "", "Classical JOSE algorithms.", ""},
	{"maven", "io.jsonwebtoken:jjwt", "classical", "", "Classical JOSE algorithms.", ""},
	{"maven", "com.nimbusds:nimbus-jose-jwt", "classical", "", "Classical JOSE algorithms.", ""},
	{"maven", "com.auth0:java-jwt", "classical", "", "Classical JOSE algorithms.", ""},
	// Cargo
	{"cargo", "ring", "classical", "", "No ML-KEM/ML-DSA.", ""},
	{"cargo", "rsa", "classical", "", "RSA only.", ""},
	{"cargo", "ed25519-dalek", "classical", "", "Ed25519.", ""},
	{"cargo", "x25519-dalek", "classical", "", "X25519.", ""},
	{"cargo", "p256", "classical", "", "NIST P-256.", ""},
	{"cargo", "p384", "classical", "", "NIST P-384.", ""},
	{"cargo", "k256", "classical", "", "secp256k1.", ""},
	{"cargo", "ml-kem", "pqc", "", "RustCrypto ML-KEM.", "https://github.com/RustCrypto/KEMs"},
	{"cargo", "ml-dsa", "pqc", "", "RustCrypto ML-DSA.", "https://github.com/RustCrypto/signatures"},
	{"cargo", "pqcrypto", "pqc", "", "PQClean bindings.", ""},
	{"cargo", "oqs", "pqc", "", "liboqs bindings.", ""},
	{"cargo", "rustls", "conditional", "0.23.27", "X25519MLKEM768 available with the aws-lc-rs provider; preferred with the prefer-post-quantum feature.", "https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html"},
	{"cargo", "aws-lc-rs", "review", "", "Provides ML-KEM in recent versions; verify your version and feature flags.", ""},
	{"cargo", "openssl", "review", "", "PQC depends on the linked system OpenSSL (3.5+).", ""},
	// NuGet
	{"nuget", "Portable.BouncyCastle", "classical", "", "Deprecated package; move to BouncyCastle.Cryptography.", ""},
	{"nuget", "BouncyCastle.Cryptography", "review", "", "Check release notes for ML-KEM/ML-DSA in your version.", ""},
	{"nuget", "System.IdentityModel.Tokens.Jwt", "classical", "", "Classical JOSE algorithms.", ""},
}
