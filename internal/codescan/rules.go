package codescan

import "regexp"

// Rule is one source-code detection pattern.
type Rule struct {
	ID         string
	Langs      []string // empty = all languages
	Re         *regexp.Regexp
	Algs       []string              // static KB algorithms
	Map        func(string) []string // dynamic mapping of capture group MapGroup
	MapGroup   int
	SizeGroup  int // capture group holding key size in bits (0 = none)
	CurveGroup int
	Library    string
	Confidence string
	Title      string
}

func r(id string, langs []string, re string, algs []string, lib, conf, title string) Rule {
	return Rule{ID: id, Langs: langs, Re: regexp.MustCompile(re), Algs: algs, Library: lib, Confidence: conf, Title: title}
}

func (x Rule) size(g int) Rule  { x.SizeGroup = g; return x }
func (x Rule) curve(g int) Rule { x.CurveGroup = g; return x }
func (x Rule) mapped(g int, f func(string) []string) Rule {
	x.MapGroup, x.Map = g, f
	return x
}

var (
	py   = []string{"python"}
	gol  = []string{"go"}
	java = []string{"java"}
	js   = []string{"javascript"}
	cc   = []string{"c"}
	cs   = []string{"csharp"}
	rs   = []string{"rust"}
	a    = func(s ...string) []string { return s }
)

// Rules is the built-in rule set. IDs are stable and documented in docs/RULES.md.
var Rules = []Rule{
	// ---------- Python: pyca/cryptography ----------
	r("PY-CRYPTOGRAPHY-RSA-KEYGEN", py, `\brsa\.generate_private_key\(`, a("RSA"), "pyca/cryptography", "high", "RSA key generation"),
	r("PY-CRYPTOGRAPHY-EC-KEYGEN", py, `\bec\.generate_private_key\(\s*(?:curve\s*=\s*)?ec\.(\w+)`, a("ECC"), "pyca/cryptography", "high", "Elliptic-curve key generation").curve(1),
	r("PY-CRYPTOGRAPHY-ECDSA", py, `\bec\.ECDSA\(`, a("ECDSA"), "pyca/cryptography", "high", "ECDSA signature"),
	r("PY-CRYPTOGRAPHY-ECDH", py, `\bec\.ECDH\(\)`, a("ECDH"), "pyca/cryptography", "high", "ECDH key agreement"),
	r("PY-CRYPTOGRAPHY-ED25519", py, `\b(?:Ed25519|Ed448)PrivateKey\.(?:generate|from_private_bytes)`, a("EdDSA"), "pyca/cryptography", "high", "EdDSA key"),
	r("PY-CRYPTOGRAPHY-X25519", py, `\b(?:X25519|X448)PrivateKey\.(?:generate|from_private_bytes)`, a("X25519"), "pyca/cryptography", "high", "X25519 key agreement"),
	r("PY-CRYPTOGRAPHY-DH", py, `\bdh\.generate_parameters\(`, a("DH"), "pyca/cryptography", "high", "Finite-field DH parameters"),
	r("PY-CRYPTOGRAPHY-DSA", py, `\bdsa\.generate_private_key\(`, a("DSA"), "pyca/cryptography", "high", "DSA key generation"),
	r("PY-CRYPTOGRAPHY-RSA-PADDING", py, `\bpadding\.(?:OAEP|PKCS1v15|PSS)\(`, a("RSA"), "pyca/cryptography", "medium", "RSA padding (encryption or signature)"),
	r("PY-CRYPTOGRAPHY-MLKEM", py, `\bMLKEM(?:512|768|1024)PrivateKey\b|\bmlkem\.MLKEM`, a("ML-KEM"), "pyca/cryptography", "high", "ML-KEM (post-quantum)"),
	r("PY-CRYPTOGRAPHY-MLDSA", py, `\bMLDSA(?:44|65|87)PrivateKey\b`, a("ML-DSA"), "pyca/cryptography", "high", "ML-DSA (post-quantum)"),
	// ---------- Python: PyCryptodome / others ----------
	r("PY-PYCRYPTODOME-RSA", py, `\bRSA\.generate\(\s*(\d+)`, a("RSA"), "PyCryptodome", "high", "RSA key generation").size(1),
	r("PY-PYCRYPTODOME-RSA-IMPORT", py, `\bRSA\.(?:import_key|importKey|construct)\(`, a("RSA"), "PyCryptodome", "medium", "RSA key import"),
	r("PY-PYCRYPTODOME-ECC", py, `\bECC\.generate\(\s*curve\s*=\s*['"]([\w-]+)`, a("ECC"), "PyCryptodome", "high", "ECC key generation").curve(1),
	r("PY-PYCRYPTODOME-DSA", py, `\bDSA\.generate\(\s*(\d+)`, a("DSA"), "PyCryptodome", "high", "DSA key generation").size(1),
	r("PY-PYCRYPTODOME-OAEP", py, `\bPKCS1_(?:OAEP|v1_5)\.new\(`, a("RSA"), "PyCryptodome", "high", "RSA encryption/signature"),
	r("PY-PYCRYPTODOME-DSS", py, `\bDSS\.new\(`, a("ECDSA"), "PyCryptodome", "medium", "DSS/ECDSA signature"),
	r("PY-PYCRYPTODOME-3DES", py, `\bDES3\.new\(`, a("3DES"), "PyCryptodome", "high", "Triple-DES cipher"),
	r("PY-PYCRYPTODOME-DES", py, `\bDES\.new\(`, a("DES"), "PyCryptodome", "high", "DES cipher"),
	r("PY-PYCRYPTODOME-RC4", py, `\bARC4\.new\(`, a("RC4"), "PyCryptodome", "high", "RC4 cipher"),
	r("PY-PYCRYPTODOME-SHA1", py, `\bSHA1?\.new\(`, a("SHA-1"), "PyCryptodome", "medium", "SHA-1 hash"),
	r("PY-PYCRYPTODOME-MD5", py, `\bMD5\.new\(`, a("MD5"), "PyCryptodome", "high", "MD5 hash"),
	r("PY-HASHLIB-MD5", py, `\bhashlib\.md5\(|hashlib\.new\(\s*['"]md5['"]`, a("MD5"), "hashlib", "high", "MD5 hash"),
	r("PY-HASHLIB-SHA1", py, `\bhashlib\.sha1\(|hashlib\.new\(\s*['"]sha1['"]`, a("SHA-1"), "hashlib", "high", "SHA-1 hash"),
	r("PY-RSA-NEWKEYS", py, `\brsa\.newkeys\(\s*(\d+)`, a("RSA"), "python-rsa", "high", "RSA key generation").size(1),
	r("PY-PARAMIKO-KEY", py, `\bparamiko\.(RSAKey|ECDSAKey|DSSKey|Ed25519Key)\b`, nil, "paramiko", "high", "SSH key type").mapped(1, func(s string) []string {
		return map[string][]string{"RSAKey": {"RSA-SIGNATURE"}, "ECDSAKey": {"ECDSA"}, "DSSKey": {"DSA"}, "Ed25519Key": {"EdDSA"}}[s]
	}),
	r("PY-OQS-KEM", py, `\boqs\.KeyEncapsulation\(\s*['"]([\w-]+)`, nil, "liboqs-python", "high", "liboqs KEM").mapped(1, keyAlgName),
	r("PY-OQS-SIG", py, `\boqs\.Signature\(\s*['"]([\w-]+)`, nil, "liboqs-python", "high", "liboqs signature").mapped(1, keyAlgName),

	// ---------- Go ----------
	r("GO-RSA-KEYGEN", gol, `\brsa\.GenerateKey\([^,]+,\s*(\d+)`, a("RSA"), "crypto/rsa", "high", "RSA key generation").size(1),
	r("GO-RSA-KEYGEN-VAR", gol, `\brsa\.GenerateKey\([^,]+,\s*[A-Za-z_]`, a("RSA"), "crypto/rsa", "high", "RSA key generation"),
	r("GO-RSA-SIGN", gol, `\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(`, a("RSA-SIGNATURE"), "crypto/rsa", "high", "RSA signature"),
	r("GO-RSA-ENCRYPT", gol, `\brsa\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15)\(`, a("RSA"), "crypto/rsa", "high", "RSA encryption"),
	r("GO-ECDSA", gol, `\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(`, a("ECDSA"), "crypto/ecdsa", "high", "ECDSA"),
	r("GO-ECDH", gol, `\becdh\.(P256|P384|P521)\(\)`, a("ECDH"), "crypto/ecdh", "high", "ECDH key agreement").curve(1),
	r("GO-X25519", gol, `\becdh\.X25519\(\)|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(`, a("X25519"), "crypto/ecdh", "high", "X25519 key agreement"),
	r("GO-ED25519", gol, `\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(`, a("EdDSA"), "crypto/ed25519", "high", "Ed25519 signature"),
	r("GO-DSA", gol, `\bdsa\.(?:GenerateParameters|GenerateKey|Sign|Verify)\(`, a("DSA"), "crypto/dsa", "high", "DSA"),
	r("GO-MD5", gol, `\bmd5\.(?:New|Sum)\(`, a("MD5"), "crypto/md5", "high", "MD5 hash"),
	r("GO-SHA1", gol, `\bsha1\.(?:New|Sum)\(`, a("SHA-1"), "crypto/sha1", "high", "SHA-1 hash"),
	r("GO-3DES", gol, `\bdes\.NewTripleDESCipher\(`, a("3DES"), "crypto/des", "high", "Triple-DES cipher"),
	r("GO-DES", gol, `\bdes\.NewCipher\(`, a("DES"), "crypto/des", "high", "DES cipher"),
	r("GO-RC4", gol, `\brc4\.NewCipher\(`, a("RC4"), "crypto/rc4", "high", "RC4 cipher"),
	r("GO-AES", gol, `\baes\.NewCipher\(`, a("AES"), "crypto/aes", "medium", "AES cipher (key size set at runtime)"),
	r("GO-TLS-LEGACY", gol, `\btls\.VersionTLS1[01]\b`, a("Legacy-TLS"), "crypto/tls", "medium", "TLS 1.0/1.1 allowed"),
	r("GO-TLS-HYBRID", gol, `\btls\.(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b`, a("X25519MLKEM768"), "crypto/tls", "high", "Hybrid PQC TLS group configured"),
	r("GO-MLKEM", gol, `\bmlkem\.(?:GenerateKey(?:768|1024)|NewEncapsulationKey(?:768|1024))\(`, a("ML-KEM"), "crypto/mlkem", "high", "ML-KEM (post-quantum)"),
	r("GO-MLDSA", gol, `\bmldsa\.(?:GenerateKey|MLDSA(?:44|65|87))\(`, a("ML-DSA"), "crypto/mldsa", "high", "ML-DSA (post-quantum)"),
	r("GO-CIRCL-PQC", gol, `\bcircl/(?:kem/mlkem|sign/mldsa|kem/hybrid)`, a("ML-KEM"), "cloudflare/circl", "medium", "CIRCL post-quantum import"),
	r("GO-JWT", gol, `\bjwt\.SigningMethod((?:RS|PS|ES)(?:256|384|512)|EdDSA)\b`, nil, "golang-jwt", "high", "JWT signing algorithm").mapped(1, jwtAlg),
	r("GO-SSH-KEYALGO", gol, `\bssh\.KeyAlgo(RSA\w*|ECDSA\w*|ED25519|DSA)\b`, nil, "x/crypto/ssh", "medium", "SSH key algorithm").mapped(1, func(s string) []string { return []string{sshAlg(s)} }),

	// ---------- Java / Kotlin (JCA, BouncyCastle, JJWT) ----------
	r("JAVA-JCA-KEYPAIRGEN", java, `KeyPairGenerator\.getInstance\(\s*"([\w-]+)"`, nil, "JCA", "high", "Key pair generation").mapped(1, keyAlgName),
	r("JAVA-JCA-SIGNATURE", java, `Signature\.getInstance\(\s*"([\w/-]+)"`, nil, "JCA", "high", "Signature algorithm").mapped(1, jcaSignature),
	r("JAVA-JCA-CIPHER", java, `Cipher\.getInstance\(\s*"([\w/-]+)"`, nil, "JCA", "high", "Cipher transformation").mapped(1, cipherName),
	r("JAVA-JCA-KEYAGREEMENT", java, `KeyAgreement\.getInstance\(\s*"([\w-]+)"`, nil, "JCA", "high", "Key agreement").mapped(1, func(s string) []string {
		if s == "EC" || s == "ECDH" {
			return []string{"ECDH"}
		}
		return keyAlgName(s)
	}),
	r("JAVA-JCA-DIGEST", java, `MessageDigest\.getInstance\(\s*"(MD5|SHA-?1|SHA)"`, nil, "JCA", "high", "Weak message digest").mapped(1, hashIn),
	r("JAVA-JCA-KEYFACTORY", java, `KeyFactory\.getInstance\(\s*"(RSA|EC|DSA|DH|Ed25519|X25519)"`, nil, "JCA", "medium", "Key import").mapped(1, keyAlgName),
	r("JAVA-JCA-KEM", java, `KEM\.getInstance\(\s*"([\w-]+)"`, nil, "JCA", "high", "KEM").mapped(1, keyAlgName),
	r("JAVA-BC-CLASSICAL", java, `new\s+(RSAKeyPairGenerator|RSAEngine|ECDSASigner|ECDHBasicAgreement|Ed25519Signer|X25519Agreement|DESedeEngine|MD5Digest|SHA1Digest|DSASigner)\s*\(`, nil, "BouncyCastle", "high", "BouncyCastle lightweight API").mapped(1, func(s string) []string {
		return map[string][]string{"RSAKeyPairGenerator": {"RSA"}, "RSAEngine": {"RSA"}, "ECDSASigner": {"ECDSA"}, "ECDHBasicAgreement": {"ECDH"}, "Ed25519Signer": {"EdDSA"},
			"X25519Agreement": {"X25519"}, "DESedeEngine": {"3DES"}, "MD5Digest": {"MD5"}, "SHA1Digest": {"SHA-1"}, "DSASigner": {"DSA"}}[s]
	}),
	r("JAVA-BC-PQC", java, `\b(MLKEM\w*|MLDSA\w*|SLHDSA\w*|Kyber\w*|Dilithium\w*)(?:KeyPairGenerator|Signer|Generator|Extractor)\b`, nil, "BouncyCastle", "high", "BouncyCastle post-quantum").mapped(1, keyAlgName),
	r("JAVA-JWT", java, `(?:SignatureAlgorithm|Jwts\.SIG|JWSAlgorithm)\.((?:RS|PS|ES)(?:256|384|512)|EdDSA)\b`, nil, "JJWT/Nimbus", "high", "JWT signing algorithm").mapped(1, jwtAlg),
	r("JAVA-KEYSIZE-WEAK-EC", java, `ECGenParameterSpec\(\s*"([\w-]+)"`, a("ECC"), "JCA", "high", "Elliptic curve parameter").curve(1),

	// ---------- JavaScript / TypeScript ----------
	r("JS-NODE-KEYPAIR", js, `generateKeyPair(?:Sync)?\(\s*['"]([\w-]+)['"]`, nil, "node:crypto", "high", "Key pair generation").mapped(1, keyAlgName),
	r("JS-NODE-ECDH", js, `createECDH\(\s*['"]?([\w-]*)`, a("ECDH"), "node:crypto", "high", "ECDH key agreement").curve(1),
	r("JS-NODE-DH", js, `createDiffieHellman(?:Group)?\(`, a("DH"), "node:crypto", "high", "Diffie-Hellman"),
	r("JS-NODE-RSA-ENCRYPT", js, `\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\(`, a("RSA"), "node:crypto", "high", "RSA encryption"),
	r("JS-NODE-SIGN", js, `create(?:Sign|Verify)\(\s*['"]([\w-]+)['"]`, a("CLASSICAL-SIGNATURE"), "node:crypto", "medium", "Classical signature"),
	r("JS-NODE-HASH", js, `createH(?:ash|mac)\(\s*['"](md5|sha1)['"]`, nil, "node:crypto", "high", "Weak hash").mapped(1, hashIn),
	r("JS-NODE-CIPHER", js, `create(?:Cipheriv|Decipheriv)\(\s*['"]([\w-]+)['"]`, nil, "node:crypto", "high", "Symmetric cipher").mapped(1, cipherName),
	r("JS-WEBCRYPTO", js, `name:\s*['"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519|ML-KEM-\d+|ML-DSA-\d+)['"]`, nil, "WebCrypto", "medium", "WebCrypto algorithm").mapped(1, keyAlgName),
	r("JS-JWT-ALG", js, `algorithms?\s*:\s*\[?\s*['"]((?:RS|PS|ES)(?:256|384|512)|EdDSA)['"]`, nil, "jsonwebtoken/jose", "high", "JWT signing algorithm").mapped(1, jwtAlg),
	r("JS-FORGE", js, `forge\.(pki\.rsa\.generateKeyPair|md\.md5|md\.sha1)`, nil, "node-forge", "high", "node-forge").mapped(1, func(s string) []string {
		return map[string][]string{"pki.rsa.generateKeyPair": {"RSA"}, "md.md5": {"MD5"}, "md.sha1": {"SHA-1"}}[s]
	}),
	r("JS-ELLIPTIC", js, `new\s+(?:EC|ec|EdDSA)\(\s*['"]([\w-]+)['"]`, a("ECC"), "elliptic", "high", "elliptic curve").curve(1),
	r("JS-NOBLE-PQC", js, `\b(ml_kem(?:512|768|1024)|ml_dsa(?:44|65|87))\b`, nil, "@noble/post-quantum", "high", "Post-quantum (noble)").mapped(1, func(s string) []string {
		if s[:4] == "ml_k" {
			return []string{"ML-KEM"}
		}
		return []string{"ML-DSA"}
	}),

	// ---------- C / C++ (OpenSSL, BoringSSL, libsodium) ----------
	r("C-OPENSSL-RSA-KEYGEN", cc, `RSA_generate_key(?:_ex)?\(\s*[^,]*?,?\s*(\d{3,5})`, a("RSA"), "OpenSSL", "high", "RSA key generation").size(1),
	r("C-OPENSSL-RSA-OPS", cc, `\bRSA_(?:public_encrypt|private_decrypt|sign|verify)\(`, a("RSA"), "OpenSSL", "high", "RSA operation"),
	r("C-OPENSSL-EVP-RSA", cc, `EVP_RSA_gen\(\s*(\d+)`, a("RSA"), "OpenSSL 3", "high", "RSA key generation").size(1),
	r("C-OPENSSL-RSA-BITS", cc, `EVP_PKEY_CTX_set_rsa_keygen_bits\([^,]+,\s*(\d+)`, a("RSA"), "OpenSSL", "high", "RSA key size").size(1),
	r("C-OPENSSL-PKEY-ID", cc, `EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA|EC|DH|DSA|ED25519|ED448|X25519|X448)\b`, nil, "OpenSSL", "high", "EVP key type").mapped(1, keyAlgName),
	r("C-OPENSSL-PKEY-NAME", cc, `EVP_PKEY_CTX_new_from_name\([^,]*,\s*"([\w-]+)"`, nil, "OpenSSL 3", "high", "EVP key type").mapped(1, keyAlgName),
	r("C-OPENSSL-EC-GEN", cc, `EVP_EC_gen\(\s*"([\w-]+)"|EC_KEY_new_by_curve_name\(\s*NID_(\w+)`, a("ECC"), "OpenSSL", "high", "EC key").curve(1),
	r("C-OPENSSL-ECDSA", cc, `\bECDSA_(?:do_)?(?:sign|verify)\(`, a("ECDSA"), "OpenSSL", "high", "ECDSA"),
	r("C-OPENSSL-ECDH", cc, `\bECDH_compute_key\(`, a("ECDH"), "OpenSSL", "high", "ECDH"),
	r("C-OPENSSL-DH", cc, `\bDH_(?:generate_key|generate_parameters(?:_ex)?|compute_key)\(`, a("DH"), "OpenSSL", "high", "Diffie-Hellman"),
	r("C-OPENSSL-DSA", cc, `\bDSA_(?:generate_parameters(?:_ex)?|sign|do_sign)\(`, a("DSA"), "OpenSSL", "high", "DSA"),
	r("C-OPENSSL-MD5", cc, `EVP_md5\(\)|\bMD5_Init\(|\bMD5\(`, a("MD5"), "OpenSSL", "high", "MD5 hash"),
	r("C-OPENSSL-SHA1", cc, `EVP_sha1\(\)|\bSHA1_Init\(|\bSHA1\(`, a("SHA-1"), "OpenSSL", "high", "SHA-1 hash"),
	r("C-OPENSSL-3DES", cc, `EVP_des_ede3\w*\(`, a("3DES"), "OpenSSL", "high", "Triple-DES"),
	r("C-OPENSSL-DES", cc, `EVP_des_(?:cbc|ecb|cfb|ofb)\w*\(`, a("DES"), "OpenSSL", "high", "DES"),
	r("C-OPENSSL-RC4", cc, `EVP_rc4\w*\(`, a("RC4"), "OpenSSL", "high", "RC4"),
	r("C-OPENSSL-AES", cc, `EVP_aes_(128|192|256)_\w+\(`, nil, "OpenSSL", "high", "AES cipher").mapped(1, func(s string) []string { return []string{"AES-" + s} }),
	r("C-OPENSSL-GROUPS", cc, `SSL_(?:CTX_)?set1_(?:groups|curves)_list\([^,]+,\s*"([^"]+)"`, nil, "OpenSSL", "high", "TLS key-exchange groups").mapped(1, tlsGroups),
	r("C-SODIUM", cc, `\b(crypto_sign_keypair|crypto_sign_ed25519\w*|crypto_box_keypair|crypto_kx_keypair|crypto_scalarmult\w*)\(`, nil, "libsodium", "high", "libsodium").mapped(1, func(s string) []string {
		if len(s) >= 11 && s[:11] == "crypto_sign" {
			return []string{"EdDSA"}
		}
		return []string{"X25519"}
	}),
	r("C-LIBOQS", cc, `OQS_(KEM|SIG)_new\(\s*OQS_\w+_alg_(\w+)`, nil, "liboqs", "high", "liboqs").mapped(2, keyAlgName),

	// ---------- C# / .NET ----------
	r("CS-RSA", cs, `(?:\bRSA\.Create|new\s+RSACryptoServiceProvider)\(\s*(\d*)`, a("RSA"), ".NET", "high", "RSA").size(1),
	r("CS-ECDSA", cs, `\bECDsa(?:Cng|OpenSsl)?\.Create\(|new\s+ECDsaCng\(`, a("ECDSA"), ".NET", "high", "ECDSA"),
	r("CS-ECDH", cs, `\bECDiffieHellman(?:Cng|OpenSsl)?\.Create\(|new\s+ECDiffieHellmanCng\(`, a("ECDH"), ".NET", "high", "ECDH"),
	r("CS-DSA", cs, `\bDSA\.Create\(|new\s+DSACryptoServiceProvider\(`, a("DSA"), ".NET", "high", "DSA"),
	r("CS-MD5", cs, `\bMD5(?:\.Create|\.HashData|CryptoServiceProvider)\b`, a("MD5"), ".NET", "high", "MD5"),
	r("CS-SHA1", cs, `\bSHA1(?:\.Create|\.HashData|Managed|CryptoServiceProvider)\b`, a("SHA-1"), ".NET", "high", "SHA-1"),
	r("CS-3DES", cs, `\bTripleDES(?:\.Create|CryptoServiceProvider)\b`, a("3DES"), ".NET", "high", "Triple-DES"),
	r("CS-DES", cs, `\bDES(?:\.Create|CryptoServiceProvider)\b`, a("DES"), ".NET", "high", "DES"),
	r("CS-AES", cs, `\bAes(?:Gcm)?\.Create\(|new\s+AesGcm\(`, a("AES"), ".NET", "medium", "AES"),
	r("CS-PQC", cs, `\b(MLKem|MLDsa|SlhDsa)\.(?:GenerateKey|Import\w*)\(`, nil, ".NET 10", "high", "Post-quantum (.NET)").mapped(1, func(s string) []string {
		return map[string][]string{"MLKem": {"ML-KEM"}, "MLDsa": {"ML-DSA"}, "SlhDsa": {"SLH-DSA"}}[s]
	}),

	// ---------- Rust ----------
	r("RS-RSA-KEYGEN", rs, `RsaPrivateKey::new\([^,]+,\s*(\d+)`, a("RSA"), "rsa crate", "high", "RSA key generation").size(1),
	r("RS-RSA-OPS", rs, `\b(?:Pkcs1v15Encrypt|Pkcs1v15Sign|Oaep::new|rsa::pss)\b`, a("RSA"), "rsa crate", "high", "RSA operation"),
	r("RS-RING-RSA", rs, `\bsignature::(?:RSA_PKCS1_\w+|RSA_PSS_\w+)|RsaKeyPair::`, a("RSA-SIGNATURE"), "ring", "high", "RSA signature (ring)"),
	r("RS-RING-ECDSA", rs, `\bsignature::ECDSA_(P256|P384)_\w+|EcdsaKeyPair::`, a("ECDSA"), "ring", "high", "ECDSA (ring)").curve(1),
	r("RS-RING-AGREEMENT", rs, `\bagreement::(X25519|ECDH_P256|ECDH_P384)\b`, nil, "ring", "high", "Key agreement (ring)").mapped(1, func(s string) []string {
		if s == "X25519" {
			return []string{"X25519"}
		}
		return []string{"ECDH"}
	}),
	r("RS-ED25519", rs, `\bEd25519KeyPair::|ed25519_dalek::`, a("EdDSA"), "ring/ed25519-dalek", "high", "Ed25519"),
	r("RS-X25519", rs, `\bx25519_dalek::|\bEphemeralSecret::random`, a("X25519"), "x25519-dalek", "high", "X25519"),
	r("RS-RUSTCRYPTO-ECDSA", rs, `\b(p256|p384|k256)::ecdsa\b`, a("ECDSA"), "RustCrypto", "high", "ECDSA").curve(1),
	r("RS-MD5", rs, `\bmd5::compute\(|\bMd5::new\(`, a("MD5"), "RustCrypto", "high", "MD5"),
	r("RS-SHA1", rs, `\bSha1::new\(|\bsha1::Sha1\b`, a("SHA-1"), "RustCrypto", "high", "SHA-1"),
	r("RS-3DES", rs, `\bTdesEde3\b`, a("3DES"), "RustCrypto", "high", "Triple-DES"),
	r("RS-AES128", rs, `\bAes128(?:Gcm)?\b`, a("AES-128"), "RustCrypto", "high", "AES-128"),
	r("RS-AES256", rs, `\bAes256(?:Gcm)?\b`, a("AES-256"), "RustCrypto", "high", "AES-256"),
	r("RS-PQC", rs, `\b(MlKem(?:512|768|1024)|MlDsa(?:44|65|87)|ml_kem::|ml_dsa::|pqcrypto_mlkem|X25519MLKEM768)`, nil, "RustCrypto/rustls", "high", "Post-quantum").mapped(1, func(s string) []string {
		switch {
		case s == "X25519MLKEM768":
			return []string{"X25519MLKEM768"}
		case len(s) > 4 && (s[:5] == "MlDsa" || s[:5] == "ml_ds"):
			return []string{"ML-DSA"}
		}
		return []string{"ML-KEM"}
	}),

	// ---------- All languages ----------
	r("ANY-EMBEDDED-PRIVATE-KEY", nil, `-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`, a("Hardcoded-Private-Key"), "", "high", "Private key embedded in source"),
}

func sshAlg(s string) string {
	switch {
	case len(s) >= 3 && s[:3] == "RSA":
		return "RSA-SIGNATURE"
	case len(s) >= 5 && s[:5] == "ECDSA":
		return "ECDSA"
	case s == "ED25519":
		return "EdDSA"
	}
	return "DSA"
}
