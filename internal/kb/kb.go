// Package kb is shorline's cryptographic knowledge base: how each algorithm
// fares against a CRQC, what NIST says replaces it, and which standards apply.
// Sources are listed in docs/STANDARDS.md; every date here is cited there.
package kb

import (
	"strings"

	"github.com/Forrest-Jones/shorline/internal/model"
)

// Algorithm describes one algorithm family.
type Algorithm struct {
	Name        string
	Primitive   string // CycloneDX 1.6 cryptoProperties.algorithmProperties.primitive
	Status      model.QuantumStatus
	Replacement string
	// NISTQuantumLevel per CycloneDX (0 = no quantum security).
	NISTQuantumLevel int
	OID              string
	Standards        []string
	// Confidentiality is true when "harvest now, decrypt later" applies
	// (key establishment / encryption). Signatures are not retroactively exposed.
	Confidentiality bool
	Note            string
}

// Standard is a citable policy or specification.
type Standard struct {
	ID, Title, Date, URL, Summary string
}

// Standards cited by findings. Verified Nov 2026; see docs/STANDARDS.md.
var Standards = map[string]Standard{
	"FIPS-203": {"FIPS-203", "FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)", "2024-08-13",
		"https://csrc.nist.gov/pubs/fips/203/final", "Approved post-quantum key establishment. NIST recommends ML-KEM-768 as the default parameter set (IR 8547)."},
	"FIPS-204": {"FIPS-204", "FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)", "2024-08-13",
		"https://csrc.nist.gov/pubs/fips/204/final", "Primary post-quantum digital signature."},
	"FIPS-205": {"FIPS-205", "FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)", "2024-08-13",
		"https://csrc.nist.gov/pubs/fips/205/final", "Conservative hash-based post-quantum signature (larger, slower; good for firmware/roots of trust)."},
	"IR-8547": {"IR-8547", "NIST IR 8547: Transition to Post-Quantum Cryptography Standards (final)", "2026-10-27",
		"https://csrc.nist.gov/pubs/ir/8547/final", "Quantum-vulnerable RSA, ECDSA, EdDSA, (EC)DH and MQV are deprecated after 2030 and disallowed under NIST standards after 2035."},
	"SP-800-131A": {"SP-800-131A", "NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths", "",
		"https://csrc.nist.gov/pubs/sp/800/131/a/r2/final", "Defines acceptable/deprecated/disallowed; SHA-1 signatures, 3DES, and keys below 112-bit strength are disallowed."},
	"NSM-10": {"NSM-10", "National Security Memorandum 10", "2022-05-04",
		"https://www.govinfo.gov/content/pkg/DCPD-202200355/pdf/DCPD-202200355.pdf", "Sets 2035 as the goal for mitigating quantum risk; requires agencies to inventory quantum-vulnerable cryptographic systems annually."},
	"OMB-M-23-02": {"OMB-M-23-02", "OMB M-23-02: Migrating to Post-Quantum Cryptography", "2022-11-18",
		"https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf", "Annual prioritized inventory of CRQC-vulnerable cryptographic systems (algorithm, key length, service, vendor, data lifetime) to ONCD and CISA through 2035."},
	"EO-14412": {"EO-14412", "Executive Order 14412: Securing the Nation Against Advanced Cryptographic Attacks", "2026-06-22",
		"https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf", "HVAs and high-impact systems must use PQC for key establishment by 2030-12-31 and for signatures by 2031-12-31; CISA/NIST to define minimum CBOM elements."},
	"OMB-M-26-15": {"OMB-M-26-15", "OMB M-26-15: Execution of the Migration to Post-Quantum Cryptography", "2026-06",
		"https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf", "Risk-prioritized migration, objective 2030-12-31; recommends automated, continuously updated inventory (SCA/SBOM, SAST, network scanning) feeding a CBOM; TLS 1.3 by 2030-01-02."},
	"CNSA-2.0": {"CNSA-2.0", "NSA CNSA 2.0 (advisory 2022, FAQ v2.2 Oct 2026; CNSSP 15)", "2026-10",
		"https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF", "National Security Systems: CNSA 2.0 in all new acquisitions from 2027-01-01; non-capable equipment phased out by 2030-12-31; CNSA 2.0 mandated by 2031-12-31. Requires ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS."},
}

var vulnStd = []string{"IR-8547", "NSM-10", "OMB-M-23-02", "OMB-M-26-15", "EO-14412", "CNSA-2.0"}

func with(extra ...string) []string { return append(append([]string{}, extra...), vulnStd...) }

// Algorithms keyed by canonical name.
var Algorithms = map[string]Algorithm{
	"RSA": {Name: "RSA", Primitive: "pke", Status: model.Vulnerable, OID: "1.2.840.113549.1.1.1",
		Replacement: "ML-KEM-768 (FIPS 203) for encryption/key transport; ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures",
		Standards:   with("FIPS-203", "FIPS-204"), Confidentiality: true, Note: "Broken by Shor's algorithm at any key size."},
	"RSA-SIGNATURE": {Name: "RSA", Primitive: "signature", Status: model.Vulnerable, OID: "1.2.840.113549.1.1.11",
		Replacement: "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware", Standards: with("FIPS-204", "FIPS-205"),
		Note: "Signature forgery once a CRQC exists; not retroactive, but certificate/firmware lifetimes must end before then."},
	"ECDSA": {Name: "ECDSA", Primitive: "signature", Status: model.Vulnerable, OID: "1.2.840.10045.2.1",
		Replacement: "ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0", Standards: with("FIPS-204", "FIPS-205"), Note: "Broken by Shor's algorithm (ECDLP)."},
	"EdDSA": {Name: "EdDSA", Primitive: "signature", Status: model.Vulnerable, OID: "1.3.101.112",
		Replacement: "ML-DSA-65 (FIPS 204)", Standards: with("FIPS-204"), Note: "Ed25519/Ed448 are elliptic-curve: broken by Shor's algorithm."},
	"DSA": {Name: "DSA", Primitive: "signature", Status: model.Vulnerable, OID: "1.2.840.10040.4.1",
		Replacement: "ML-DSA-65 (FIPS 204)", Standards: with("FIPS-204", "SP-800-131A"), Note: "Already removed from FIPS 186-5 for signing; broken by Shor."},
	"ECDH": {Name: "ECDH", Primitive: "key-agree", Status: model.Vulnerable, OID: "1.3.132.1.12",
		Replacement: "Hybrid X25519MLKEM768 now, ML-KEM-768/1024 (FIPS 203)", Standards: with("FIPS-203"), Confidentiality: true,
		Note: "Harvest-now-decrypt-later: recorded traffic can be decrypted once a CRQC exists."},
	"X25519": {Name: "X25519", Primitive: "key-agree", Status: model.Vulnerable, OID: "1.3.101.110",
		Replacement: "Hybrid X25519MLKEM768 (keeps X25519, adds ML-KEM-768)", Standards: with("FIPS-203"), Confidentiality: true,
		Note: "Modern and classically strong, still broken by Shor. Pair it with ML-KEM."},
	"DH": {Name: "DH", Primitive: "key-agree", Status: model.Vulnerable, OID: "1.2.840.113549.1.3.1",
		Replacement: "ML-KEM-768 (FIPS 203), hybrid during transition", Standards: with("FIPS-203"), Confidentiality: true,
		Note: "Finite-field DH: broken by Shor's algorithm."},
	"ECC": {Name: "ECC", Primitive: "other", Status: model.Vulnerable, OID: "1.2.840.10045.2.1",
		Replacement: "ML-KEM (FIPS 203) / ML-DSA (FIPS 204) depending on use", Standards: with("FIPS-203", "FIPS-204"),
		Note: "Elliptic-curve key material; usage (signing vs key agreement) not determinable statically."},
	// Symmetric / hash.
	"AES-128": {Name: "AES-128", Primitive: "block-cipher", Status: model.Weakened, NISTQuantumLevel: 1, OID: "2.16.840.1.101.3.4.1",
		Replacement: "AES-256 (required by CNSA 2.0; NIST still accepts AES-128)", Standards: []string{"CNSA-2.0", "IR-8547"},
		Note: "Grover halves effective strength; NIST IR 8547 keeps AES-128 acceptable, CNSA 2.0 requires AES-256."},
	"AES-192":           {Name: "AES-192", Primitive: "block-cipher", Status: model.Resistant, NISTQuantumLevel: 3, OID: "2.16.840.1.101.3.4.1", Replacement: "AES-256 for CNSA 2.0", Standards: []string{"CNSA-2.0"}},
	"AES-256":           {Name: "AES-256", Primitive: "block-cipher", Status: model.Resistant, NISTQuantumLevel: 5, OID: "2.16.840.1.101.3.4.1"},
	"AES":               {Name: "AES", Primitive: "block-cipher", Status: model.Unknown, Replacement: "Confirm 256-bit keys (CNSA 2.0)", Standards: []string{"CNSA-2.0"}, Note: "Key size not determinable statically."},
	"ChaCha20-Poly1305": {Name: "ChaCha20-Poly1305", Primitive: "ae", Status: model.Resistant, NISTQuantumLevel: 5},
	"3DES": {Name: "3DES", Primitive: "block-cipher", Status: model.ClassicallyBroken, OID: "1.2.840.113549.3.7",
		Replacement: "AES-256-GCM", Standards: []string{"SP-800-131A"}, Note: "Disallowed for encryption by NIST after 2023 (64-bit block, Sweet32)."},
	"DES":      {Name: "DES", Primitive: "block-cipher", Status: model.ClassicallyBroken, OID: "1.3.14.3.2.7", Replacement: "AES-256-GCM", Standards: []string{"SP-800-131A"}, Note: "56-bit key; brute-forceable today."},
	"RC4":      {Name: "RC4", Primitive: "stream-cipher", Status: model.ClassicallyBroken, Replacement: "AES-256-GCM or ChaCha20-Poly1305", Standards: []string{"SP-800-131A"}, Note: "Prohibited in TLS (RFC 7465)."},
	"Blowfish": {Name: "Blowfish", Primitive: "block-cipher", Status: model.ClassicallyBroken, Replacement: "AES-256-GCM", Note: "64-bit block size."},
	"MD5":      {Name: "MD5", Primitive: "hash", Status: model.ClassicallyBroken, OID: "1.2.840.113549.2.5", Replacement: "SHA-384/SHA-512 (CNSA 2.0) or SHA3-256", Standards: []string{"SP-800-131A"}, Note: "Collision attacks are practical."},
	"SHA-1":    {Name: "SHA-1", Primitive: "hash", Status: model.ClassicallyBroken, OID: "1.3.14.3.2.26", Replacement: "SHA-384/SHA-512 (CNSA 2.0) or SHA-256", Standards: []string{"SP-800-131A"}, Note: "Chosen-prefix collisions demonstrated (SHAttered, 2017/2020); disallowed for signatures."},
	"SHA-224":  {Name: "SHA-224", Primitive: "hash", Status: model.Weakened, Replacement: "SHA-384", Standards: []string{"CNSA-2.0"}},
	"SHA-256":  {Name: "SHA-256", Primitive: "hash", Status: model.Resistant, NISTQuantumLevel: 2, OID: "2.16.840.1.101.3.4.2.1", Replacement: "SHA-384 for CNSA 2.0"},
	"SHA-384":  {Name: "SHA-384", Primitive: "hash", Status: model.Resistant, NISTQuantumLevel: 4, OID: "2.16.840.1.101.3.4.2.2"},
	"SHA-512":  {Name: "SHA-512", Primitive: "hash", Status: model.Resistant, NISTQuantumLevel: 5, OID: "2.16.840.1.101.3.4.2.3"},
	// Post-quantum.
	"ML-KEM":             {Name: "ML-KEM", Primitive: "kem", Status: model.Resistant, NISTQuantumLevel: 3, OID: "2.16.840.1.101.3.4.4.2", Standards: []string{"FIPS-203"}},
	"ML-DSA":             {Name: "ML-DSA", Primitive: "signature", Status: model.Resistant, NISTQuantumLevel: 3, OID: "2.16.840.1.101.3.4.3.18", Standards: []string{"FIPS-204"}},
	"SLH-DSA":            {Name: "SLH-DSA", Primitive: "signature", Status: model.Resistant, NISTQuantumLevel: 1, Standards: []string{"FIPS-205"}},
	"X25519MLKEM768":     {Name: "X25519MLKEM768", Primitive: "kem", Status: model.Hybrid, NISTQuantumLevel: 3, Standards: []string{"FIPS-203"}, Note: "Hybrid: secure if either X25519 or ML-KEM-768 holds."},
	"SecP256r1MLKEM768":  {Name: "SecP256r1MLKEM768", Primitive: "kem", Status: model.Hybrid, NISTQuantumLevel: 3, Standards: []string{"FIPS-203"}},
	"SecP384r1MLKEM1024": {Name: "SecP384r1MLKEM1024", Primitive: "kem", Status: model.Hybrid, NISTQuantumLevel: 5, Standards: []string{"FIPS-203", "CNSA-2.0"}},
	"sntrup761x25519":    {Name: "sntrup761x25519", Primitive: "kem", Status: model.Hybrid, NISTQuantumLevel: 1, Note: "Hybrid Streamlined NTRU Prime + X25519 (not a NIST standard; OpenSSH default 9.0-9.9)."},
	"mlkem768x25519":     {Name: "mlkem768x25519", Primitive: "kem", Status: model.Hybrid, NISTQuantumLevel: 3, Standards: []string{"FIPS-203"}, Note: "OpenSSH default since 10.0."},
	"CLASSICAL-SIGNATURE": {Name: "RSA/ECDSA/EdDSA", Primitive: "signature", Status: model.Vulnerable,
		Replacement: "ML-DSA-65 (FIPS 204)", Standards: with("FIPS-204"), Note: "Classical signature; key type chosen at runtime."},
	"Legacy-TLS": {Name: "TLS 1.0/1.1", Primitive: "other", Status: model.ClassicallyBroken, Replacement: "TLS 1.3 (required for federal systems by 2030-01-02 per OMB M-26-15) with X25519MLKEM768",
		Standards: []string{"OMB-M-26-15", "SP-800-131A"}, Note: "Deprecated by RFC 8996."},
	"Hardcoded-Private-Key": {Name: "Embedded private key", Primitive: "other", Status: model.Vulnerable, Replacement: "Move key to a KMS/HSM; regenerate with ML-DSA/ML-KEM where supported",
		Standards: with(), Confidentiality: true, Note: "Private key material committed to source."},
	"LIB-CLASSICAL": {Name: "Classical-only crypto library", Primitive: "other", Status: model.Vulnerable, Standards: with(),
		Replacement: "Plan a move to a library with FIPS 203/204 support", Note: "Library offers only quantum-vulnerable public-key algorithms."},
	"LIB-UPGRADE": {Name: "Crypto library below PQC-capable version", Primitive: "other", Status: model.Vulnerable, Standards: with("FIPS-203", "FIPS-204"),
		Note: "A newer release of this library supports ML-KEM/ML-DSA."},
	"LIB-PQC":    {Name: "PQC-capable crypto library", Primitive: "other", Status: model.Resistant, Standards: []string{"FIPS-203", "FIPS-204"}},
	"LIB-REVIEW": {Name: "Crypto library (PQC support unverified)", Primitive: "other", Status: model.Unknown, Standards: []string{"IR-8547"}},
	"Unknown":    {Name: "Unknown", Primitive: "unknown", Status: model.Unknown},
}

// Lookup returns the KB entry, falling back to Unknown.
func Lookup(name string) Algorithm {
	if a, ok := Algorithms[name]; ok {
		return a
	}
	return Algorithms["Unknown"]
}

// AESBySize maps a key length in bits to the AES KB key.
func AESBySize(bits int) string {
	switch bits {
	case 128:
		return "AES-128"
	case 192:
		return "AES-192"
	case 256:
		return "AES-256"
	}
	return "AES"
}

// ClassicalBits estimates classical security strength (SP 800-57 Part 1, Table 2).
func ClassicalBits(alg string, keySize int) int {
	switch alg {
	case "RSA", "RSA-SIGNATURE", "DH", "DSA":
		switch {
		case keySize >= 15360:
			return 256
		case keySize >= 7680:
			return 192
		case keySize >= 3072:
			return 128
		case keySize >= 2048:
			return 112
		case keySize >= 1024:
			return 80
		case keySize > 0:
			return 0
		}
	case "ECDSA", "ECDH", "ECC", "EdDSA", "X25519":
		if keySize > 0 {
			return keySize / 2
		}
	case "AES-128":
		return 128
	case "AES-192":
		return 192
	case "AES-256", "ChaCha20-Poly1305":
		return 256
	case "3DES":
		return 112
	}
	return 0
}

// SSHKexStatus classifies an SSH key-exchange algorithm name.
func SSHKexStatus(name string) (alg string) {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "mlkem768x25519"):
		return "mlkem768x25519"
	case strings.HasPrefix(n, "sntrup761x25519"):
		return "sntrup761x25519"
	case strings.Contains(n, "curve25519"):
		return "X25519"
	case strings.HasPrefix(n, "ecdh-sha2"):
		return "ECDH"
	case strings.HasPrefix(n, "diffie-hellman"):
		return "DH"
	}
	return ""
}

// SSHHostKeyAlg classifies an SSH public key algorithm name.
func SSHHostKeyAlg(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "rsa"):
		return "RSA-SIGNATURE"
	case strings.Contains(n, "ecdsa"):
		return "ECDSA"
	case strings.Contains(n, "ed25519"), strings.Contains(n, "ed448"):
		return "EdDSA"
	case strings.Contains(n, "dss"):
		return "DSA"
	case strings.Contains(n, "mldsa"), strings.Contains(n, "ml-dsa"):
		return "ML-DSA"
	}
	return ""
}
