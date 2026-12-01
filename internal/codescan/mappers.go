package codescan

import "strings"

// jcaSignature maps a JCA Signature.getInstance name to KB algorithms.
func jcaSignature(n string) []string {
	u := strings.ToUpper(n)
	var out []string
	switch {
	case strings.Contains(u, "SLH-DSA"):
		out = append(out, "SLH-DSA")
	case strings.Contains(u, "ML-DSA") || strings.Contains(u, "DILITHIUM"):
		out = append(out, "ML-DSA")
	case strings.Contains(u, "ECDSA"):
		out = append(out, "ECDSA")
	case strings.Contains(u, "ED25519") || strings.Contains(u, "ED448") || strings.Contains(u, "EDDSA"):
		out = append(out, "EdDSA")
	case strings.Contains(u, "RSA"):
		out = append(out, "RSA-SIGNATURE")
	case strings.Contains(u, "DSA"):
		out = append(out, "DSA")
	}
	out = append(out, hashIn(u)...)
	return out
}

func hashIn(u string) []string {
	u = strings.ToUpper(u)
	switch {
	case strings.Contains(u, "MD5"):
		return []string{"MD5"}
	case strings.Contains(u, "SHA1") || strings.Contains(u, "SHA-1") || u == "SHA":
		return []string{"SHA-1"}
	}
	return nil
}

// keyAlgName maps generic key-type names (JCA, Node, OpenSSL, WebCrypto) to KB names.
func keyAlgName(n string) []string {
	u := strings.ToUpper(strings.TrimSpace(n))
	switch {
	case strings.HasPrefix(u, "ML-KEM") || strings.HasPrefix(u, "MLKEM") || strings.HasPrefix(u, "KYBER"):
		return []string{"ML-KEM"}
	case strings.HasPrefix(u, "ML-DSA") || strings.HasPrefix(u, "MLDSA") || strings.HasPrefix(u, "DILITHIUM"):
		return []string{"ML-DSA"}
	case strings.HasPrefix(u, "SLH-DSA") || strings.HasPrefix(u, "SPHINCS"):
		return []string{"SLH-DSA"}
	case u == "RSA" || u == "RSA-PSS" || u == "RSASSA-PKCS1-V1_5" || u == "RSA-OAEP" || u == "RSASSA-PSS":
		if strings.Contains(u, "OAEP") || u == "RSA" {
			return []string{"RSA"}
		}
		return []string{"RSA-SIGNATURE"}
	case u == "EC" || u == "ECDSA":
		if u == "ECDSA" {
			return []string{"ECDSA"}
		}
		return []string{"ECC"}
	case u == "ECDH":
		return []string{"ECDH"}
	case u == "ED25519" || u == "ED448" || u == "EDDSA":
		return []string{"EdDSA"}
	case u == "X25519" || u == "X448" || u == "XDH":
		return []string{"X25519"}
	case u == "DSA":
		return []string{"DSA"}
	case u == "DH" || u == "DIFFIEHELLMAN" || u == "DHX":
		return []string{"DH"}
	case strings.HasPrefix(u, "AES"):
		return []string{"AES"}
	}
	return nil
}

// cipherName maps cipher transformation strings (JCA, OpenSSL/Node) to KB names.
func cipherName(n string) []string {
	u := strings.ToUpper(n)
	switch {
	case strings.HasPrefix(u, "RSA"):
		return []string{"RSA"}
	case strings.Contains(u, "DESEDE") || strings.Contains(u, "TRIPLEDES") || strings.Contains(u, "DES-EDE") || strings.Contains(u, "3DES"):
		return []string{"3DES"}
	case strings.HasPrefix(u, "DES"):
		return []string{"DES"}
	case strings.HasPrefix(u, "RC4") || strings.HasPrefix(u, "ARCFOUR"):
		return []string{"RC4"}
	case strings.HasPrefix(u, "BLOWFISH") || strings.HasPrefix(u, "BF-") || u == "BF":
		return []string{"Blowfish"}
	case strings.HasPrefix(u, "CHACHA20"):
		return []string{"ChaCha20-Poly1305"}
	case strings.HasPrefix(u, "AES"):
		for _, sz := range []string{"128", "192", "256"} {
			if strings.Contains(u, sz) {
				return []string{"AES-" + sz}
			}
		}
		return []string{"AES"}
	}
	return nil
}

// jwtAlg maps JOSE alg identifiers.
func jwtAlg(n string) []string {
	u := strings.ToUpper(n)
	switch {
	case strings.HasPrefix(u, "RS") || strings.HasPrefix(u, "PS"):
		return []string{"RSA-SIGNATURE"}
	case strings.HasPrefix(u, "ES"):
		return []string{"ECDSA"}
	case u == "EDDSA" || u == "ED25519":
		return []string{"EdDSA"}
	case strings.HasPrefix(u, "ML-DSA"):
		return []string{"ML-DSA"}
	}
	return nil
}

// tlsGroups classifies a TLS groups list string ("X25519MLKEM768:X25519").
func tlsGroups(n string) []string {
	u := strings.ToUpper(n)
	if strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER") {
		return []string{"X25519MLKEM768"}
	}
	return []string{"ECDH"}
}

func curveBits(c string) int {
	u := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(c, "-", ""), "_", ""))
	switch {
	case strings.Contains(u, "521"):
		return 521
	case strings.Contains(u, "384"):
		return 384
	case strings.Contains(u, "256"):
		return 256
	case strings.Contains(u, "224"):
		return 224
	case strings.Contains(u, "25519"):
		return 255
	case strings.Contains(u, "448"):
		return 448
	case strings.Contains(u, "512"):
		return 512
	}
	return 0
}

// NormalizeCurve maps vendor curve spellings to canonical names.
func NormalizeCurve(c string) string {
	u := strings.ToUpper(strings.NewReplacer("-", "", "_", "").Replace(c))
	switch {
	case strings.Contains(u, "25519") && strings.HasPrefix(u, "ED"):
		return "Ed25519"
	case strings.Contains(u, "25519"):
		return "X25519"
	case strings.Contains(u, "448") && strings.HasPrefix(u, "ED"):
		return "Ed448"
	case strings.Contains(u, "448"):
		return "X448"
	case strings.Contains(u, "256K1"):
		return "secp256k1"
	case strings.Contains(u, "BRAINPOOL"):
		return c
	case strings.Contains(u, "521"):
		return "P-521"
	case strings.Contains(u, "384"):
		return "P-384"
	case strings.Contains(u, "256"):
		return "P-256"
	case strings.Contains(u, "224"):
		return "P-224"
	}
	return c
}
