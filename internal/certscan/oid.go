package certscan

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
)

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type spki struct {
	Algorithm algID
	PublicKey asn1.BitString
}

type pkcs8 struct {
	Version    int
	Algorithm  algID
	PrivateKey []byte
}

var oidAlgs = map[string]struct {
	alg   string
	size  int
	curve string
}{
	"1.2.840.113549.1.1.1":    {"RSA", 0, ""},
	"1.2.840.113549.1.1.10":   {"RSA-SIGNATURE", 0, ""}, // RSASSA-PSS
	"1.2.840.10045.2.1":       {"ECDSA", 0, ""},
	"1.2.840.10040.4.1":       {"DSA", 0, ""},
	"1.2.840.113549.1.3.1":    {"DH", 0, ""},
	"1.2.840.10046.2.1":       {"DH", 0, ""},
	"1.3.101.110":             {"X25519", 255, "X25519"},
	"1.3.101.111":             {"X25519", 448, "X448"},
	"1.3.101.112":             {"EdDSA", 255, "Ed25519"},
	"1.3.101.113":             {"EdDSA", 448, "Ed448"},
	"2.16.840.1.101.3.4.3.17": {"ML-DSA", 0, "ML-DSA-44"},
	"2.16.840.1.101.3.4.3.18": {"ML-DSA", 0, "ML-DSA-65"},
	"2.16.840.1.101.3.4.3.19": {"ML-DSA", 0, "ML-DSA-87"},
	"2.16.840.1.101.3.4.4.1":  {"ML-KEM", 0, "ML-KEM-512"},
	"2.16.840.1.101.3.4.4.2":  {"ML-KEM", 0, "ML-KEM-768"},
	"2.16.840.1.101.3.4.4.3":  {"ML-KEM", 0, "ML-KEM-1024"},
}

var curveOIDs = map[string]struct {
	name string
	bits int
}{
	"1.2.840.10045.3.1.7": {"P-256", 256}, "1.3.132.0.34": {"P-384", 384}, "1.3.132.0.35": {"P-521", 521},
	"1.3.132.0.10": {"secp256k1", 256}, "1.2.840.10045.3.1.1": {"P-192", 192}, "1.3.132.0.33": {"P-224", 224},
	"1.3.36.3.3.2.8.1.1.7": {"brainpoolP256r1", 256}, "1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384}, "1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", 512},
}

func fromAlgID(a algID, keyBits []byte) (string, int, string, bool) {
	oid := a.Algorithm.String()
	if len(oid) > 22 && oid[:22] == "2.16.840.1.101.3.4.3.2" { // SLH-DSA 2.16.840.1.101.3.4.3.20-31
		return "SLH-DSA", 0, "SLH-DSA", true
	}
	m, ok := oidAlgs[oid]
	if !ok {
		return "", 0, oid, false
	}
	alg, size, curve := m.alg, m.size, m.curve
	switch alg {
	case "RSA", "RSA-SIGNATURE":
		if keyBits != nil {
			if k, err := x509.ParsePKCS1PublicKey(keyBits); err == nil {
				size = k.N.BitLen()
			} else {
				var raw struct{ N, E *big.Int }
				if _, err := asn1.Unmarshal(keyBits, &raw); err == nil && raw.N != nil {
					size = raw.N.BitLen()
				}
			}
		}
	case "ECDSA":
		var c asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(a.Parameters.FullBytes, &c); err == nil {
			if cv, ok := curveOIDs[c.String()]; ok {
				curve, size = cv.name, cv.bits
			} else {
				curve = c.String()
			}
		}
	}
	return alg, size, curve, true
}

// spkiAlg identifies the algorithm of a DER SubjectPublicKeyInfo by OID.
func spkiAlg(der []byte) (string, int, string, bool) {
	var s spki
	if _, err := asn1.Unmarshal(der, &s); err != nil {
		return "", 0, "", false
	}
	return fromAlgID(s.Algorithm, s.PublicKey.RightAlign())
}

// pkcs8Alg identifies a PKCS#8 private key by OID without exposing key material.
func pkcs8Alg(der []byte) (string, int, string, bool) {
	var p pkcs8
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return "", 0, "", false
	}
	alg, size, curve, ok := fromAlgID(p.Algorithm, nil)
	if ok && (alg == "RSA" || alg == "RSA-SIGNATURE") {
		var k struct {
			Version int
			N       *big.Int
		}
		if _, err := asn1.Unmarshal(p.PrivateKey, &k); err == nil && k.N != nil {
			size = k.N.BitLen()
		}
	}
	return alg, size, curve, ok
}
