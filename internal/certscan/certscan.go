// Package certscan inventories certificates and key material: PEM, DER,
// PKCS#12, JKS (public portions), SSH public keys, authorized_keys and known_hosts.
// Private key material is parsed only to learn its algorithm and size; it is never output.
package certscan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"golang.org/x/crypto/ssh"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

var certExt = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".p12": true, ".pfx": true, ".jks": true, ".keystore": true, ".csr": true, ".p7b": false}

var sshNames = map[string]bool{"known_hosts": true, "authorized_keys": true, "authorized_keys2": true, "ssh_known_hosts": true}

// Options for the cert/key scanner.
type Options struct {
	KeystorePasswords []string // tried for PKCS#12/JKS integrity (public certs are read regardless for JKS)
	Now               time.Time
	Exclude           func(rel string) bool
}

// IsCandidate reports whether a file should be inspected.
func IsCandidate(name string) bool {
	b := strings.ToLower(filepath.Base(name))
	if sshNames[b] || (strings.HasPrefix(b, "id_") && !strings.Contains(b, ".")) || strings.HasPrefix(b, "ssh_host_") {
		return true
	}
	return certExt[strings.ToLower(filepath.Ext(b))]
}

// ScanDir walks root looking for certificate and key files.
func ScanDir(root string, skip map[string]bool, opt Options) ([]model.Finding, int, error) {
	var out []model.Finding
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if p != root && (skip[d.Name()] || (opt.Exclude != nil && opt.Exclude(rel))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !IsCandidate(p) || (opt.Exclude != nil && opt.Exclude(rel)) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 4<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		n++
		out = append(out, ScanBytes(filepath.ToSlash(rel), data, opt)...)
		return nil
	})
	return out, n, err
}

// ScanBytes inspects one file.
func ScanBytes(path string, data []byte, opt Options) []model.Finding {
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	b := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(b)
	switch {
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0xFEEDFEED:
		return scanJKS(path, data, opt)
	case ext == ".p12" || ext == ".pfx":
		return scanP12(path, data, opt)
	case b == "known_hosts" || b == "ssh_known_hosts":
		return scanKnownHosts(path, data)
	case b == "authorized_keys" || b == "authorized_keys2" || (ext == ".pub" && !bytes.Contains(data, []byte("-----BEGIN"))):
		return scanAuthorizedKeys(path, data)
	}
	if bytes.Contains(data, []byte("-----BEGIN")) {
		return scanPEM(path, data, opt)
	}
	// DER
	if c, err := x509.ParseCertificate(data); err == nil {
		return CertFindings(path, 0, c, opt, "DER")
	}
	if k, err := x509.ParsePKIXPublicKey(data); err == nil {
		return []model.Finding{keyFinding(path, 0, k, "public-key", "DER public key")}
	}
	if k, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return []model.Finding{keyFinding(path, 0, k, "private-key", "DER private key")}
	}
	return nil
}

func lineOf(data []byte, off int) int { return bytes.Count(data[:off], []byte("\n")) + 1 }

func scanPEM(path string, data []byte, opt Options) []model.Finding {
	var out []model.Finding
	rest := data
	for {
		idx := bytes.Index(rest, []byte("-----BEGIN"))
		if idx < 0 {
			break
		}
		off := len(data) - len(rest) + idx
		blk, r := pem.Decode(rest[idx:])
		if blk == nil {
			rest = rest[idx+10:]
			continue
		}
		rest = r
		line := lineOf(data, off)
		switch blk.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				out = append(out, CertFindings(path, line, c, opt, "PEM")...)
			} else {
				out = append(out, unknownFinding(path, line, "Unparseable certificate (possibly a post-quantum or non-standard algorithm): "+err.Error()))
			}
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			if c, err := x509.ParseCertificateRequest(blk.Bytes); err == nil {
				f := keyFinding(path, line, c.PublicKey, "public-key", "Certificate signing request")
				f.Details["subject"] = c.Subject.String()
				f.Details["signatureAlgorithm"] = c.SignatureAlgorithm.String()
				f.ComputeFingerprint()
				out = append(out, f)
			}
		case "PUBLIC KEY":
			if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
				out = append(out, keyFinding(path, line, k, "public-key", "Public key"))
			} else if an, size, curve, ok := spkiAlg(blk.Bytes); ok {
				out = append(out, algFinding(path, line, an, size, curve, "public-key", "Public key"))
			} else {
				out = append(out, unknownFinding(path, line, "Unparseable public key: "+err.Error()))
			}
		case "RSA PUBLIC KEY":
			if k, err := x509.ParsePKCS1PublicKey(blk.Bytes); err == nil {
				out = append(out, keyFinding(path, line, k, "public-key", "RSA public key (PKCS#1)"))
			}
		case "PRIVATE KEY":
			if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
				out = append(out, keyFinding(path, line, k, "private-key", "Private key (PKCS#8)"))
			} else if an, size, curve, ok := pkcs8Alg(blk.Bytes); ok {
				out = append(out, algFinding(path, line, an, size, curve, "private-key", "Private key (PKCS#8)"))
			} else {
				out = append(out, unknownFinding(path, line, "Private key with unrecognized algorithm"))
			}
		case "RSA PRIVATE KEY":
			if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
				out = append(out, keyFinding(path, line, k, "private-key", "RSA private key (PKCS#1)"))
			} else {
				f := algFinding(path, line, "RSA", 0, "", "private-key", "RSA private key (encrypted/legacy)")
				out = append(out, f)
			}
		case "EC PRIVATE KEY":
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				out = append(out, keyFinding(path, line, k, "private-key", "EC private key (SEC1)"))
			}
		case "DSA PRIVATE KEY":
			out = append(out, algFinding(path, line, "DSA", 0, "", "private-key", "DSA private key"))
		case "ENCRYPTED PRIVATE KEY":
			out = append(out, unknownFinding(path, line, "Encrypted PKCS#8 private key (algorithm hidden by encryption)"))
		case "OPENSSH PRIVATE KEY":
			pemBytes := pem.EncodeToMemory(blk)
			k, err := ssh.ParseRawPrivateKey(pemBytes)
			var pm *ssh.PassphraseMissingError
			switch {
			case err == nil:
				out = append(out, keyFinding(path, line, k, "private-key", "OpenSSH private key"))
			case errors.As(err, &pm) && pm.PublicKey != nil:
				f := SSHKeyFinding(path, line, pm.PublicKey, "OpenSSH private key (passphrase-protected)")
				f.Details["material"] = "private-key"
				out = append(out, f)
			default:
				out = append(out, unknownFinding(path, line, "OpenSSH private key (unparsed)"))
			}
		}
	}
	return out
}

// pubKeyAlg returns KB algorithm, key size, curve for a Go public or private key.
func pubKeyAlg(k any) (string, int, string) {
	if t := fmt.Sprintf("%T", k); strings.Contains(t, "mldsa") {
		return "ML-DSA", 0, ""
	} else if strings.Contains(t, "mlkem") {
		return "ML-KEM", 0, ""
	}
	switch v := k.(type) {
	case *rsa.PublicKey:
		return "RSA", v.N.BitLen(), ""
	case *rsa.PrivateKey:
		return "RSA", v.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "ECDSA", v.Curve.Params().BitSize, v.Curve.Params().Name
	case *ecdsa.PrivateKey:
		return "ECDSA", v.Curve.Params().BitSize, v.Curve.Params().Name
	case ed25519.PublicKey, ed25519.PrivateKey, *ed25519.PrivateKey:
		return "EdDSA", 255, "Ed25519"
	case interface{ Bytes() []byte }: // *ecdh.PublicKey / PrivateKey (X25519)
		return "X25519", 255, "X25519"
	}
	t := fmt.Sprintf("%T", k)
	switch {
	case strings.Contains(t, "dsa.Public"), strings.Contains(t, "dsa.Private"):
		if strings.Contains(t, "mldsa") {
			return "ML-DSA", 0, ""
		}
		return "DSA", 0, ""
	case strings.Contains(t, "mlkem"):
		return "ML-KEM", 0, ""
	}
	return "Unknown", 0, t
}

func algFinding(path string, line int, an string, size int, curve, material, title string) model.Finding {
	a := kb.Lookup(an)
	cat := model.CatKey
	f := model.Finding{
		RuleID: "KEY-" + strings.ToUpper(strings.ReplaceAll(an, "-", "")), Category: cat, Title: title, Algorithm: an, Primitive: a.Primitive,
		KeySize: size, Curve: curve, Confidence: "high", QuantumStatus: a.Status, Replacement: a.Replacement, Standards: a.Standards,
		Location: model.Location{File: path, Line: line}, Details: map[string]string{"material": material},
	}
	if material == "private-key" {
		f.Details["exposure"] = "Private key material is present in the scanned tree"
	}
	f.Snippet = title
	f.ComputeFingerprint()
	return f
}

func keyFinding(path string, line int, k any, material, title string) model.Finding {
	an, size, curve := pubKeyAlg(k)
	return algFinding(path, line, an, size, curve, material, title)
}

func unknownFinding(path string, line int, title string) model.Finding {
	f := algFinding(path, line, "Unknown", 0, "", "unknown", title)
	f.Confidence = "low"
	f.RuleID = "KEY-UNKNOWN"
	f.ComputeFingerprint()
	return f
}

func sigAlgKB(s x509.SignatureAlgorithm) []string {
	n := s.String()
	var out []string
	switch {
	case strings.Contains(n, "ECDSA"):
		out = append(out, "ECDSA")
	case strings.Contains(n, "RSA"):
		out = append(out, "RSA-SIGNATURE")
	case strings.Contains(n, "Ed25519"):
		out = append(out, "EdDSA")
	case strings.Contains(n, "DSA"):
		out = append(out, "DSA")
	}
	if strings.HasPrefix(n, "SHA1") || strings.HasPrefix(n, "MD5") || strings.HasPrefix(n, "MD2") {
		out = append(out, map[bool]string{true: "SHA-1", false: "MD5"}[strings.HasPrefix(n, "SHA1")])
	}
	return out
}

// CertFindings inventories one parsed certificate.
func CertFindings(path string, line int, c *x509.Certificate, opt Options, format string) []model.Finding {
	an, size, curve := pubKeyAlg(c.PublicKey)
	if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm || c.PublicKey == nil {
		an = "Unknown"
		if a2, s2, c2, ok := spkiAlg(c.RawSubjectPublicKeyInfo); ok {
			an, size, curve = a2, s2, c2
		}
	}
	if an == "RSA" { // a certificate key authenticates (signs); TLS 1.2 RSA key transport is flagged by the network scanner
		an = "RSA-SIGNATURE"
	}
	a := kb.Lookup(an)
	fp := sha256.Sum256(c.Raw)
	f := model.Finding{
		RuleID: "CERT-" + strings.ToUpper(strings.ReplaceAll(an, "-", "")), Category: model.CatCert,
		Title: "X.509 certificate: " + c.Subject.CommonName, Algorithm: an, Primitive: "signature", KeySize: size, Curve: curve,
		Confidence: "high", QuantumStatus: a.Status, Replacement: a.Replacement,
		Standards: a.Standards, Location: model.Location{File: path, Line: line},
		Expires: c.NotAfter.UTC().Format(time.RFC3339),
		Details: map[string]string{
			"subject": c.Subject.String(), "issuer": c.Issuer.String(), "serial": c.SerialNumber.String(),
			"notBefore": c.NotBefore.UTC().Format(time.RFC3339), "notAfter": c.NotAfter.UTC().Format(time.RFC3339),
			"signatureAlgorithm": c.SignatureAlgorithm.String(), "publicKeyAlgorithm": c.PublicKeyAlgorithm.String(),
			"isCA": fmt.Sprint(c.IsCA), "sha256": hex.EncodeToString(fp[:]), "format": format,
		},
	}
	if c.Subject.CommonName == "" {
		f.Title = "X.509 certificate: " + c.Subject.String()
	}
	if opt.Now.After(c.NotAfter) {
		f.Details["expired"] = "true"
	}
	f.Snippet = f.Title
	f.ComputeFingerprint()
	out := []model.Finding{f}
	for _, s := range sigAlgKB(c.SignatureAlgorithm) {
		if s == "SHA-1" || s == "MD5" {
			h := kb.Lookup(s)
			g := f
			g.Details = map[string]string{"subject": c.Subject.String(), "signatureAlgorithm": c.SignatureAlgorithm.String()}
			g.RuleID, g.Algorithm, g.Primitive, g.QuantumStatus, g.Replacement, g.Standards = "CERT-WEAK-SIGHASH", s, "hash", h.Status, h.Replacement, h.Standards
			g.Title = "Certificate signed with " + c.SignatureAlgorithm.String()
			g.KeySize, g.Curve = 0, ""
			g.ComputeFingerprint()
			out = append(out, g)
		}
	}
	return out
}

// SSHKeyFinding inventories one SSH public key.
func SSHKeyFinding(path string, line int, k ssh.PublicKey, title string) model.Finding {
	var an string
	var size int
	var curve string
	if ck, ok := k.(ssh.CryptoPublicKey); ok {
		an, size, curve = pubKeyAlg(ck.CryptoPublicKey())
	}
	if an == "" || an == "Unknown" {
		an = kb.SSHHostKeyAlg(k.Type())
		if an == "" {
			an = "Unknown"
		}
	}
	if an == "RSA" {
		an = "RSA-SIGNATURE"
	}
	f := algFinding(path, line, an, size, curve, "public-key", title)
	f.RuleID = "SSH-KEY-" + strings.ToUpper(strings.ReplaceAll(an, "-", ""))
	f.Details["sshKeyType"] = k.Type()
	f.Details["sha256"] = ssh.FingerprintSHA256(k)
	f.Snippet = title + " " + k.Type() + " " + ssh.FingerprintSHA256(k)
	f.ComputeFingerprint()
	return f
}

func scanAuthorizedKeys(path string, data []byte) []model.Finding {
	var out []model.Finding
	for i, l := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(t))
		if err != nil {
			continue
		}
		f := SSHKeyFinding(path, i+1, k, "SSH public key")
		if comment != "" {
			f.Details["comment"] = comment
		}
		out = append(out, f)
	}
	return out
}

func scanKnownHosts(path string, data []byte) []model.Finding {
	var out []model.Finding
	for i, l := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		_, hosts, k, _, _, err := ssh.ParseKnownHosts([]byte(t))
		if err != nil {
			continue
		}
		f := SSHKeyFinding(path, i+1, k, "known_hosts entry")
		f.Details["hosts"] = strings.Join(hosts, ",")
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}

func scanP12(path string, data []byte, opt Options) []model.Finding {
	pws := append([]string{"", "changeit", "password"}, opt.KeystorePasswords...)
	for _, pw := range pws {
		key, cert, cas, err := pkcs12.DecodeChain(data, pw)
		if err != nil {
			if _, certs, err2 := decodeTrust(data, pw); err2 == nil {
				var out []model.Finding
				for _, c := range certs {
					out = append(out, CertFindings(path, 0, c, opt, "PKCS#12")...)
				}
				return out
			}
			continue
		}
		var out []model.Finding
		if key != nil {
			out = append(out, keyFinding(path, 0, key, "private-key", "PKCS#12 private key"))
		}
		for _, c := range append([]*x509.Certificate{cert}, cas...) {
			if c != nil {
				out = append(out, CertFindings(path, 0, c, opt, "PKCS#12")...)
			}
		}
		return out
	}
	f := unknownFinding(path, 0, "PKCS#12 keystore is password-protected (pass --keystore-password to inventory it)")
	f.Category = model.CatCert
	return []model.Finding{f}
}

func decodeTrust(data []byte, pw string) (any, []*x509.Certificate, error) {
	c, err := pkcs12.DecodeTrustStore(data, pw)
	return nil, c, err
}

// scanJKS reads the public certificates of a JKS keystore (format v1/v2).
// Private-key entries are encrypted; only their certificate chains are read.
func scanJKS(path string, data []byte, opt Options) []model.Finding {
	r := &reader{b: data}
	r.u32() // magic
	ver := r.u32()
	n := int(r.u32())
	var out []model.Finding
	for i := 0; i < n && r.err == nil; i++ {
		tag := r.u32()
		alias := r.utf()
		r.u64()
		switch tag {
		case 1:
			kl := int(r.u32())
			r.skip(kl)
			chain := int(r.u32())
			for j := 0; j < chain && r.err == nil; j++ {
				if ver == 2 {
					r.utf()
				}
				der := r.bytes(int(r.u32()))
				if c, err := x509.ParseCertificate(der); err == nil {
					for _, f := range CertFindings(path, 0, c, opt, "JKS") {
						f.Details["alias"] = alias
						f.Details["entry"] = "private-key-entry"
						out = append(out, f)
					}
				}
			}
		case 2:
			if ver == 2 {
				r.utf()
			}
			der := r.bytes(int(r.u32()))
			if c, err := x509.ParseCertificate(der); err == nil {
				for _, f := range CertFindings(path, 0, c, opt, "JKS") {
					f.Details["alias"] = alias
					f.Details["entry"] = "trusted-cert"
					out = append(out, f)
				}
			}
		default:
			r.err = fmt.Errorf("unsupported JKS entry tag %d", tag)
		}
	}
	return out
}

type reader struct {
	b   []byte
	p   int
	err error
}

func (r *reader) need(n int) bool {
	if r.err != nil || n < 0 || r.p+n > len(r.b) {
		if r.err == nil {
			r.err = errors.New("truncated")
		}
		return false
	}
	return true
}
func (r *reader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.p:])
	r.p += 4
	return v
}
func (r *reader) u64() uint64 {
	if !r.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(r.b[r.p:])
	r.p += 8
	return v
}
func (r *reader) skip(n int) {
	if r.need(n) {
		r.p += n
	}
}
func (r *reader) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	v := r.b[r.p : r.p+n]
	r.p += n
	return v
}
func (r *reader) utf() string {
	if !r.need(2) {
		return ""
	}
	n := int(binary.BigEndian.Uint16(r.b[r.p:]))
	r.p += 2
	return string(r.bytes(n))
}
