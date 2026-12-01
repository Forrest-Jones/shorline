package certscan

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func mkCert(t *testing.T, key crypto.Signer, cn string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPEMCertificates(t *testing.T) {
	rk := rsaKey(t, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	var buf bytes.Buffer
	for _, c := range []*x509.Certificate{
		mkCert(t, rk, "rsa.example", time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC)),
		mkCert(t, ek, "ec.example", time.Now().Add(24*time.Hour)),
		mkCert(t, edk, "ed.example", time.Now().Add(24*time.Hour)),
	} {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	fs := ScanBytes("chain.pem", buf.Bytes(), Options{})
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3", len(fs))
	}
	exp := []struct {
		alg  string
		size int
		line int
	}{{"RSA-SIGNATURE", 2048, 1}, {"ECDSA", 384, 0}, {"EdDSA", 255, 0}}
	for i, e := range exp {
		if fs[i].Algorithm != e.alg || fs[i].KeySize != e.size {
			t.Errorf("cert %d: %s/%d want %s/%d", i, fs[i].Algorithm, fs[i].KeySize, e.alg, e.size)
		}
		if fs[i].Details["sha256"] == "" || fs[i].Expires == "" {
			t.Errorf("cert %d missing details", i)
		}
	}
	if fs[0].Location.Line != 1 || fs[1].Location.Line <= 1 {
		t.Errorf("line numbers: %d %d", fs[0].Location.Line, fs[1].Location.Line)
	}
	if !strings.Contains(fs[1].Details["subject"], "ec.example") {
		t.Errorf("subject %q", fs[1].Details["subject"])
	}
}

func TestDERAndKeys(t *testing.T) {
	rk := rsaKey(t, 1024)
	c := mkCert(t, rk, "der.example", time.Now().Add(time.Hour))
	fs := ScanBytes("x.der", c.Raw, Options{})
	if len(fs) != 1 || fs[0].Algorithm != "RSA-SIGNATURE" || fs[0].KeySize != 1024 {
		t.Fatalf("DER: %+v", fs)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	fs = ScanBytes("k.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), Options{})
	if len(fs) != 1 || fs[0].Details["material"] != "public-key" {
		t.Fatalf("public key: %+v", fs)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1, _ := x509.MarshalECPrivateKey(ek)
	pemPriv := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	fs = ScanBytes("server.key", pemPriv, Options{})
	if len(fs) != 1 || fs[0].Algorithm != "ECDSA" || fs[0].Details["material"] != "private-key" || fs[0].Curve != "P-256" {
		t.Fatalf("private key: %+v", fs)
	}
	// Private material must never appear in output.
	out, _ := json.Marshal(fs)
	if bytes.Contains(out, []byte("PRIVATE KEY-----")) || bytes.Contains(out, sec1[:16]) {
		t.Fatal("private key material leaked into finding")
	}
	fs = ScanBytes("enc.pem", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"), Options{})
	if len(fs) != 1 || fs[0].Algorithm != "Unknown" {
		t.Fatalf("encrypted key: %+v", fs)
	}
}

func TestExpiredFlag(t *testing.T) {
	rk := rsaKey(t, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &rk.PublicKey, rk)
	fs := ScanBytes("old.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Options{})
	if len(fs) != 1 || fs[0].Details["expired"] != "true" {
		t.Fatalf("%+v", fs)
	}
}

func TestPKCS12(t *testing.T) {
	rk := rsaKey(t, 2048)
	c := mkCert(t, rk, "p12.example", time.Now().Add(time.Hour))
	data, err := pkcs12.Modern.Encode(rk, c, nil, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	fs := ScanBytes("store.p12", data, Options{})
	if len(fs) != 1 || fs[0].Algorithm != "Unknown" {
		t.Fatalf("without password: %+v", fs)
	}
	fs = ScanBytes("store.p12", data, Options{KeystorePasswords: []string{"s3cret"}})
	algs := map[string]bool{}
	for _, f := range fs {
		algs[string(f.Category)+":"+f.Algorithm] = true
	}
	if !algs["key:RSA"] || !algs["certificate:RSA-SIGNATURE"] {
		t.Fatalf("with password: %v", algs)
	}
}

func buildJKS(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	w32 := func(v uint32) { _ = binary.Write(&b, binary.BigEndian, v) }
	utf := func(s string) { _ = binary.Write(&b, binary.BigEndian, uint16(len(s))); b.WriteString(s) }
	w32(0xFEEDFEED)
	w32(2)
	w32(uint32(len(certs)))
	for i, c := range certs {
		w32(2)
		utf("alias" + string(rune('a'+i)))
		_ = binary.Write(&b, binary.BigEndian, uint64(time.Now().UnixMilli()))
		utf("X.509")
		w32(uint32(len(c.Raw)))
		b.Write(c.Raw)
	}
	b.Write(make([]byte, 20)) // integrity digest (not checked)
	return b.Bytes()
}

func TestJKS(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk := rsaKey(t, 2048)
	data := buildJKS(mkCert(t, ek, "jks-ec", time.Now().Add(time.Hour)), mkCert(t, rk, "jks-rsa", time.Now().Add(time.Hour)))
	fs := ScanBytes("truststore.jks", data, Options{})
	if len(fs) != 2 || fs[0].Algorithm != "ECDSA" || fs[1].Algorithm != "RSA-SIGNATURE" || fs[1].Details["alias"] != "aliasb" {
		t.Fatalf("%+v", fs)
	}
	// Truncated keystore must not panic.
	_ = ScanBytes("bad.jks", data[:40], Options{})
}

func TestSSHKeys(t *testing.T) {
	rk := rsaKey(t, 3072)
	rp, _ := ssh.NewPublicKey(&rk.PublicKey)
	edpub, edpriv, _ := ed25519.GenerateKey(rand.Reader)
	ep, _ := ssh.NewPublicKey(edpub)
	ak := string(ssh.MarshalAuthorizedKey(rp)) + "# comment\n" + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ep))) + " user@host\n"
	fs := ScanBytes("authorized_keys", []byte(ak), Options{})
	if len(fs) != 2 || fs[0].Algorithm != "RSA-SIGNATURE" || fs[0].KeySize != 3072 || fs[1].Algorithm != "EdDSA" || fs[1].Location.Line != 3 {
		t.Fatalf("authorized_keys: %+v", fs)
	}
	kh := "github.com " + string(ssh.MarshalAuthorizedKey(ep))
	fs = ScanBytes("known_hosts", []byte(kh), Options{})
	if len(fs) != 1 || fs[0].Details["hosts"] != "github.com" {
		t.Fatalf("known_hosts: %+v", fs)
	}
	blk, err := ssh.MarshalPrivateKey(edpriv, "")
	if err != nil {
		t.Fatal(err)
	}
	fs = ScanBytes("id_ed25519", pem.EncodeToMemory(blk), Options{})
	if len(fs) != 1 || fs[0].Algorithm != "EdDSA" || fs[0].Details["material"] != "private-key" {
		t.Fatalf("openssh private: %+v", fs)
	}
	blk, _ = ssh.MarshalPrivateKeyWithPassphrase(rk, "", []byte("pw"))
	fs = ScanBytes("id_rsa", pem.EncodeToMemory(blk), Options{})
	if len(fs) != 1 || fs[0].KeySize != 3072 {
		t.Fatalf("passphrase-protected openssh: %+v", fs)
	}
}

func TestScanDirAndCandidates(t *testing.T) {
	dir := t.TempDir()
	rk := rsaKey(t, 2048)
	c := mkCert(t, rk, "dir", time.Now().Add(time.Hour))
	_ = os.MkdirAll(filepath.Join(dir, "certs"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "certs", "a.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("-----BEGIN CERTIFICATE-----"), 0o644)
	fs, n, err := ScanDir(dir, map[string]bool{}, Options{})
	if err != nil || n != 1 || len(fs) != 1 || fs[0].Location.File != "certs/a.crt" {
		t.Fatalf("n=%d fs=%+v err=%v", n, fs, err)
	}
	for name, want := range map[string]bool{"id_rsa": true, "id_rsa.pub": true, "known_hosts": true, "x.p12": true, "main.go": false, "ssh_host_ed25519_key": true} {
		if IsCandidate(name) != want {
			t.Errorf("IsCandidate(%q) != %v", name, want)
		}
	}
}

func TestOIDFallback(t *testing.T) {
	mk := func(oid asn1.ObjectIdentifier, key []byte) []byte {
		der, err := asn1.Marshal(spki{Algorithm: algID{Algorithm: oid}, PublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8}})
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	rk := rsaKey(t, 2048)
	cases := []struct {
		oid   asn1.ObjectIdentifier
		key   []byte
		alg   string
		size  int
		curve string
	}{
		{asn1.ObjectIdentifier{1, 3, 101, 113}, make([]byte, 57), "EdDSA", 448, "Ed448"},
		{asn1.ObjectIdentifier{1, 3, 101, 111}, make([]byte, 56), "X25519", 448, "X448"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, make([]byte, 64), "ML-DSA", 0, "ML-DSA-65"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, make([]byte, 64), "ML-KEM", 0, "ML-KEM-768"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, x509.MarshalPKCS1PublicKey(&rk.PublicKey), "RSA-SIGNATURE", 2048, ""},
	}
	for _, c := range cases {
		fs := ScanBytes("k.pub.pem", mk(c.oid, c.key), Options{})
		if len(fs) != 1 || fs[0].Algorithm != c.alg || fs[0].KeySize != c.size || fs[0].Curve != c.curve {
			t.Errorf("%v: %+v", c.oid, fs)
		}
	}
	if fs := ScanBytes("k.pub.pem", mk(asn1.ObjectIdentifier{1, 2, 3}, []byte{1}), Options{}); len(fs) != 1 || fs[0].Algorithm != "Unknown" {
		t.Errorf("unknown OID: %+v", fs)
	}
}
