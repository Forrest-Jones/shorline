package codescan

import (
	"fmt"
	"path/filepath"
	"testing"
)

type want struct {
	file string
	line int
	alg  string
	size int
}

func TestLanguageFixtures(t *testing.T) {
	fs, n, err := ScanDir(filepath.Join("..", "..", "testdata", "code"), Options{IncludeTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Fatalf("scanned %d files, want 7", n)
	}
	got := map[string]int{}
	for _, f := range fs {
		got[fmt.Sprintf("%s:%d:%s", f.Location.File, f.Location.Line, f.Algorithm)] = f.KeySize
	}
	cases := []want{
		{"python/crypto_usage.py", 7, "RSA", 2048},
		{"python/crypto_usage.py", 8, "ECC", 384},
		{"python/crypto_usage.py", 9, "ECDSA", 0},
		{"python/crypto_usage.py", 10, "ECDH", 0},
		{"python/crypto_usage.py", 11, "EdDSA", 255},
		{"python/crypto_usage.py", 12, "X25519", 255},
		{"python/crypto_usage.py", 14, "MD5", 0},
		{"python/crypto_usage.py", 15, "SHA-1", 0},
		{"python/crypto_usage.py", 16, "3DES", 0},
		{"python/crypto_usage.py", 17, "RSA", 1024},
		{"python/crypto_usage.py", 19, "ML-KEM", 0},
		{"go/crypto_usage.go", 17, "RSA", 3072},
		{"go/crypto_usage.go", 18, "RSA-SIGNATURE", 0},
		{"go/crypto_usage.go", 19, "ECDSA", 256},
		{"go/crypto_usage.go", 21, "ECDH", 384},
		{"go/crypto_usage.go", 22, "X25519", 255},
		{"go/crypto_usage.go", 23, "EdDSA", 255},
		{"go/crypto_usage.go", 24, "MD5", 0},
		{"go/crypto_usage.go", 25, "SHA-1", 0},
		{"go/crypto_usage.go", 26, "Legacy-TLS", 0},
		{"go/crypto_usage.go", 27, "X25519MLKEM768", 0},
		{"go/crypto_usage.go", 28, "ML-KEM", 0},
		{"java/CryptoUsage.java", 6, "RSA", 2048},
		{"java/CryptoUsage.java", 8, "RSA-SIGNATURE", 0},
		{"java/CryptoUsage.java", 8, "SHA-1", 0},
		{"java/CryptoUsage.java", 9, "ECDSA", 0},
		{"java/CryptoUsage.java", 10, "3DES", 0},
		{"java/CryptoUsage.java", 11, "RSA", 0},
		{"java/CryptoUsage.java", 12, "ECDH", 0},
		{"java/CryptoUsage.java", 13, "MD5", 0},
		{"java/CryptoUsage.java", 14, "ML-KEM", 0},
		{"java/CryptoUsage.java", 15, "ML-DSA", 0},
		{"java/CryptoUsage.java", 16, "RSA-SIGNATURE", 0},
		{"js/crypto_usage.ts", 4, "RSA", 4096},
		{"js/crypto_usage.ts", 7, "ECC", 256},
		{"js/crypto_usage.ts", 8, "ECDH", 256},
		{"js/crypto_usage.ts", 9, "SHA-1", 0},
		{"js/crypto_usage.ts", 10, "AES-128", 0},
		{"js/crypto_usage.ts", 11, "AES-256", 0},
		{"js/crypto_usage.ts", 12, "ECDSA", 256},
		{"js/crypto_usage.ts", 13, "RSA", 2048},
		{"js/crypto_usage.ts", 14, "ML-KEM", 0},
		{"c/crypto_usage.c", 6, "RSA", 2048},
		{"c/crypto_usage.c", 7, "ECC", 256},
		{"c/crypto_usage.c", 8, "X25519", 255},
		{"c/crypto_usage.c", 9, "SHA-1", 0},
		{"c/crypto_usage.c", 10, "3DES", 0},
		{"c/crypto_usage.c", 11, "AES-256", 0},
		{"c/crypto_usage.c", 12, "X25519MLKEM768", 0},
		{"c/crypto_usage.c", 13, "ML-DSA", 0},
		{"csharp/CryptoUsage.cs", 5, "RSA", 2048},
		{"csharp/CryptoUsage.cs", 6, "ECDSA", 256},
		{"csharp/CryptoUsage.cs", 7, "ECDH", 0},
		{"csharp/CryptoUsage.cs", 8, "MD5", 0},
		{"csharp/CryptoUsage.cs", 9, "SHA-1", 0},
		{"csharp/CryptoUsage.cs", 10, "3DES", 0},
		{"csharp/CryptoUsage.cs", 11, "ML-KEM", 0},
		{"rust/crypto_usage.rs", 5, "RSA", 2048},
		{"rust/crypto_usage.rs", 6, "ECDSA", 256},
		{"rust/crypto_usage.rs", 7, "X25519", 255},
		{"rust/crypto_usage.rs", 8, "MD5", 0},
		{"rust/crypto_usage.rs", 9, "AES-128", 0},
		{"rust/crypto_usage.rs", 10, "ML-KEM", 0},
	}
	for _, c := range cases {
		k := fmt.Sprintf("%s:%d:%s", c.file, c.line, c.alg)
		size, ok := got[k]
		if !ok {
			t.Errorf("missing finding %s", k)
			continue
		}
		if c.size != 0 && size != c.size {
			t.Errorf("%s: key size %d, want %d", k, size, c.size)
		}
	}
}

func TestNoFalsePositives(t *testing.T) {
	src := `package x
import "crypto/ecdsa"
func f() { ecdsa.GenerateKey(c, r) } // must not be reported as DSA
var rsaKeySize = 4096 // identifier mentioning rsa only
`
	for _, f := range ScanSource("x.go", "go", []byte(src)) {
		if f.Algorithm == "DSA" || f.Algorithm == "RSA" {
			t.Errorf("false positive %s at line %d", f.Algorithm, f.Location.Line)
		}
	}
}

func TestCommentsAreLowConfidence(t *testing.T) {
	fs := ScanSource("a.py", "python", []byte("# hashlib.md5(b'x')\n"))
	if len(fs) != 1 || fs[0].Confidence != "low" || fs[0].Details["context"] != "comment" {
		t.Fatalf("got %+v", fs)
	}
}

func TestEmbeddedPrivateKeyRedacted(t *testing.T) {
	fs := ScanSource("k.js", "javascript", []byte("const k = `-----BEGIN RSA PRIVATE KEY-----\nMIIB...`;\n"))
	if len(fs) != 1 || fs[0].Algorithm != "Hardcoded-Private-Key" {
		t.Fatalf("got %+v", fs)
	}
	if fs[0].Snippet != "-----BEGIN ... PRIVATE KEY----- (redacted)" {
		t.Fatalf("snippet not redacted: %q", fs[0].Snippet)
	}
}

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{"pkg/x_test.go": true, "tests/a.py": true, "src/app.ts": false, "src/a.spec.ts": true, "lib/testing/x.go": true, "src/attest.go": false} {
		if got := IsTestPath(p); got != want {
			t.Errorf("IsTestPath(%q)=%v want %v", p, got, want)
		}
	}
}

func TestMappers(t *testing.T) {
	cases := []struct {
		f    func(string) []string
		in   string
		want string
	}{
		{jcaSignature, "SHA256withRSA", "RSA-SIGNATURE"},
		{jcaSignature, "SHA384withECDSA", "ECDSA"},
		{jcaSignature, "Ed25519", "EdDSA"},
		{jcaSignature, "SHA256withDSA", "DSA"},
		{jcaSignature, "ML-DSA-65", "ML-DSA"},
		{cipherName, "DESede/CBC/PKCS5Padding", "3DES"},
		{cipherName, "AES_256/GCM/NoPadding", "AES-256"},
		{cipherName, "aes-128-cbc", "AES-128"},
		{cipherName, "RC4", "RC4"},
		{keyAlgName, "XDH", "X25519"},
		{keyAlgName, "ML-KEM-768", "ML-KEM"},
		{keyAlgName, "EC", "ECC"},
		{jwtAlg, "PS512", "RSA-SIGNATURE"},
		{jwtAlg, "ES384", "ECDSA"},
		{tlsGroups, "X25519MLKEM768:X25519", "X25519MLKEM768"},
		{tlsGroups, "P-256:X25519", "ECDH"},
	}
	for _, c := range cases {
		got := c.f(c.in)
		if len(got) == 0 || got[0] != c.want {
			t.Errorf("%q -> %v, want %s", c.in, got, c.want)
		}
	}
}

func TestNormalizeCurve(t *testing.T) {
	for in, want := range map[string]string{"nistP256": "P-256", "SECP384R1": "P-384", "prime256v1": "P-256", "secp256k1": "secp256k1", "ed25519": "Ed25519", "X25519": "X25519", "P521": "P-521"} {
		if got := NormalizeCurve(in); got != want {
			t.Errorf("NormalizeCurve(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRulesCompileAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		if r.Algs == nil && r.Map == nil {
			t.Errorf("rule %s has no algorithm mapping", r.ID)
		}
	}
	if len(Rules) < 100 {
		t.Errorf("only %d rules", len(Rules))
	}
}

func TestExcluded(t *testing.T) {
	cases := []struct {
		rel, pat string
		want     bool
	}{
		{"testdata/code/a.go", "testdata/**", true},
		{"testdata", "testdata/**", true},
		{"src/testdata/a.go", "testdata/**", false},
		{"src/testdata/a.go", "**/testdata/**", true},
		{"docs/x.md", "docs/*", true},
		{"docs/a/x.md", "docs/*", false},
		{"pkg/x_test.go", "*_test.go", true},
		{"vendor2/a.go", "vendor/**", false},
	}
	for _, c := range cases {
		if got := Excluded(c.rel, []string{c.pat}); got != c.want {
			t.Errorf("Excluded(%q,%q)=%v want %v", c.rel, c.pat, got, c.want)
		}
	}
}
