package depscan

import (
	"path/filepath"
	"testing"
)

func TestFixtures(t *testing.T) {
	fs, deps, err := ScanDir(filepath.Join("..", "..", "testdata", "deps"), map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) < 12 {
		t.Fatalf("parsed only %d deps", len(deps))
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.Details["package"]] = f.Algorithm
	}
	want := map[string]string{
		"go-toolchain":                    "LIB-UPGRADE", // go 1.22 < 1.24
		"github.com/golang-jwt/jwt/v5":    "LIB-CLASSICAL",
		"github.com/cloudflare/circl":     "LIB-PQC",
		"cryptography":                    "LIB-UPGRADE", // 42 < 48
		"pycryptodome":                    "LIB-CLASSICAL",
		"PyJWT":                           "LIB-CLASSICAL",
		"jsonwebtoken":                    "LIB-CLASSICAL",
		"@noble/post-quantum":             "LIB-PQC",
		"org.bouncycastle:bcprov-jdk18on": "LIB-UPGRADE", // 1.78.1 < 1.79
		"org.bouncycastle:bcpkix-jdk18on": "LIB-PQC",     // 1.80
		"ring":                            "LIB-CLASSICAL",
		"rustls":                          "LIB-PQC",
		"ml-kem":                          "LIB-PQC",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
	for _, n := range []string{"requests", "express", "golang.org/x/text"} {
		if _, ok := got[n]; ok {
			t.Errorf("non-crypto dependency %s reported", n)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"1.79", "1.79", 0}, {"1.78.1", "1.79", -1}, {"1.80", "1.79", 1}, {"48.0.0", "48.0.0", 0}, {"v1.24.3", "1.24", 1}, {"0.23.27-rc1", "0.23.27", 0}, {"1.9", "1.10", -1}}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParsers(t *testing.T) {
	cases := map[string]struct {
		data string
		want string
	}{
		"package-lock.json": {`{"packages":{"":{"version":"1.0.0"},"node_modules/node-forge":{"version":"1.3.1"}}}`, "node-forge@1.3.1"},
		"poetry.lock":       {"[[package]]\nname = \"cryptography\"\nversion = \"48.0.1\"\n", "cryptography@48.0.1"},
		"Pipfile.lock":      {`{"default":{"pycryptodome":{"version":"==3.20.0"}}}`, "pycryptodome@3.20.0"},
		"go.sum":            {"github.com/cloudflare/circl v1.6.1 h1:abc=\ngithub.com/cloudflare/circl v1.6.1/go.mod h1:def=\n", "github.com/cloudflare/circl@1.6.1"},
		"build.gradle":      {"implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n", "org.bouncycastle:bcprov-jdk18on@1.80"},
		"app.csproj":        {`<PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />`, "BouncyCastle.Cryptography@2.4.0"},
		"Cargo.toml":        {"[dependencies]\nring = \"0.17\"\nrustls = { version = \"0.23.28\", features = [\"aws-lc-rs\"] }\n", "rustls@0.23.28"},
		"pyproject.toml":    {"[project]\ndependencies = [\n  \"cryptography>=48.0\",\n]\n", "cryptography@48.0"},
	}
	for name, c := range cases {
		deps := Parse(name, []byte(c.data))
		found := false
		for _, d := range deps {
			if d.Name+"@"+d.Version == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %s in %+v", name, c.want, deps)
		}
	}
}

func TestIsManifest(t *testing.T) {
	for n, want := range map[string]bool{"requirements-dev.txt": true, "go.mod": true, "x.csproj": true, "notes.txt": false, "main.go": false} {
		if IsManifest(n) != want {
			t.Errorf("IsManifest(%s)", n)
		}
	}
}
