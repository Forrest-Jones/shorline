package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Forrest-Jones/shorline/internal/risk"
)

func TestRunPrefixesPathsAndSorts(t *testing.T) {
	r, err := Run(Options{Paths: []string{filepath.Join("..", "..", "testdata", "code")}, IncludeTests: true, Risk: risk.Defaults()})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) < 50 {
		t.Fatalf("only %d findings", len(r.Findings))
	}
	for i, f := range r.Findings {
		if i > 0 && f.RiskScore > r.Findings[i-1].RiskScore {
			t.Fatal("findings not sorted by risk")
		}
		if f.Fingerprint == "" || filepath.IsAbs(f.Location.File) {
			t.Fatalf("bad finding %+v", f)
		}
	}
	if r.Summary.Readiness <= 0 || r.Summary.Readiness >= 100 || r.Summary.FilesScanned != 7 {
		t.Errorf("summary %+v", r.Summary)
	}
}

func TestFingerprintStableAcrossLineMoves(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.go")
	_ = os.WriteFile(p, []byte("package a\nfunc f() { md5.Sum(nil) }\n"), 0o644)
	r1, _ := Run(Options{Paths: []string{dir}})
	_ = os.WriteFile(p, []byte("package a\n\n\n// moved\nfunc f() { md5.Sum(nil) }\n"), 0o644)
	r2, _ := Run(Options{Paths: []string{dir}})
	if len(r1.Findings) != 1 || len(r2.Findings) != 1 || r1.Findings[0].Fingerprint != r2.Findings[0].Fingerprint {
		t.Fatalf("fingerprints differ: %+v %+v", r1.Findings, r2.Findings)
	}
}

func TestSingleFileAndDisable(t *testing.T) {
	r, err := Run(Options{Paths: []string{filepath.Join("..", "..", "testdata", "deps", "go.mod")}})
	if err != nil || len(r.Findings) != 3 {
		t.Fatalf("go.mod single file: %d %v", len(r.Findings), err)
	}
	r, _ = Run(Options{Paths: []string{filepath.Join("..", "..", "testdata")}, Disable: map[string]bool{"code": true, "certs": true}})
	for _, f := range r.Findings {
		if f.Category != "dependency" {
			t.Fatalf("disabled scanner produced %s", f.Category)
		}
	}
}

func TestHybridAndTestAnnotation(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "kex_hybrid.py"), []byte("k = X25519PrivateKey.generate()\npq = mlkem.MLKEM768PrivateKey.generate()\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "tests"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tests", "k.py"), []byte("k = X25519PrivateKey.generate()\n"), 0o644)
	r, err := Run(Options{Paths: []string{dir}, IncludeTests: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		switch {
		case f.Location.File == "kex_hybrid.py" && f.Algorithm == "X25519":
			if f.QuantumStatus != "hybrid-pqc" || f.RiskScore != 0 {
				t.Errorf("hybrid half not recognized: %+v", f)
			}
		case f.Location.File == "tests/k.py":
			if f.Details["context"] != "test" || f.QuantumStatus != "quantum-vulnerable" {
				t.Errorf("test file finding: %+v", f)
			}
		}
	}
}
