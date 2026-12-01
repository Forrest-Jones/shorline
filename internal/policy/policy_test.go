package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Forrest-Jones/shorline/internal/model"
)

func f(fp, alg, sev string, st model.QuantumStatus) model.Finding {
	return model.Finding{Fingerprint: fp, Algorithm: alg, Severity: sev, QuantumStatus: st, RiskScore: 70}
}

func TestEvaluate(t *testing.T) {
	p := Default()
	fs := []model.Finding{f("a", "RSA", "high", model.Vulnerable), f("b", "AES-128", "low", model.Weakened), f("c", "MD5", "medium", model.ClassicallyBroken), f("d", "ML-KEM", "info", model.Resistant)}
	if v := p.Evaluate(fs, nil, time.Now()); len(v) != 1 || v[0].Finding.Fingerprint != "a" {
		t.Fatalf("default: %+v", v)
	}
	p.DenyAlgorithms = []string{"md5"}
	if v := p.Evaluate(fs, nil, time.Now()); len(v) != 2 {
		t.Fatalf("deny list: %+v", v)
	}
	// Baseline suppresses known findings when new_only.
	if v := p.Evaluate(fs, map[string]bool{"a": true, "c": true}, time.Now()); len(v) != 0 {
		t.Fatalf("baseline: %+v", v)
	}
	// Exceptions expire.
	p.DenyAlgorithms = nil
	p.Exceptions = []Exception{{Fingerprint: "a", Expires: "2020-01-01"}}
	if v := p.Evaluate(fs, nil, time.Now()); len(v) != 1 {
		t.Fatalf("expired exception should not apply: %+v", v)
	}
	p.Exceptions[0].Expires = "2999-01-01"
	if v := p.Evaluate(fs, nil, time.Now()); len(v) != 0 {
		t.Fatalf("active exception should apply: %+v", v)
	}
	tf := f("t", "RSA", "high", model.Vulnerable)
	tf.Details = map[string]string{"context": "test"}
	p.Exceptions = nil
	p.FailOn.IgnoreTests = true
	if v := p.Evaluate([]model.Finding{tf}, nil, time.Now()); len(v) != 0 {
		t.Fatalf("ignore_tests: %+v", v)
	}
	p.FailOn.Severity = "none"
	p.Exceptions = nil
	if v := p.Evaluate(fs, nil, time.Now()); len(v) != 0 {
		t.Fatalf("severity none: %+v", v)
	}
}

func TestLoadAndBaseline(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, ".shorline.yml")
	_ = os.WriteFile(pf, []byte("risk:\n  crqc_year: 2032\n  shelf_life_by_path:\n    \"pay/**\": 25\nfail_on:\n  severity: medium\ndeny_algorithms: [SHA-1]\nexclude_paths: [\"docs/**\"]\n"), 0o644)
	p, err := Load(pf)
	if err != nil {
		t.Fatal(err)
	}
	if p.Risk.CRQCYear != 2032 || p.Risk.ShelfLifeYears != 10 || p.Risk.ShelfLifeByPath["pay/**"] != 25 || p.FailOn.Severity != "medium" || !p.FailOn.NewOnly || len(p.ExcludePaths) != 1 {
		t.Fatalf("%+v", p)
	}
	if _, err := Load(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("expected error for missing file")
	}
	bf := filepath.Join(dir, "b", "base.json")
	if err := WriteBaseline(bf, []model.Finding{{Fingerprint: "x"}, {Fingerprint: "x"}, {Fingerprint: "y"}}); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(bf)
	if err != nil || len(b) != 2 || !b["x"] {
		t.Fatalf("%v %v", b, err)
	}
}
