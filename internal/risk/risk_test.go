package risk

import (
	"testing"
	"time"

	"github.com/Forrest-Jones/shorline/internal/model"
)

func cfg() Config {
	c := Defaults()
	c.Now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	return c
}

func one(f model.Finding, c Config) model.Finding {
	fs := []model.Finding{f}
	Score(fs, c)
	return fs[0]
}

func TestMoscaKeyExchange(t *testing.T) {
	c := cfg() // Z = 8, X+Y = 15 -> gap 7
	f := one(model.Finding{Algorithm: "ECDH", Primitive: "key-agree", QuantumStatus: model.Vulnerable, Confidence: "high"}, c)
	if f.MoscaGap != 7 || f.RiskScore != 76 || f.Severity != "high" {
		t.Fatalf("got gap=%v score=%d sev=%s", f.MoscaGap, f.RiskScore, f.Severity)
	}
	c.ShelfLifeYears, c.MigrationYears = 1, 2 // 3 < 8
	f = one(model.Finding{Algorithm: "ECDH", Primitive: "key-agree", QuantumStatus: model.Vulnerable, Confidence: "high"}, c)
	if f.MoscaGap >= 0 || f.RiskScore != 55 {
		t.Fatalf("no-gap case: gap=%v score=%d", f.MoscaGap, f.RiskScore)
	}
}

func TestShelfLifeByPath(t *testing.T) {
	c := cfg()
	c.ShelfLifeByPath = map[string]float64{"services/payments/**": 30, "services/*": 2}
	f := one(model.Finding{Algorithm: "RSA", Primitive: "pke", QuantumStatus: model.Vulnerable, Confidence: "high", Location: model.Location{File: "services/payments/api.go"}}, c)
	if f.ShelfLife != 30 || f.Severity != "critical" {
		t.Fatalf("shelf=%v sev=%s score=%d", f.ShelfLife, f.Severity, f.RiskScore)
	}
}

func TestSignatures(t *testing.T) {
	c := cfg()
	base := model.Finding{Algorithm: "ECDSA", Primitive: "signature", QuantumStatus: model.Vulnerable, Confidence: "high"}
	if f := one(base, c); f.RiskScore != 45 {
		t.Fatalf("plain sig %d", f.RiskScore)
	}
	cert := base
	cert.Expires = "2036-06-01T00:00:00Z"
	if f := one(cert, c); f.RiskScore != 65 {
		t.Fatalf("cert past 2035 %d", f.RiskScore)
	}
	c.MigrationYears = 9 // Y >= Z
	if f := one(base, c); f.RiskScore != 60 {
		t.Fatalf("slow migration %d", f.RiskScore)
	}
}

func TestModifiers(t *testing.T) {
	c := cfg()
	weak := one(model.Finding{Algorithm: "RSA", Primitive: "pke", KeySize: 1024, QuantumStatus: model.Vulnerable, Confidence: "high"}, c)
	strong := one(model.Finding{Algorithm: "RSA", Primitive: "pke", KeySize: 4096, QuantumStatus: model.Vulnerable, Confidence: "high"}, c)
	if weak.RiskScore != strong.RiskScore+15 {
		t.Errorf("weak key bonus: %d vs %d", weak.RiskScore, strong.RiskScore)
	}
	test := one(model.Finding{Algorithm: "RSA", Primitive: "pke", QuantumStatus: model.Vulnerable, Confidence: "high", Details: map[string]string{"context": "test"}}, c)
	if test.RiskScore >= strong.RiskScore {
		t.Errorf("test code not down-weighted")
	}
	safe := one(model.Finding{Algorithm: "ML-KEM", QuantumStatus: model.Resistant, Confidence: "high"}, c)
	if safe.RiskScore != 0 || safe.Severity != "info" {
		t.Errorf("resistant scored %d", safe.RiskScore)
	}
	md5 := one(model.Finding{Algorithm: "MD5", Primitive: "hash", QuantumStatus: model.ClassicallyBroken, Confidence: "high"}, c)
	des := one(model.Finding{Algorithm: "3DES", Primitive: "block-cipher", QuantumStatus: model.ClassicallyBroken, Confidence: "high"}, c)
	if md5.Severity != "medium" || des.Severity != "high" {
		t.Errorf("md5 %s 3des %s", md5.Severity, des.Severity)
	}
	key := one(model.Finding{Algorithm: "Hardcoded-Private-Key", QuantumStatus: model.Vulnerable, Confidence: "high"}, c)
	if key.Severity != "critical" {
		t.Errorf("embedded key %s", key.Severity)
	}
}

func TestSeverityBuckets(t *testing.T) {
	for s, want := range map[int]string{100: "critical", 80: "critical", 79: "high", 60: "high", 40: "medium", 15: "low", 14: "info", 0: "info"} {
		if Severity(s) != want {
			t.Errorf("Severity(%d)=%s", s, Severity(s))
		}
	}
}
