// Package policy loads .shorline.yml and decides whether a scan should fail CI.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/risk"
	"gopkg.in/yaml.v3"
)

// Exception suppresses one finding (by fingerprint) until an expiry date.
type Exception struct {
	Fingerprint string `yaml:"fingerprint" json:"fingerprint"`
	Reason      string `yaml:"reason" json:"reason"`
	Expires     string `yaml:"expires" json:"expires"` // YYYY-MM-DD
}

// Policy is the .shorline.yml schema.
type Policy struct {
	Risk   risk.Config `yaml:"risk"`
	FailOn struct {
		Severity string   `yaml:"severity"` // critical|high|medium|low|none
		NewOnly  bool     `yaml:"new_only"`
		Statuses []string `yaml:"statuses"`
		// IgnoreTests: findings in test code are reported but never fail the build.
		IgnoreTests bool `yaml:"ignore_tests"`
	} `yaml:"fail_on"`
	DenyAlgorithms []string    `yaml:"deny_algorithms"`
	Exceptions     []Exception `yaml:"exceptions"`
	ExcludePaths   []string    `yaml:"exclude_paths"`
	IncludeTests   *bool       `yaml:"include_tests"`
	Baseline       string      `yaml:"baseline"`
}

// Default policy: fail on new high/critical quantum-vulnerable or classically broken crypto.
func Default() Policy {
	p := Policy{Risk: risk.Defaults()}
	p.FailOn.Severity = "high"
	p.FailOn.NewOnly = true
	p.FailOn.Statuses = []string{string(model.Vulnerable), string(model.ClassicallyBroken)}
	return p
}

// Load reads a policy file; missing fields fall back to defaults.
func Load(path string) (Policy, error) {
	p := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := yaml.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	d := risk.Defaults()
	if p.Risk.CRQCYear == 0 {
		p.Risk.CRQCYear = d.CRQCYear
	}
	if p.Risk.ShelfLifeYears == 0 {
		p.Risk.ShelfLifeYears = d.ShelfLifeYears
	}
	if p.Risk.MigrationYears == 0 {
		p.Risk.MigrationYears = d.MigrationYears
	}
	return p, nil
}

// Baseline is a set of accepted finding fingerprints.
type Baseline struct {
	Generated    string   `json:"generated"`
	Tool         string   `json:"tool"`
	Fingerprints []string `json:"fingerprints"`
}

// WriteBaseline records current findings as accepted.
func WriteBaseline(path string, fs []model.Finding) error {
	b := Baseline{Generated: time.Now().UTC().Format(time.RFC3339), Tool: "shorline"}
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			b.Fingerprints = append(b.Fingerprints, f.Fingerprint)
		}
	}
	sort.Strings(b.Fingerprints)
	data, _ := json.MarshalIndent(b, "", "  ")
	if dir := filepath.Dir(path); dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, f := range b.Fingerprints {
		m[f] = true
	}
	return m, nil
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "none": 99}

// Violation explains why a finding fails the policy.
type Violation struct {
	Finding model.Finding `json:"finding"`
	Reason  string        `json:"reason"`
}

// Evaluate returns policy violations. baseline may be nil.
func (p Policy) Evaluate(fs []model.Finding, baseline map[string]bool, now time.Time) []Violation {
	var out []Violation
	exc := map[string]bool{}
	for _, e := range p.Exceptions {
		if e.Expires != "" {
			if t, err := time.Parse("2006-01-02", e.Expires); err == nil && now.After(t.Add(24*time.Hour)) {
				continue // expired exception no longer applies
			}
		}
		exc[e.Fingerprint] = true
	}
	deny := map[string]bool{}
	for _, a := range p.DenyAlgorithms {
		deny[strings.ToUpper(a)] = true
	}
	statuses := map[string]bool{}
	for _, s := range p.FailOn.Statuses {
		statuses[s] = true
	}
	threshold := sevRank[strings.ToLower(p.FailOn.Severity)]
	if p.FailOn.Severity == "" {
		threshold = sevRank["high"]
	}
	for _, f := range fs {
		if exc[f.Fingerprint] {
			continue
		}
		if p.FailOn.NewOnly && baseline != nil && baseline[f.Fingerprint] {
			continue
		}
		if f.Details["context"] == "comment" || (p.FailOn.IgnoreTests && f.Details["context"] == "test") {
			continue
		}
		if deny[strings.ToUpper(f.Algorithm)] {
			out = append(out, Violation{f, "algorithm " + f.Algorithm + " is on the deny list"})
			continue
		}
		if sevRank[f.Severity] >= threshold && (len(statuses) == 0 || statuses[string(f.QuantumStatus)]) {
			out = append(out, Violation{f, fmt.Sprintf("%s finding (score %d) at or above fail_on.severity=%s", f.Severity, f.RiskScore, p.FailOn.Severity)})
		}
	}
	return out
}
