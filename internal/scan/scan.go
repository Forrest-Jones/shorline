// Package scan orchestrates all shorline scanners into one Result.
package scan

import (
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Forrest-Jones/shorline/internal/certscan"
	"github.com/Forrest-Jones/shorline/internal/codescan"
	"github.com/Forrest-Jones/shorline/internal/depscan"
	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/netscan"
	"github.com/Forrest-Jones/shorline/internal/risk"
)

// Version is set at build time via -ldflags.
var Version = "0.1.0"

// Options for a full scan.
type Options struct {
	Paths             []string
	TLSTargets        []string
	SSHTargets        []string
	EnumCiphers       bool
	Timeout           time.Duration
	IncludeTests      bool
	Exclude           []string
	KeystorePasswords []string
	Risk              risk.Config
	Name              string // project name for reports
	SourceInfo        map[string]string
	Disable           map[string]bool // "code","certs","deps"
}

// Summary aggregates findings.
type Summary struct {
	Total        int            `json:"total"`
	BySeverity   map[string]int `json:"bySeverity"`
	ByStatus     map[string]int `json:"byStatus"`
	ByCategory   map[string]int `json:"byCategory"`
	ByAlgorithm  map[string]int `json:"byAlgorithm"`
	Readiness    int            `json:"readinessPercent"` // share of crypto findings already quantum-resistant/hybrid
	NeedsAction  int            `json:"needsAction"`
	FilesScanned int            `json:"filesScanned"`
	CertFiles    int            `json:"certFiles"`
	Dependencies int            `json:"dependencies"`
}

// Result of a scan.
type Result struct {
	Tool        string              `json:"tool"`
	Version     string              `json:"version"`
	Name        string              `json:"name"`
	Generated   string              `json:"generated"`
	Paths       []string            `json:"paths,omitempty"`
	SourceInfo  map[string]string   `json:"sourceInfo,omitempty"`
	Risk        risk.Config         `json:"riskConfig"`
	YearsToCRQC float64             `json:"yearsToCRQC"`
	Findings    []model.Finding     `json:"findings"`
	TLS         []netscan.TLSResult `json:"tls,omitempty"`
	SSH         []netscan.SSHResult `json:"ssh,omitempty"`
	Summary     Summary             `json:"summary"`
}

// Run executes the configured scanners.
func Run(o Options) (*Result, error) {
	if o.Risk.CRQCYear == 0 {
		o.Risk = risk.Defaults()
	}
	r := &Result{Tool: "shorline", Version: Version, Name: o.Name, Generated: time.Now().UTC().Format(time.RFC3339), Paths: o.Paths, Risk: o.Risk, SourceInfo: o.SourceInfo}
	var sum Summary
	for _, p := range o.Paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			name := filepath.Base(p)
			if lang, ok := codescan.Extensions[filepath.Ext(name)]; ok && !o.Disable["code"] {
				r.Findings = append(r.Findings, codescan.ScanSource(name, lang, data)...)
				sum.FilesScanned++
			}
			if certscan.IsCandidate(name) && !o.Disable["certs"] {
				r.Findings = append(r.Findings, certscan.ScanBytes(name, data, certscan.Options{KeystorePasswords: o.KeystorePasswords})...)
				sum.CertFiles++
			}
			if depscan.IsManifest(name) && !o.Disable["deps"] {
				deps := depscan.Parse(name, data)
				sum.Dependencies += len(deps)
				r.Findings = append(r.Findings, depscan.Evaluate(deps)...)
			}
			continue
		}
		start := len(r.Findings)
		exf := func(rel string) bool { return codescan.Excluded(rel, o.Exclude) }
		if !o.Disable["code"] {
			fs, n, err := codescan.ScanDir(p, codescan.Options{IncludeTests: o.IncludeTests, Exclude: o.Exclude})
			if err != nil {
				return nil, err
			}
			r.Findings = append(r.Findings, fs...)
			sum.FilesScanned += n
		}
		if !o.Disable["certs"] {
			fs, n, err := certscan.ScanDir(p, codescan.SkipDirs, certscan.Options{KeystorePasswords: o.KeystorePasswords, Exclude: exf})
			if err != nil {
				return nil, err
			}
			r.Findings = append(r.Findings, fs...)
			sum.CertFiles += n
		}
		if !o.Disable["deps"] {
			fs, deps, err := depscan.ScanDir(p, codescan.SkipDirs, exf)
			if err != nil {
				return nil, err
			}
			r.Findings = append(r.Findings, fs...)
			sum.Dependencies += len(deps)
		}
		// Tag test/fixture paths relative to the scan root, before prefixing.
		for i := start; i < len(r.Findings); i++ {
			f := &r.Findings[i]
			if f.Details == nil {
				f.Details = map[string]string{}
			}
			if f.Location.File != "" && f.Details["context"] == "" && codescan.IsTestPath(f.Location.File) {
				f.Details["context"] = "test"
			}
		}
		if clean := filepath.Clean(p); clean != "." && !filepath.IsAbs(clean) {
			for i := start; i < len(r.Findings); i++ {
				r.Findings[i].Location.File = filepath.ToSlash(filepath.Join(clean, r.Findings[i].Location.File))
				r.Findings[i].ComputeFingerprint()
			}
		}
	}
	nopt := netscan.Options{Timeout: o.Timeout, EnumCiphers: o.EnumCiphers}
	for _, t := range o.TLSTargets {
		res, fs := netscan.ScanTLS(t, nopt)
		r.TLS = append(r.TLS, res)
		r.Findings = append(r.Findings, fs...)
	}
	for _, t := range o.SSHTargets {
		res, fs := netscan.ScanSSH(t, nopt)
		r.SSH = append(r.SSH, res)
		r.Findings = append(r.Findings, fs...)
	}
	annotate(r.Findings)
	risk.Score(r.Findings, o.Risk)
	r.YearsToCRQC = float64(int(o.Risk.YearsToCRQC()*10)) / 10
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if a.Location.File != b.Location.File {
			return a.Location.File < b.Location.File
		}
		return a.Location.Line < b.Location.Line
	})
	r.Summary = Summarize(r.Findings, sum)
	return r, nil
}

// Summarize builds aggregate counts.
func Summarize(fs []model.Finding, base Summary) Summary {
	s := base
	s.BySeverity, s.ByStatus, s.ByCategory, s.ByAlgorithm = map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	safe, crypto := 0, 0
	for _, f := range fs {
		s.Total++
		s.BySeverity[f.Severity]++
		s.ByStatus[string(f.QuantumStatus)]++
		s.ByCategory[string(f.Category)]++
		s.ByAlgorithm[kb.Lookup(f.Algorithm).Name]++
		if f.NeedsAction() && f.Details["context"] != "comment" {
			s.NeedsAction++
		}
		if f.Category != model.CatDependency && f.QuantumStatus != model.Unknown {
			crypto++
			if f.QuantumStatus == model.Resistant || f.QuantumStatus == model.Hybrid {
				safe++
			}
		}
	}
	if crypto > 0 {
		s.Readiness = safe * 100 / crypto
	}
	return s
}

// annotate applies cross-finding context before scoring:
//   - classical key agreement (X25519/ECDH) in a source file that also uses ML-KEM is
//     tagged as the likely classical half of a hybrid KEM (e.g. mlkem768x25519).
func annotate(fs []model.Finding) {
	pqcFiles := map[string]bool{}
	for _, f := range fs {
		if f.Category == model.CatCode && (f.Algorithm == "ML-KEM" || f.QuantumStatus == model.Hybrid) {
			pqcFiles[f.Location.File] = true
		}
	}
	for i := range fs {
		f := &fs[i]
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		if f.Category == model.CatCode && pqcFiles[f.Location.File] && (f.Algorithm == "X25519" || f.Algorithm == "ECDH") {
			f.QuantumStatus = model.Hybrid
			f.Details["hybridWith"] = "ML-KEM used in the same file"
			f.Title += " (classical half of a hybrid KEM)"
			f.Replacement = "Keep; verify the shared secret always combines this with ML-KEM"
			if f.Confidence == "high" {
				f.Confidence = "medium"
			}
		}
	}
}
