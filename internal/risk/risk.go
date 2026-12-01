// Package risk scores findings with Mosca's inequality: if X + Y > Z, where
// X = how long data must stay confidential (shelf life), Y = how long migration
// takes and Z = years until a cryptanalytically relevant quantum computer (CRQC),
// then data protected today by quantum-vulnerable key establishment is already at risk
// ("harvest now, decrypt later").
package risk

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
)

// Config holds Mosca parameters. All are assumptions the operator should set.
type Config struct {
	CRQCYear        int                `yaml:"crqc_year" json:"crqcYear"`
	ShelfLifeYears  float64            `yaml:"shelf_life_years" json:"shelfLifeYears"`
	MigrationYears  float64            `yaml:"migration_years" json:"migrationYears"`
	ShelfLifeByPath map[string]float64 `yaml:"shelf_life_by_path" json:"shelfLifeByPath,omitempty"`
	Now             time.Time          `yaml:"-" json:"-"`
}

// Defaults: CRQC 2035 mirrors the NSM-10 planning horizon (not a prediction);
// 10-year shelf life and 5-year migration are common enterprise planning values.
func Defaults() Config {
	return Config{CRQCYear: 2035, ShelfLifeYears: 10, MigrationYears: 5}
}

// YearsToCRQC is Z.
func (c Config) YearsToCRQC() float64 {
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	start := time.Date(now.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
	frac := now.Sub(start).Hours() / (24 * 365.25)
	return float64(c.CRQCYear) - (float64(now.Year()) + frac)
}

func (c Config) shelfLife(f *model.Finding) float64 {
	p := f.Location.File
	if p == "" {
		p = f.Location.Target
	}
	best, bestLen := c.ShelfLifeYears, -1
	for g, v := range c.ShelfLifeByPath {
		if match(g, p) && len(g) > bestLen {
			best, bestLen = v, len(g)
		}
	}
	return best
}

func match(glob, p string) bool {
	if strings.HasSuffix(glob, "/**") {
		return strings.HasPrefix(p, strings.TrimSuffix(glob, "**"))
	}
	if ok, _ := filepath.Match(glob, p); ok {
		return true
	}
	return glob == p
}

// Severity buckets.
func Severity(score int) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 60:
		return "high"
	case score >= 40:
		return "medium"
	case score >= 15:
		return "low"
	}
	return "info"
}

// Score fills RiskScore, Severity, MoscaGap, RiskNote on every finding.
func Score(fs []model.Finding, c Config) {
	z := c.YearsToCRQC()
	for i := range fs {
		scoreOne(&fs[i], c, z)
	}
}

func scoreOne(f *model.Finding, c Config, z float64) {
	a := kb.Lookup(f.Algorithm)
	x := c.shelfLife(f)
	y := c.MigrationYears
	f.ShelfLife = x
	gap := x + y - z
	var s float64
	var note string
	switch f.QuantumStatus {
	case model.ClassicallyBroken:
		s = 70
		note = "Insecure today, independent of quantum computing."
		if f.Primitive == "hash" {
			s = 50
			note = "Broken for collision resistance today; acceptable only for non-security checksums. Verify usage."
		}
	case model.Vulnerable:
		switch {
		case f.Algorithm == "Hardcoded-Private-Key":
			s = 85
			note = "Private key committed to source: compromised now, and quantum-vulnerable."
		case strings.HasPrefix(f.Algorithm, "LIB-"):
			s = 35
			if f.Algorithm == "LIB-UPGRADE" {
				s = 40
			}
			note = "Dependency gates migration; " + a.Note
		case a.Confidentiality || f.Primitive == "pke" || f.Primitive == "key-agree":
			s = 55
			f.MoscaGap = round1(gap)
			if gap > 0 {
				s += math.Min(30, gap*3)
				note = fmt.Sprintf("Mosca: shelf life %.0fy + migration %.0fy > %.1fy to CRQC (%d). Traffic/data recorded today stays exposed ~%.1fy (harvest-now-decrypt-later).", x, y, z, c.CRQCYear, gap)
			} else {
				note = fmt.Sprintf("Mosca: shelf life %.0fy + migration %.0fy <= %.1fy to CRQC (%d); migrate before deprecation (2030).", x, y, z, c.CRQCYear)
			}
		default: // signatures: not retroactive, but must be replaced before a CRQC exists
			s = 45
			f.MoscaGap = round1(y - z)
			if y >= z {
				s += 15
				note = fmt.Sprintf("Signature migration (%.0fy) does not finish before CRQC (%d): forgery risk for long-lived trust anchors.", y, c.CRQCYear)
			} else {
				note = fmt.Sprintf("Signatures are not exposed retroactively; replace before NIST deprecation (after 2030) and CRQC (%d).", c.CRQCYear)
			}
			if f.Expires != "" {
				if t, err := time.Parse(time.RFC3339, f.Expires); err == nil {
					switch {
					case t.Year() > 2035:
						s += 20
						note += " Certificate is valid past 2035, when NIST disallows quantum-vulnerable signatures."
					case t.Year() > 2030:
						s += 10
						note += " Certificate is valid past 2030 (NIST deprecation)."
					}
				}
			}
		}
		if weakKey(f) {
			s += 15
			note += " Key size is below 112-bit classical strength (already disallowed by SP 800-131A)."
		}
	case model.Weakened:
		s = 20
		note = a.Note
	case model.Unknown:
		s = 15
		if f.Algorithm == "AES" {
			s = 5
		}
		note = "Algorithm or key size could not be determined; review manually."
	default:
		s = 0
		note = "Quantum-resistant or hybrid: keep."
	}
	if f.Category == model.CatNetwork && s > 0 && f.Details["offeredOnly"] != "true" {
		s += 5
	}
	switch f.Confidence {
	case "medium":
		s *= 0.85
	case "low":
		s *= 0.5
	}
	switch f.Details["context"] {
	case "test":
		s *= 0.6
		note += " (test code)"
	case "comment":
		s *= 0.3
	}
	if s > 100 {
		s = 100
	}
	f.RiskScore = int(math.Round(s))
	f.Severity = Severity(f.RiskScore)
	f.RiskNote = strings.TrimSpace(note)
}

func weakKey(f *model.Finding) bool {
	switch f.Algorithm {
	case "RSA", "RSA-SIGNATURE", "DH", "DSA":
		return f.KeySize > 0 && f.KeySize < 2048
	case "ECDSA", "ECDH", "ECC":
		return f.KeySize > 0 && f.KeySize < 224
	}
	return false
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
