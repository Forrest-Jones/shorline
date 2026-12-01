// Package codescan finds cryptographic API usage in source code.
package codescan

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
)

// Extensions maps file extensions to languages.
var Extensions = map[string]string{
	".py": "python", ".pyi": "python",
	".go":   "go",
	".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript",
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".m": "c", ".mm": "c",
	".cs": "csharp",
	".rs": "rust",
}

// SkipDirs are never descended into.
var SkipDirs = map[string]bool{".git": true, "node_modules": true, ".hg": true, ".svn": true, "__pycache__": true, ".venv": true, "venv": true, ".tox": true, "dist": true, "build": true, "target": true, ".idea": true, ".gradle": true, "vendor": true}

// Options control a code scan.
type Options struct {
	IncludeTests bool // include files under test/ spec/ dirs and *_test.* files (default true via CLI)
	MaxFileBytes int64
	Exclude      []string // glob patterns matched against the relative path
}

var (
	sizeRe   = regexp.MustCompile(`(?i)(?:key_?size|modulusLength|modulus_length|bits|initialize|keySize|dwKeySize)\s*[=:(,]\s*(\d{3,5})\b`)
	jwtCurve = regexp.MustCompile(`^ES(256|384|512)$`)
	curveRe  = regexp.MustCompile(`(?i)\b(secp256r1|prime256v1|p-?256|nistp256|secp384r1|p-?384|nistp384|secp521r1|p-?521|nistp521|secp256k1|brainpoolP\d+r1|curve25519|ed25519|x25519|ed448|x448)\b`)
)

// IsTestPath reports whether a path looks like test code.
func IsTestPath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(l)
	if strings.Contains(base, "_test.") || strings.HasPrefix(base, "test_") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
		return true
	}
	orig := filepath.Base(filepath.ToSlash(p))
	stem := strings.TrimSuffix(orig, filepath.Ext(orig))
	if strings.HasSuffix(stem, "Test") || strings.HasSuffix(stem, "Tests") || strings.HasSuffix(stem, "_tests") {
		return true
	}
	for _, seg := range strings.Split(l, "/") {
		switch seg {
		case "test", "tests", "testing", "spec", "__tests__", "testdata", "fixtures":
			return true
		}
	}
	return false
}

func isComment(line, lang string) bool {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
		return lang != "python"
	}
	if strings.HasPrefix(t, "#") {
		return lang == "python"
	}
	return false
}

// ScanDir walks root and returns findings with paths relative to root.
func ScanDir(root string, opt Options) ([]model.Finding, int, error) {
	if opt.MaxFileBytes == 0 {
		opt.MaxFileBytes = 2 << 20
	}
	var out []model.Finding
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if p != root && (SkipDirs[d.Name()] || Excluded(rel, opt.Exclude)) {
				return filepath.SkipDir
			}
			return nil
		}
		if Excluded(rel, opt.Exclude) {
			return nil
		}
		lang, ok := Extensions[strings.ToLower(filepath.Ext(p))]
		if !ok {
			return nil
		}
		if !opt.IncludeTests && IsTestPath(rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > opt.MaxFileBytes {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return nil
		}
		files++
		out = append(out, ScanSource(filepath.ToSlash(rel), lang, data)...)
		return nil
	})
	return out, files, err
}

// ScanSource scans one file's contents.
func ScanSource(path, lang string, data []byte) []model.Finding {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	test := IsTestPath(path)
	seen := map[string]bool{}
	var out []model.Finding
	for i, line := range lines {
		if len(line) > 4000 { // minified bundles
			continue
		}
		for _, rule := range Rules {
			if len(rule.Langs) > 0 && rule.Langs[0] != lang {
				continue
			}
			for _, m := range rule.Re.FindAllStringSubmatchIndex(line, -1) {
				groups := submatches(line, m)
				algs := rule.Algs
				if rule.Map != nil && rule.MapGroup < len(groups) {
					algs = rule.Map(groups[rule.MapGroup])
				}
				for _, an := range algs {
					if an == "" {
						continue
					}
					key := strconv.Itoa(i) + an
					if seen[key] {
						continue
					}
					seen[key] = true
					f := build(rule, an, path, lang, lines, i, m[0], groups)
					if test {
						f.Details["context"] = "test"
					}
					if isComment(line, lang) {
						f.Confidence = "low"
						f.Details["context"] = "comment"
					}
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func submatches(s string, m []int) []string {
	g := make([]string, len(m)/2)
	for i := 0; i < len(m)/2; i++ {
		if m[2*i] >= 0 {
			g[i] = s[m[2*i]:m[2*i+1]]
		}
	}
	return g
}

func window(lines []string, i, n int) string {
	end := i + n + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[i:end], "\n")
}

func build(rule Rule, an, path, lang string, lines []string, i, col int, groups []string) model.Finding {
	alg := kb.Lookup(an)
	f := model.Finding{
		RuleID: rule.ID, Category: model.CatCode, Title: rule.Title, Algorithm: an, Primitive: alg.Primitive,
		Library: rule.Library, Language: lang, Confidence: rule.Confidence, QuantumStatus: alg.Status,
		Replacement: alg.Replacement, Standards: alg.Standards,
		Location: model.Location{File: path, Line: i + 1, Column: col + 1},
		Snippet:  strings.TrimSpace(trunc(lines[i], 200)),
		Details:  map[string]string{},
	}
	if rule.SizeGroup > 0 && rule.SizeGroup < len(groups) {
		f.KeySize, _ = strconv.Atoi(groups[rule.SizeGroup])
	}
	switch an {
	case "RSA", "RSA-SIGNATURE", "DH", "DSA":
		if f.KeySize == 0 {
			if m := sizeRe.FindStringSubmatch(window(lines, i, 3)); m != nil {
				f.KeySize, _ = strconv.Atoi(m[1])
			}
		}
	case "ECC", "ECDSA", "ECDH", "EdDSA", "X25519":
		c := ""
		if rule.CurveGroup > 0 && rule.CurveGroup < len(groups) {
			c = groups[rule.CurveGroup]
		}
		if m := jwtCurve.FindStringSubmatch(c); m != nil {
			c = map[string]string{"256": "P-256", "384": "P-384", "512": "P-521"}[m[1]]
		}
		if c == "" {
			for _, g := range groups[1:] {
				if curveRe.MatchString(g) {
					c = curveRe.FindString(g)
					break
				}
				if m := jwtCurve.FindStringSubmatch(g); m != nil && an == "ECDSA" {
					c = map[string]string{"256": "P-256", "384": "P-384", "512": "P-521"}[m[1]]
					break
				}
			}
		}
		if c == "" {
			edwards := an == "EdDSA" || an == "X25519"
			for _, m := range curveRe.FindAllStringSubmatch(window(lines, i, 1), -1) {
				l := strings.ToLower(m[1])
				isEd := strings.Contains(l, "25519") || strings.Contains(l, "448")
				if isEd == edwards {
					c = m[1]
					break
				}
			}
		}
		if c != "" {
			f.Curve = NormalizeCurve(c)
			f.KeySize = curveBits(c)
		}
		if an == "EdDSA" && f.KeySize == 0 {
			f.KeySize, f.Curve = 255, "Ed25519"
		}
		if an == "X25519" && f.KeySize == 0 {
			f.KeySize, f.Curve = 255, "X25519"
		}
	}
	if an == "Hardcoded-Private-Key" {
		f.Snippet = "-----BEGIN ... PRIVATE KEY----- (redacted)"
	}
	f.ComputeFingerprint()
	return f
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
