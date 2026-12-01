// Package depscan flags cryptography libraries in lockfiles/manifests and
// whether the pinned version supports NIST PQC (ML-KEM / ML-DSA).
package depscan

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
)

// Dep is a parsed dependency.
type Dep struct {
	Ecosystem, Name, Version, File string
	Line                           int
}

var manifestNames = map[string]bool{"go.mod": true, "go.sum": true, "package.json": true, "package-lock.json": true, "pom.xml": true, "Cargo.lock": true, "Cargo.toml": true,
	"poetry.lock": true, "Pipfile.lock": true, "pyproject.toml": true, "build.gradle": true, "build.gradle.kts": true, "packages.config": true, "uv.lock": true}

// IsManifest reports whether a file name is a supported manifest or lockfile.
func IsManifest(name string) bool {
	b := filepath.Base(name)
	if manifestNames[b] || strings.HasSuffix(b, ".csproj") {
		return true
	}
	return strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt")
}

// ScanDir finds manifests under root.
func ScanDir(root string, skip map[string]bool, exclude ...func(string) bool) ([]model.Finding, []Dep, error) {
	ex := func(string) bool { return false }
	if len(exclude) > 0 && exclude[0] != nil {
		ex = exclude[0]
	}
	var deps []Dep
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if p != root && (skip[d.Name()] || ex(rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !IsManifest(p) || ex(rel) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		deps = append(deps, Parse(filepath.ToSlash(rel), data)...)
		return nil
	})
	return Evaluate(deps), deps, err
}

var (
	reGoDirective = regexp.MustCompile(`^go\s+(\d+\.\d+(?:\.\d+)?)`)
	reGoReq       = regexp.MustCompile(`^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.\-+]+)`)
	reGoSum       = regexp.MustCompile(`^([\w.\-/~]+)\s+(v[^/\s]+?)(?:/go\.mod)?\s+h1:`)
	reReq         = regexp.MustCompile(`^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:==|>=|~=|<=|>|<|!=|===)?\s*([0-9][\w.\-*]*)?`)
	rePyprojDep   = regexp.MustCompile(`"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[<>=~!]=?\s*([0-9][\w.\-*]*))?`)
	reTomlName    = regexp.MustCompile(`^name\s*=\s*"([^"]+)"`)
	reTomlVer     = regexp.MustCompile(`^version\s*=\s*"([^"]+)"`)
	reCargoDep    = regexp.MustCompile(`^([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]+)"|\{.*?version\s*=\s*"([^"]+)")`)
	rePomDep      = regexp.MustCompile(`(?s)<dependency>\s*(.*?)</dependency>`)
	rePomField    = func(f string) *regexp.Regexp { return regexp.MustCompile(`<` + f + `>\s*([^<\s]+)\s*</` + f + `>`) }
	reGradle      = regexp.MustCompile(`['"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['"]`)
	reCsproj      = regexp.MustCompile(`<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"`)
	rePkgConfig   = regexp.MustCompile(`<package\s+id="([^"]+)"\s+version="([^"]+)"`)
)

func lineAt(data []byte, needle string) int {
	i := bytes.Index(data, []byte(needle))
	if i < 0 {
		return 0
	}
	return bytes.Count(data[:i], []byte("\n")) + 1
}

// Parse extracts dependencies from one manifest.
func Parse(path string, data []byte) []Dep {
	b := filepath.Base(path)
	var out []Dep
	add := func(eco, name, ver string, line int) {
		out = append(out, Dep{Ecosystem: eco, Name: name, Version: strings.TrimPrefix(ver, "v"), File: path, Line: line})
	}
	lines := strings.Split(string(data), "\n")
	switch {
	case b == "go.mod":
		inReq := false
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if m := reGoDirective.FindStringSubmatch(t); m != nil {
				add("go", "go-toolchain", m[1], i+1)
				continue
			}
			if strings.HasPrefix(t, "require (") {
				inReq = true
				continue
			}
			if inReq && t == ")" {
				inReq = false
				continue
			}
			if inReq || strings.HasPrefix(t, "require ") {
				if m := reGoReq.FindStringSubmatch(t); m != nil {
					add("go", m[1], m[2], i+1)
				}
			}
		}
	case b == "go.sum":
		seen := map[string]bool{}
		for i, l := range lines {
			if m := reGoSum.FindStringSubmatch(l); m != nil && !seen[m[1]+m[2]] {
				seen[m[1]+m[2]] = true
				add("go", m[1], m[2], i+1)
			}
		}
	case strings.HasPrefix(b, "requirements"):
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
				continue
			}
			if m := reReq.FindStringSubmatch(t); m != nil {
				name := m[1]
				if j := strings.Index(name, "["); j > 0 {
					name = name[:j]
				}
				add("pypi", name, m[2], i+1)
			}
		}
	case b == "pyproject.toml":
		in := false
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "dependencies") || strings.HasPrefix(t, "[tool.poetry.dependencies]") || strings.Contains(t, "-dependencies") {
				in = true
			} else if strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "[tool.poetry") {
				in = false
			}
			if !in {
				continue
			}
			if strings.Contains(t, "\"") {
				for _, m := range rePyprojDep.FindAllStringSubmatch(t, -1) {
					add("pypi", m[1], m[2], i+1)
				}
			} else if m := reCargoDep.FindStringSubmatch(t); m != nil {
				add("pypi", m[1], strings.TrimLeft(m[2]+m[3], "^~>=<"), i+1)
			}
		}
	case b == "poetry.lock" || b == "Cargo.lock" || b == "uv.lock":
		eco := map[string]string{"poetry.lock": "pypi", "uv.lock": "pypi", "Cargo.lock": "cargo"}[b]
		name, ln := "", 0
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "[[package]]") {
				name = ""
			}
			if m := reTomlName.FindStringSubmatch(t); m != nil {
				name, ln = m[1], i+1
			} else if m := reTomlVer.FindStringSubmatch(t); m != nil && name != "" {
				add(eco, name, m[1], ln)
				name = ""
			}
		}
	case b == "Cargo.toml":
		in := false
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "[") {
				in = strings.Contains(t, "dependencies")
				continue
			}
			if in {
				if m := reCargoDep.FindStringSubmatch(t); m != nil {
					add("cargo", m[1], strings.TrimLeft(m[2]+m[3], "^~>=<"), i+1)
				}
			}
		}
	case b == "Pipfile.lock":
		var pf map[string]map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(data, &pf) == nil {
			for _, sec := range []string{"default", "develop"} {
				for n, v := range pf[sec] {
					add("pypi", n, strings.TrimLeft(v.Version, "=<>~"), lineAt(data, `"`+n+`"`))
				}
			}
		}
	case b == "package.json":
		var pj map[string]json.RawMessage
		if json.Unmarshal(data, &pj) == nil {
			for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
				var m map[string]string
				if json.Unmarshal(pj[sec], &m) == nil {
					for n, v := range m {
						add("npm", n, strings.TrimLeft(v, "^~>=< "), lineAt(data, `"`+n+`"`))
					}
				}
			}
		}
	case b == "package-lock.json":
		var pl struct {
			Packages map[string]struct {
				Version string `json:"version"`
			} `json:"packages"`
			Dependencies map[string]struct {
				Version string `json:"version"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(data, &pl) == nil {
			for k, v := range pl.Packages {
				if k == "" {
					continue
				}
				n := k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
				add("npm", n, v.Version, lineAt(data, `"`+k+`"`))
			}
			if len(pl.Packages) == 0 {
				for n, v := range pl.Dependencies {
					add("npm", n, v.Version, lineAt(data, `"`+n+`"`))
				}
			}
		}
	case b == "pom.xml":
		g, a2, v := rePomField("groupId"), rePomField("artifactId"), rePomField("version")
		for _, m := range rePomDep.FindAllStringSubmatchIndex(string(data), -1) {
			blk := string(data[m[2]:m[3]])
			gm, am, vm := g.FindStringSubmatch(blk), a2.FindStringSubmatch(blk), v.FindStringSubmatch(blk)
			if gm == nil || am == nil {
				continue
			}
			ver := ""
			if vm != nil {
				ver = vm[1]
			}
			add("maven", gm[1]+":"+am[1], ver, bytes.Count(data[:m[0]], []byte("\n"))+1)
		}
	case strings.HasPrefix(b, "build.gradle"):
		for i, l := range lines {
			for _, m := range reGradle.FindAllStringSubmatch(l, -1) {
				add("maven", m[1]+":"+m[2], m[3], i+1)
			}
		}
	case strings.HasSuffix(b, ".csproj"):
		for _, m := range reCsproj.FindAllStringSubmatchIndex(string(data), -1) {
			add("nuget", string(data[m[2]:m[3]]), string(data[m[4]:m[5]]), bytes.Count(data[:m[0]], []byte("\n"))+1)
		}
	case b == "packages.config":
		for _, m := range rePkgConfig.FindAllStringSubmatchIndex(string(data), -1) {
			add("nuget", string(data[m[2]:m[3]]), string(data[m[4]:m[5]]), bytes.Count(data[:m[0]], []byte("\n"))+1)
		}
	}
	return out
}

func normalize(eco, n string) string {
	n = strings.ToLower(n)
	if eco == "pypi" {
		n = strings.ReplaceAll(n, "_", "-")
	}
	if eco == "go" {
		// strip /vN major suffix
		if i := strings.LastIndex(n, "/v"); i > 0 {
			if _, err := strconv.Atoi(n[i+2:]); err == nil {
				n = n[:i]
			}
		}
	}
	return n
}

// Find returns the KB entry for a dependency.
func Find(d Dep) (Lib, bool) {
	n := normalize(d.Ecosystem, d.Name)
	for _, l := range Libs {
		if l.Ecosystem == d.Ecosystem && strings.ToLower(l.Name) == n {
			return l, true
		}
	}
	return Lib{}, false
}

// CompareVersions compares dotted numeric versions (pre-release suffixes ignored). Returns -1, 0, 1.
func CompareVersions(a, b string) int {
	pa, pb := vparts(a), vparts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func vparts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	var out []int
	for _, p := range strings.Split(v, ".") {
		j := 0
		for j < len(p) && p[j] >= '0' && p[j] <= '9' {
			j++
		}
		n, _ := strconv.Atoi(p[:j])
		out = append(out, n)
		if j < len(p) {
			break
		}
	}
	return out
}

// Evaluate converts dependencies into findings (crypto libraries only).
func Evaluate(deps []Dep) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, d := range deps {
		lib, ok := Find(d)
		if !ok {
			continue
		}
		key := d.File + d.Ecosystem + d.Name + d.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		an, title := "LIB-REVIEW", "Crypto library: "+d.Name
		note := lib.Note
		switch lib.Kind {
		case "pqc":
			an, title = "LIB-PQC", "Post-quantum-capable library: "+d.Name
		case "classical":
			an, title = "LIB-CLASSICAL", "Classical-only crypto library: "+d.Name
		case "conditional":
			if d.Version != "" && !strings.ContainsAny(d.Version, "$*{") && CompareVersions(d.Version, lib.MinVersion) >= 0 {
				an, title = "LIB-PQC", d.Name+" "+d.Version+" supports PQC (>= "+lib.MinVersion+")"
			} else if d.Version == "" || strings.ContainsAny(d.Version, "$*{") {
				an, title = "LIB-REVIEW", d.Name+" version unresolved; PQC needs >= "+lib.MinVersion
			} else {
				an, title = "LIB-UPGRADE", d.Name+" "+d.Version+" predates PQC support; upgrade to >= "+lib.MinVersion
			}
		}
		if d.Name == "go-toolchain" {
			title = strings.Replace(title, "go-toolchain", "Go toolchain (go directive)", 1)
		}
		a := kb.Lookup(an)
		rep := a.Replacement
		if lib.Kind == "conditional" {
			rep = "Upgrade " + d.Name + " to >= " + lib.MinVersion + " and adopt ML-KEM/ML-DSA"
		}
		f := model.Finding{RuleID: "DEP-" + strings.TrimPrefix(an, "LIB-"), Category: model.CatDependency, Title: title, Algorithm: an, Primitive: "other",
			Library: d.Name, Language: d.Ecosystem, Confidence: "high", QuantumStatus: a.Status, Replacement: rep, Standards: a.Standards,
			Location: model.Location{File: d.File, Line: d.Line}, Snippet: d.Name + "@" + d.Version,
			Details: map[string]string{"package": d.Name, "version": d.Version, "ecosystem": d.Ecosystem, "note": note, "source": lib.Source, "minPQCVersion": lib.MinVersion}}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}
