package report

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/scan"
)

var funcs = map[string]any{
	"where": Where,
	"alg":   func(f model.Finding) string { return AlgorithmLabel(f) },
	"esc":   func(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) },
	"join":  strings.Join,
	"stdlinks": func(ids []string) string {
		var out []string
		for _, id := range ids {
			if s, ok := kb.Standards[id]; ok {
				out = append(out, fmt.Sprintf("[%s](%s)", id, s.URL))
			}
		}
		return strings.Join(out, ", ")
	},
	"stdlinksK": func(st []kb.Standard) string {
		var out []string
		for _, s := range st {
			out = append(out, fmt.Sprintf("[%s](%s)", s.ID, s.URL))
		}
		return strings.Join(out, ", ")
	},
	"upper": strings.ToUpper,
	"inc":   func(i int) int { return i + 1 },
	"pct": func(n, total int) int {
		if total == 0 {
			return 0
		}
		return n * 100 / total
	},
	"f1": func(v float64) string { return fmt.Sprintf("%.1f", v) },
	"f0": func(v float64) string { return fmt.Sprintf("%.0f", v) },
	"short": func(s string, n int) string {
		if len(s) > n {
			return s[:n] + "…"
		}
		return s
	},
	"date": func(s string) string {
		if len(s) >= 10 {
			return s[:10]
		}
		return s
	},
}

const mdTmpl = `# Post-Quantum Cryptography Readiness Report{{if .R.Name}}: {{.R.Name}}{{end}}

Generated {{.Generated}} by [Shorline](https://github.com/Forrest-Jones/shorline) v{{.R.Version}}.
{{- range $k, $v := .R.SourceInfo}}
- **{{$k}}:** {{$v}}
{{- end}}

## Executive summary

| Metric | Value |
|---|---|
| Findings needing action | **{{.R.Summary.NeedsAction}}** of {{.R.Summary.Total}} |
| Critical / High / Medium / Low | {{.Critical}} / {{.High}} / {{.Medium}} / {{.Low}} |
| Quantum readiness (crypto findings already PQC or hybrid) | **{{.R.Summary.Readiness}}%** |
| Source files / key & cert files / dependencies scanned | {{.R.Summary.FilesScanned}} / {{.R.Summary.CertFiles}} / {{.R.Summary.Dependencies}} |
| Quantum-vulnerable certificates valid past 2030 | {{.CertsPast30}} |

**Risk model (Mosca's inequality).** Data protected today by quantum-vulnerable key establishment is at risk when *shelf life (X) + migration time (Y) > time to a cryptanalytically relevant quantum computer (Z)*. This report assumes X = {{f0 .R.Risk.ShelfLifeYears}} years, Y = {{f0 .R.Risk.MigrationYears}} years, CRQC in {{.R.Risk.CRQCYear}} (Z = {{f1 .R.YearsToCRQC}} years). These are planning assumptions, not predictions; set them in ` + "`.shorline.yml`" + `.

## Regulatory timeline

| Date | Source | Requirement |
|---|---|---|
{{- range .Timeline}}
| {{.Date}} | {{.Source}} | {{.What}} |
{{- end}}

## Cryptographic inventory by algorithm

| Algorithm | Status | Occurrences | Max risk | Found in | Migrate to | Standards |
|---|---|---:|---:|---|---|---|
{{- range .Algs}}
| {{.Name}} | {{.Status}} | {{.Count}} | {{.MaxRisk}} ({{.Severity}}) | {{.Categories}} | {{esc .Replacement}} | {{stdlinksK .Standards}} |
{{- end}}

## Top priority findings

| # | Risk | Algorithm | Location | Finding | Why |
|---:|---|---|---|---|---|
{{- range $i, $f := .Top}}
| {{inc $i}} | {{$f.RiskScore}} {{$f.Severity}} | {{alg $f}} | ` + "`{{esc (where $f)}}`" + ` | {{esc $f.Title}}{{if $f.Library}} ({{$f.Library}}){{end}} | {{esc $f.RiskNote}} |
{{- end}}
{{if .R.TLS}}
## TLS endpoints

| Target | Versions | Negotiated | Group | Hybrid PQC groups |
|---|---|---|---|---|
{{- range .R.TLS}}
| {{.Target}} | {{join .Versions ", "}} | {{.NegotiatedVersion}} {{.NegotiatedCipher}} | {{.NegotiatedGroup}} | {{if .HybridGroups}}✅ {{join .HybridGroups ", "}}{{else}}❌ none{{end}}{{if .Error}} error: {{.Error}}{{end}} |
{{- end}}
{{end}}{{if .R.SSH}}
## SSH endpoints

| Target | Banner | PQC key exchange | Host key algorithms |
|---|---|---|---|
{{- range .R.SSH}}
| {{.Target}} | {{.Banner}} | {{if .PQCKex}}✅ {{join .PQCKex ", "}}{{else}}❌ none{{end}}{{if .Error}} error: {{.Error}}{{end}} | {{join .HostKeys ", "}} |
{{- end}}
{{end}}{{if .Certs}}
## Certificates

| Subject | Key | Signature | Expires | Location | Risk |
|---|---|---|---|---|---|
{{- range .Certs}}
| {{esc (short (index .Details "subject") 70)}} | {{alg .}} | {{index .Details "signatureAlgorithm"}} | {{date .Expires}}{{if index .Details "expired"}} (expired){{end}} | ` + "`{{esc (where .)}}`" + ` | {{.RiskScore}} |
{{- end}}
{{end}}{{if .Deps}}
## Cryptographic dependencies

| Package | Version | Ecosystem | PQC status | Manifest | Note |
|---|---|---|---|---|---|
{{- range .Deps}}
| {{index .Details "package"}} | {{index .Details "version"}} | {{index .Details "ecosystem"}} | {{.Title}} | ` + "`{{esc (where .)}}`" + ` | {{esc (index .Details "note")}} |
{{- end}}
{{end}}{{if .Positives}}
## Already quantum-safe

{{range .Positives}}- {{alg .}} ({{.QuantumStatus}}) at ` + "`{{where .}}`" + `
{{end}}{{end}}
## Standards cited

{{range .StdList}}- **{{.Title}}** ({{.Date}}): {{.Summary}} <{{.URL}}>
{{end}}
## Method and limitations

Shorline uses pattern-based static analysis of crypto API calls, parses certificate/key files, reads dependency manifests, and performs standard client handshakes against endpoints you list. It does not follow data flow, so key sizes and algorithms chosen at runtime may show as "unknown", and wrapper libraries may hide calls. Findings marked *test* or low confidence are down-weighted, not removed. Treat this report as the automated first pass of an inventory, to be reviewed by an engineer.
`

// Markdown renders the executive report.
func Markdown(r *scan.Result) ([]byte, error) {
	t, err := template.New("md").Funcs(funcs).Parse(mdTmpl)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = t.Execute(&b, Build(r))
	return b.Bytes(), err
}
