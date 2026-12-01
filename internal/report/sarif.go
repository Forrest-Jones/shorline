// Package report renders scan results as SARIF, CycloneDX 1.6 CBOM, Markdown and HTML.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/scan"
)

const repoURL = "https://github.com/Forrest-Jones/shorline"

func level(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

// SARIF renders SARIF 2.1.0 for GitHub code scanning. Only file-located findings
// that need action are included (network findings have no source location).
func SARIF(r *scan.Result) ([]byte, error) {
	type msg struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown,omitempty"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription msg            `json:"shortDescription"`
		FullDescription  msg            `json:"fullDescription"`
		Help             msg            `json:"help"`
		HelpURI          string         `json:"helpUri"`
		Properties       map[string]any `json:"properties"`
		DefaultConfig    map[string]any `json:"defaultConfiguration"`
	}
	rules := map[string]*rule{}
	var order []string
	var results []map[string]any
	maxScore := map[string]int{}
	for _, f := range r.Findings {
		if f.Location.File == "" || !f.NeedsAction() {
			continue
		}
		a := kb.Lookup(f.Algorithm)
		id := f.RuleID + "/" + f.Algorithm
		ru, ok := rules[id]
		if !ok {
			var stds []string
			for _, s := range f.Standards {
				if st, ok := kb.Standards[s]; ok {
					stds = append(stds, fmt.Sprintf("- [%s](%s): %s", st.Title, st.URL, st.Summary))
				}
			}
			help := fmt.Sprintf("**%s** is %s.\n\n%s\n\n**Replace with:** %s\n\n**Standards:**\n%s", a.Name, f.QuantumStatus, a.Note, f.Replacement, strings.Join(stds, "\n"))
			ru = &rule{ID: id, Name: strings.ReplaceAll(f.Title, " ", ""),
				ShortDescription: msg{Text: fmt.Sprintf("%s: %s (%s)", f.Title, a.Name, f.QuantumStatus)},
				FullDescription:  msg{Text: strings.TrimSpace(a.Note + " Replace with: " + f.Replacement)},
				Help:             msg{Text: help, Markdown: help}, HelpURI: repoURL + "/blob/main/docs/RULES.md",
				Properties:    map[string]any{"tags": []string{"security", "cryptography", "post-quantum", string(f.QuantumStatus)}, "precision": map[string]string{"high": "high", "medium": "medium", "low": "low"}[f.Confidence], "security-severity": fmt.Sprintf("%.1f", float64(f.RiskScore)/10)},
				DefaultConfig: map[string]any{"level": level(f.Severity)}}
			rules[id] = ru
			order = append(order, id)
		}
		if f.RiskScore > maxScore[id] {
			maxScore[id] = f.RiskScore
			ru.Properties["security-severity"] = fmt.Sprintf("%.1f", float64(f.RiskScore)/10)
			ru.DefaultConfig["level"] = level(f.Severity)
		}
		text := fmt.Sprintf("%s: %s", f.Title, a.Name)
		if f.KeySize > 0 {
			text += fmt.Sprintf(" (%d-bit)", f.KeySize)
		}
		text += fmt.Sprintf(". Risk %d/100 (%s). %s Replace with: %s", f.RiskScore, f.Severity, f.RiskNote, f.Replacement)
		region := map[string]any{"startLine": max(1, f.Location.Line)}
		if f.Location.Column > 0 {
			region["startColumn"] = f.Location.Column
		}
		results = append(results, map[string]any{
			"ruleId": id, "level": level(f.Severity), "message": msg{Text: text},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": f.Location.File, "uriBaseId": "%SRCROOT%"}, "region": region}}},
			"partialFingerprints": map[string]string{"shorlineFingerprint/v1": f.Fingerprint},
			"properties":          map[string]any{"algorithm": a.Name, "keySize": f.KeySize, "quantumStatus": f.QuantumStatus, "riskScore": f.RiskScore, "category": f.Category, "library": f.Library, "confidence": f.Confidence},
		})
	}
	sort.Strings(order)
	var rl []rule
	idx := map[string]int{}
	for i, id := range order {
		rl = append(rl, *rules[id])
		idx[id] = i
	}
	for _, res := range results {
		res["ruleIndex"] = idx[res["ruleId"].(string)]
	}
	if results == nil {
		results = []map[string]any{}
	}
	if rl == nil {
		rl = []rule{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":       map[string]any{"driver": map[string]any{"name": "Shorline", "version": r.Version, "semanticVersion": r.Version, "informationUri": repoURL, "rules": rl}},
			"results":    results,
			"properties": map[string]any{"crqcYear": r.Risk.CRQCYear, "shelfLifeYears": r.Risk.ShelfLifeYears, "migrationYears": r.Risk.MigrationYears},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// JSON renders the native result.
func JSON(r *scan.Result) ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

var _ = model.CatCode
