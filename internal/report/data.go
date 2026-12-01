package report

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/scan"
)

// AlgRow is one line of the algorithm inventory.
type AlgRow struct {
	Name, Status, Replacement, Note string
	Count, MaxRisk                  int
	Severity                        string
	Standards                       []kb.Standard
	Categories                      string
}

// Milestone is one regulatory date.
type Milestone struct {
	Date, Source, What string
}

// Timeline of verified milestones (see docs/STANDARDS.md for sources).
var Timeline = []Milestone{
	{"2022-05-04", "NSM-10", "US goal: mitigate as much quantum risk as feasible by 2035; annual inventories of quantum-vulnerable systems."},
	{"2022-11-18", "OMB M-23-02", "Agencies submit a prioritized cryptographic inventory to ONCD and CISA every year through 2035."},
	{"2024-08-13", "FIPS 203 / 204 / 205", "ML-KEM, ML-DSA and SLH-DSA published as final standards; NIST: \"can and should be put into use now\"."},
	{"2026-06-22", "EO 14412", "Federal HVAs/high-impact systems: PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31; CISA/NIST to define minimum CBOM elements."},
	{"2026-06", "OMB M-26-15", "Risk-prioritized migration, objective 2030-12-31; automated, continuously updated inventory feeding a CBOM; TLS 1.3 by 2030-01-02."},
	{"2026-10-27", "NIST IR 8547 (final)", "Quantum-vulnerable RSA, ECDSA, EdDSA, (EC)DH, MQV: deprecated after 2030, disallowed after 2035."},
	{"2027-01-01", "CNSA 2.0 / CNSSP 15", "National Security Systems: CNSA 2.0 required in all new acquisitions."},
	{"2030-12-31", "CNSA 2.0 / CNSSP 15", "NSS equipment that cannot support CNSA 2.0 phased out; NIST deprecation of quantum-vulnerable algorithms begins after 2030."},
	{"2031-12-31", "CNSA 2.0 / CNSSP 15", "CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) mandated for NSS."},
	{"2035", "NSM-10 / NIST IR 8547", "Quantum-vulnerable public-key algorithms disallowed under NIST standards; federal migration target."},
}

// Data is the view model for Markdown and HTML reports.
type Data struct {
	R           *scan.Result
	Algs        []AlgRow
	Top         []model.Finding
	All         []model.Finding
	Deps        []model.Finding
	Certs       []model.Finding
	Positives   []model.Finding
	Timeline    []Milestone
	StdList     []kb.Standard
	Critical    int
	High        int
	Medium      int
	Low         int
	CertsPast30 int
	Generated   string
}

// Build assembles the report view model.
func Build(r *scan.Result) Data {
	d := Data{R: r, Timeline: Timeline}
	if t, err := time.Parse(time.RFC3339, r.Generated); err == nil {
		d.Generated = t.Format("2006-01-02 15:04 UTC")
	}
	rows := map[string]*AlgRow{}
	cats := map[string]map[string]bool{}
	for _, f := range r.Findings {
		switch f.Severity {
		case "critical":
			d.Critical++
		case "high":
			d.High++
		case "medium":
			d.Medium++
		case "low":
			d.Low++
		}
		if f.Category == model.CatDependency {
			d.Deps = append(d.Deps, f)
			continue
		}
		if f.Expires != "" && f.Details["sha256"] != "" {
			d.Certs = append(d.Certs, f)
			if t, err := time.Parse(time.RFC3339, f.Expires); err == nil && t.Year() > 2030 && f.QuantumStatus == model.Vulnerable {
				d.CertsPast30++
			}
		}
		if f.QuantumStatus == model.Resistant || f.QuantumStatus == model.Hybrid {
			d.Positives = append(d.Positives, f)
		}
		a := kb.Lookup(f.Algorithm)
		row, ok := rows[a.Name+string(a.Status)]
		if !ok {
			row = &AlgRow{Name: a.Name, Status: string(f.QuantumStatus), Replacement: a.Replacement, Note: a.Note}
			for _, s := range a.Standards {
				if st, ok := kb.Standards[s]; ok {
					row.Standards = append(row.Standards, st)
				}
			}
			rows[a.Name+string(a.Status)] = row
			cats[a.Name+string(a.Status)] = map[string]bool{}
		}
		row.Count++
		cats[a.Name+string(a.Status)][string(f.Category)] = true
		if f.RiskScore > row.MaxRisk {
			row.MaxRisk = f.RiskScore
			row.Severity = f.Severity
		}
		if row.Severity == "" {
			row.Severity = f.Severity
		}
	}
	for k, row := range rows {
		var cs []string
		for c := range cats[k] {
			cs = append(cs, c)
		}
		sort.Strings(cs)
		row.Categories = strings.Join(cs, ", ")
		d.Algs = append(d.Algs, *row)
	}
	sort.Slice(d.Algs, func(i, j int) bool {
		if d.Algs[i].MaxRisk != d.Algs[j].MaxRisk {
			return d.Algs[i].MaxRisk > d.Algs[j].MaxRisk
		}
		return d.Algs[i].Count > d.Algs[j].Count
	})
	for _, f := range r.Findings {
		if f.NeedsAction() && f.Category != model.CatDependency && f.Details["context"] != "comment" {
			d.All = append(d.All, f)
			if len(d.Top) < 25 {
				d.Top = append(d.Top, f)
			}
		}
	}
	ids := make([]string, 0, len(kb.Standards))
	for id := range kb.Standards {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d.StdList = append(d.StdList, kb.Standards[id])
	}
	return d
}

// Where returns a human location string.
func Where(f model.Finding) string {
	if f.Location.File != "" {
		if f.Location.Line > 0 {
			return f.Location.File + ":" + itoa(f.Location.Line)
		}
		return f.Location.File
	}
	return f.Location.Target
}

func itoa(i int) string { return strconv.Itoa(i) }
