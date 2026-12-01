package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Forrest-Jones/shorline/internal/scan"
)

func fixtureResult(t *testing.T) *scan.Result {
	t.Helper()
	r, err := scan.Run(scan.Options{Paths: []string{filepath.Join("..", "..", "testdata", "code"), filepath.Join("..", "..", "testdata", "deps")}, IncludeTests: true, Name: "fixtures"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCBOMStructure(t *testing.T) {
	r := fixtureResult(t)
	b, err := CBOM(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Serial      string `json:"serialNumber"`
		Components  []struct {
			Type             string         `json:"type"`
			BomRef           string         `json:"bom-ref"`
			Name             string         `json:"name"`
			CryptoProperties map[string]any `json:"cryptoProperties"`
		} `json:"components"`
		Dependencies []struct {
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" || !strings.HasPrefix(doc.Serial, "urn:uuid:") {
		t.Fatalf("header %+v", doc)
	}
	refs := map[string]bool{}
	types := map[string]int{}
	for _, c := range doc.Components {
		if refs[c.BomRef] {
			t.Errorf("duplicate bom-ref %s", c.BomRef)
		}
		refs[c.BomRef] = true
		if c.Type == "cryptographic-asset" {
			types[c.CryptoProperties["assetType"].(string)]++
		} else {
			types[c.Type]++
		}
	}
	if types["algorithm"] < 15 || types["library"] < 10 {
		t.Errorf("asset counts %v", types)
	}
	for _, d := range doc.Dependencies[0].DependsOn {
		if !refs[d] {
			t.Errorf("dangling ref %s", d)
		}
	}
	if !strings.Contains(string(b), `"nistQuantumSecurityLevel": 0`) || !strings.Contains(string(b), `"occurrences"`) {
		t.Error("expected quantum level and occurrences")
	}
}

func TestSARIF(t *testing.T) {
	r := fixtureResult(t)
	b, err := SARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if doc.Version != "2.1.0" || len(run.Results) < 40 {
		t.Fatalf("version %s results %d", doc.Version, len(run.Results))
	}
	for _, res := range run.Results {
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Fatalf("ruleIndex mismatch for %s", res.RuleID)
		}
		if res.Locations[0].PhysicalLocation.Region.StartLine < 1 || res.PartialFingerprints["shorlineFingerprint/v1"] == "" {
			t.Fatalf("bad result %+v", res)
		}
		if strings.Contains(res.RuleID, "ML-KEM") {
			t.Errorf("quantum-safe finding %s should not be in SARIF", res.RuleID)
		}
	}
	for _, ru := range run.Tool.Driver.Rules {
		if ru.Properties["security-severity"] == nil {
			t.Errorf("rule %s lacks security-severity", ru.ID)
		}
	}
}

func TestMarkdownAndHTML(t *testing.T) {
	r := fixtureResult(t)
	md, err := Markdown(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# Post-Quantum Cryptography Readiness Report: fixtures", "NIST IR 8547", "Mosca", "ML-KEM-768", "| 1 |", "Cryptographic dependencies", "OMB M-23-02", "CNSA 2.0"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	h, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!doctype html>", "Inventory by algorithm", "id=\"ft\"", "FIPS 203"} {
		if !strings.Contains(string(h), want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(string(h), "<script>alert") {
		t.Error("unescaped content")
	}
}

func TestPurl(t *testing.T) {
	for _, c := range [][4]string{{"maven", "org.bouncycastle:bcprov-jdk18on", "1.80", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"}, {"npm", "@noble/post-quantum", "0.2.0", "pkg:npm/%40noble/post-quantum@0.2.0"}, {"go", "go-toolchain", "1.22", ""}} {
		if got := purl(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("purl %v = %s", c, got)
		}
	}
}
