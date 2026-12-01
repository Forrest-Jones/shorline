package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"github.com/Forrest-Jones/shorline/internal/scan"
)

type prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type component struct {
	Type             string         `json:"type"`
	BomRef           string         `json:"bom-ref"`
	Name             string         `json:"name"`
	Version          string         `json:"version,omitempty"`
	Purl             string         `json:"purl,omitempty"`
	Description      string         `json:"description,omitempty"`
	CryptoProperties map[string]any `json:"cryptoProperties,omitempty"`
	Evidence         map[string]any `json:"evidence,omitempty"`
	Properties       []prop         `json:"properties,omitempty"`
}

func slug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func cryptoFunctions(prim string) []string {
	switch prim {
	case "pke", "block-cipher", "stream-cipher", "ae":
		return []string{"encrypt", "decrypt"}
	case "signature":
		return []string{"sign", "verify"}
	case "key-agree":
		return []string{"keygen", "keyderive"}
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "hash":
		return []string{"digest"}
	}
	return []string{"unknown"}
}

// AlgorithmLabel is the display name for an algorithm asset.
func AlgorithmLabel(f model.Finding) string {
	a := kb.Lookup(f.Algorithm)
	name := a.Name
	switch {
	case f.Curve != "" && !strings.Contains(strings.ToUpper(name), strings.ToUpper(f.Curve)):
		name += "-" + f.Curve
	case f.KeySize > 0 && (a.Primitive == "pke" || a.Primitive == "signature" || a.Primitive == "key-agree" || f.Algorithm == "DH"):
		name += fmt.Sprintf("-%d", f.KeySize)
	}
	return name
}

// CBOM renders a CycloneDX 1.6 cryptographic bill of materials.
func CBOM(r *scan.Result) ([]byte, error) {
	algs := map[string]*component{}
	maxRisk := map[string]int{}
	var comps []*component
	var order []string
	algRef := func(f model.Finding) string {
		a := kb.Lookup(f.Algorithm)
		label := AlgorithmLabel(f)
		ref := "crypto/algorithm/" + slug(label) + "@" + a.OID
		if a.OID == "" {
			ref = "crypto/algorithm/" + slug(label)
		}
		c, ok := algs[ref]
		if !ok {
			ap := map[string]any{"primitive": a.Primitive, "executionEnvironment": "software-plain-ram", "implementationPlatform": "unknown",
				"certificationLevel": []string{"none"}, "cryptoFunctions": cryptoFunctions(a.Primitive), "nistQuantumSecurityLevel": a.NISTQuantumLevel}
			if f.KeySize > 0 {
				ap["parameterSetIdentifier"] = fmt.Sprint(f.KeySize)
			}
			if f.Curve != "" {
				ap["curve"] = f.Curve
			}
			if cb := kb.ClassicalBits(f.Algorithm, f.KeySize); cb > 0 {
				ap["classicalSecurityLevel"] = cb
			}
			cp := map[string]any{"assetType": "algorithm", "algorithmProperties": ap}
			if a.OID != "" {
				cp["oid"] = a.OID
			}
			c = &component{Type: "cryptographic-asset", BomRef: ref, Name: label, CryptoProperties: cp,
				Evidence:    map[string]any{"occurrences": []occurrence{}},
				Description: strings.TrimSpace(a.Note),
				Properties: []prop{{"shorline:quantumStatus", string(a.Status)}, {"shorline:replacement", a.Replacement},
					{"shorline:standards", strings.Join(a.Standards, ",")}}}
			algs[ref] = c
			order = append(order, ref)
		}
		if f.RiskScore > maxRisk[ref] {
			maxRisk[ref] = f.RiskScore
		}
		return ref
	}
	addOcc := func(ref string, f model.Finding) {
		c := algs[ref]
		occ := c.Evidence["occurrences"].([]occurrence)
		if len(occ) >= 500 {
			return
		}
		loc := f.Location.File
		if loc == "" {
			loc = f.Location.Target
		}
		occ = append(occ, occurrence{Location: loc, Line: f.Location.Line, Symbol: f.Library, AdditionalContext: f.RuleID + ": " + f.Snippet})
		c.Evidence["occurrences"] = occ
	}
	certs := map[string]bool{}
	keys := 0
	var libs []*component
	libSeen := map[string]bool{}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Algorithm, "LIB-") {
			key := f.Details["ecosystem"] + f.Details["package"] + f.Details["version"]
			if libSeen[key] {
				continue
			}
			libSeen[key] = true
			lc := &component{Type: "library", BomRef: "lib/" + slug(f.Details["ecosystem"]+"-"+f.Details["package"]+"-"+f.Details["version"]), Name: f.Details["package"], Version: f.Details["version"],
				Purl:        purl(f.Details["ecosystem"], f.Details["package"], f.Details["version"]),
				Description: f.Details["note"],
				Properties:  []prop{{"shorline:pqcStatus", f.Algorithm}, {"shorline:quantumStatus", string(f.QuantumStatus)}, {"shorline:manifest", f.Location.File}}}
			if lc.Version == "" {
				lc.Properties = append(lc.Properties, prop{"shorline:versionUnresolved", "true"})
			}
			libs = append(libs, lc)
			continue
		}
		if f.Algorithm == "Unknown" || f.Algorithm == "Hardcoded-Private-Key" {
			continue
		}
		ref := algRef(f)
		switch {
		case (f.Category == model.CatCert || strings.HasPrefix(f.RuleID, "NET-CERT")) && f.Details["sha256"] != "" && f.RuleID != "CERT-WEAK-SIGHASH":
			if certs[f.Details["sha256"]] {
				addOcc(ref, f)
				continue
			}
			certs[f.Details["sha256"]] = true
			sigRef := algRef(model.Finding{Algorithm: sigAlg(f.Details["signatureAlgorithm"])})
			loc := f.Location.File
			if loc == "" {
				loc = f.Location.Target
			}
			keyRef := "crypto/key/" + f.Details["sha256"][:16]
			comps = append(comps, &component{Type: "cryptographic-asset", BomRef: keyRef, Name: "subject public key: " + AlgorithmLabel(f),
				CryptoProperties: map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": ref, "size": f.KeySize}}})
			cp := map[string]any{"assetType": "certificate", "certificateProperties": map[string]any{
				"subjectName": f.Details["subject"], "issuerName": f.Details["issuer"], "notValidBefore": f.Details["notBefore"], "notValidAfter": f.Details["notAfter"],
				"signatureAlgorithmRef": sigRef, "subjectPublicKeyRef": keyRef, "certificateFormat": "X.509", "certificateExtension": strings.ToLower(f.Details["format"])}}
			comps = append(comps, &component{Type: "cryptographic-asset", BomRef: "crypto/certificate/" + f.Details["sha256"][:24], Name: f.Title, CryptoProperties: cp,
				Evidence:   map[string]any{"occurrences": []occurrence{{Location: loc, Line: f.Location.Line}}},
				Properties: []prop{{"shorline:quantumStatus", string(f.QuantumStatus)}, {"shorline:riskScore", fmt.Sprint(f.RiskScore)}, {"shorline:sha256", f.Details["sha256"]}}})
			addOcc(ref, f)
		case f.Category == model.CatKey || (f.Details["sshKeyType"] != ""):
			keys++
			t := f.Details["material"]
			if t != "private-key" && t != "public-key" {
				t = "public-key"
			}
			loc := f.Location.File
			if loc == "" {
				loc = f.Location.Target
			}
			comps = append(comps, &component{Type: "cryptographic-asset", BomRef: fmt.Sprintf("crypto/key/%s", f.Fingerprint), Name: t + ": " + AlgorithmLabel(f),
				CryptoProperties: map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": map[string]any{"type": t, "algorithmRef": ref, "size": f.KeySize}},
				Evidence:         map[string]any{"occurrences": []occurrence{{Location: loc, Line: f.Location.Line}}},
				Properties:       []prop{{"shorline:quantumStatus", string(f.QuantumStatus)}, {"shorline:riskScore", fmt.Sprint(f.RiskScore)}}})
			addOcc(ref, f)
		default:
			addOcc(ref, f)
		}
	}
	// Protocols.
	for _, t := range r.TLS {
		if t.Error != "" {
			continue
		}
		suites := []map[string]any{}
		for _, cs := range append([]string{t.NegotiatedCipher}, t.TLS12Ciphers...) {
			if cs != "" {
				suites = append(suites, map[string]any{"name": cs, "identifiers": []string{cs}})
			}
		}
		groups := append([]string{t.NegotiatedGroup}, t.HybridGroups...)
		comps = append(comps, &component{Type: "cryptographic-asset", BomRef: "crypto/protocol/tls/" + slug(t.Target), Name: "TLS " + t.Target,
			CryptoProperties: map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{"type": "tls", "version": strings.TrimPrefix(t.NegotiatedVersion, "TLS "), "cipherSuites": suites}},
			Properties: []prop{{"shorline:versions", strings.Join(t.Versions, ",")}, {"shorline:keyExchangeGroups", strings.Join(groups, ",")},
				{"shorline:hybridPQC", fmt.Sprint(len(t.HybridGroups) > 0)}}})
	}
	for _, s := range r.SSH {
		if s.Error != "" {
			continue
		}
		comps = append(comps, &component{Type: "cryptographic-asset", BomRef: "crypto/protocol/ssh/" + slug(s.Target), Name: "SSH " + s.Target,
			CryptoProperties: map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{"type": "ssh", "version": "2.0",
				"cipherSuites": []map[string]any{{"name": "kex", "identifiers": s.Kex}, {"name": "host-key", "identifiers": s.HostKeys}, {"name": "cipher", "identifiers": s.Ciphers}}}},
			Properties: []prop{{"shorline:banner", s.Banner}, {"shorline:pqcKex", strings.Join(s.PQCKex, ",")}, {"shorline:hybridPQC", fmt.Sprint(len(s.PQCKex) > 0)}}})
	}
	sort.Strings(order)
	var all []*component
	for _, ref := range order {
		c := algs[ref]
		c.Properties = append(c.Properties, prop{"shorline:maxRiskScore", fmt.Sprint(maxRisk[ref])},
			prop{"shorline:occurrenceCount", fmt.Sprint(len(c.Evidence["occurrences"].([]occurrence)))})
		all = append(all, c)
	}
	seenRef := map[string]bool{}
	for _, c := range append(comps, libs...) {
		if !seenRef[c.BomRef] {
			seenRef[c.BomRef] = true
			all = append(all, c)
		}
	}
	name := r.Name
	if name == "" {
		name = "scanned-project"
	}
	meta := map[string]any{
		"timestamp": r.Generated,
		"tools":     map[string]any{"components": []map[string]any{{"type": "application", "name": "Shorline", "version": r.Version, "externalReferences": []map[string]string{{"type": "vcs", "url": repoURL}}}}},
		"component": map[string]any{"type": "application", "bom-ref": "root", "name": name},
		"properties": []prop{{"shorline:crqcYear", fmt.Sprint(r.Risk.CRQCYear)}, {"shorline:shelfLifeYears", fmt.Sprint(r.Risk.ShelfLifeYears)},
			{"shorline:migrationYears", fmt.Sprint(r.Risk.MigrationYears)}, {"shorline:readinessPercent", fmt.Sprint(r.Summary.Readiness)}},
	}
	for k, v := range r.SourceInfo {
		meta["properties"] = append(meta["properties"].([]prop), prop{"shorline:source:" + k, v})
	}
	if all == nil {
		all = []*component{}
	}
	var refs []string
	for _, c := range all {
		refs = append(refs, c.BomRef)
	}
	doc := map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid4(),
		"version":      1,
		"metadata":     meta,
		"components":   all,
		"dependencies": []map[string]any{{"ref": "root", "dependsOn": dedupe(refs)}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func sigAlg(s string) string {
	switch {
	case strings.Contains(s, "ECDSA"):
		return "ECDSA"
	case strings.Contains(s, "RSA"):
		return "RSA-SIGNATURE"
	case strings.Contains(s, "Ed25519"):
		return "EdDSA"
	case strings.Contains(s, "DSA"):
		return "DSA"
	}
	return "Unknown"
}

func purl(eco, name, ver string) string {
	t := map[string]string{"go": "golang", "pypi": "pypi", "npm": "npm", "maven": "maven", "cargo": "cargo", "nuget": "nuget"}[eco]
	if t == "" || name == "go-toolchain" {
		return ""
	}
	n := name
	if eco == "maven" {
		n = strings.Replace(name, ":", "/", 1)
	}
	if eco == "npm" && strings.HasPrefix(n, "@") {
		n = "%40" + n[1:]
	}
	p := "pkg:" + t + "/" + n
	if ver != "" {
		p += "@" + ver
	}
	return p
}
