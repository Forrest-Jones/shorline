package report

import (
	"bytes"
	"html/template"

	"github.com/Forrest-Jones/shorline/internal/scan"
)

const htmlTmpl = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PQC Readiness Report{{if .R.Name}} · {{.R.Name}}{{end}}</title>
<style>
:root{--bg:#0b1020;--panel:#121a2f;--line:#24304f;--text:#e6ebf5;--mut:#93a0bd;--crit:#ff4d6d;--high:#ff8f3d;--med:#f7c948;--low:#4dabf7;--info:#7c8aa5;--ok:#2fd39a;--acc:#8b7bff}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1180px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.mut{color:var(--mut)}a{color:#9db4ff}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
.card .n{font-size:30px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;margin:14px 0 4px;background:var(--line)}
.bar span{display:block;height:100%}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#0b1020}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.st{font-size:12px;padding:1px 7px;border-radius:6px;border:1px solid var(--line);white-space:nowrap}
.st.quantum-vulnerable{color:var(--high)}.st.classically-broken{color:var(--crit)}.st.hybrid-pqc,.st.quantum-resistant{color:var(--ok)}.st.quantum-weakened{color:var(--med)}.st.unknown{color:var(--info)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em;background:#0f1730}
tr:last-child td{border-bottom:0}code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:#c8d3f5;word-break:break-all}
.mosca{background:linear-gradient(135deg,#1a1f45,#14203a);border:1px solid #33407a;border-radius:12px;padding:16px 18px;margin-top:16px}
.tl{display:grid;gap:8px}.tl div{display:grid;grid-template-columns:110px 170px 1fr;gap:12px;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.tl b{color:var(--acc)}
.controls{display:flex;gap:10px;margin:8px 0 10px;flex-wrap:wrap}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.small{font-size:12px}footer{margin-top:40px;color:var(--mut);font-size:12px}
@media print{body{background:#fff;color:#000}.card,table,.mosca,.tl div{background:#fff}}
</style></head><body><div class="wrap">
<div class="mut small">POST-QUANTUM CRYPTOGRAPHY READINESS REPORT</div>
<h1>{{if .R.Name}}{{.R.Name}}{{else}}Scan results{{end}}</h1>
<div class="mut">Generated {{.Generated}} by <a href="https://github.com/Forrest-Jones/shorline">Shorline</a> v{{.R.Version}}{{range $k, $v := .R.SourceInfo}} · {{$k}}: {{$v}}{{end}}</div>

<div class="cards">
<div class="card"><div class="l">Need action</div><div class="n">{{.R.Summary.NeedsAction}}</div><div class="mut small">of {{.R.Summary.Total}} findings</div></div>
<div class="card"><div class="l">Critical / High</div><div class="n" style="color:var(--crit)">{{.Critical}} <span style="color:var(--high)">/ {{.High}}</span></div></div>
<div class="card"><div class="l">Quantum readiness</div><div class="n" style="color:var(--ok)">{{.R.Summary.Readiness}}%</div><div class="mut small">crypto already PQC/hybrid</div></div>
<div class="card"><div class="l">Scanned</div><div class="n">{{.R.Summary.FilesScanned}}</div><div class="mut small">source files · {{.R.Summary.CertFiles}} key/cert files · {{.R.Summary.Dependencies}} deps</div></div>
<div class="card"><div class="l">Vulnerable certs past 2030</div><div class="n">{{.CertsPast30}}</div></div>
</div>
{{$t := .R.Summary.Total}}
<div class="bar" title="severity distribution">
<span style="width:{{pct .Critical $t}}%;background:var(--crit)"></span><span style="width:{{pct .High $t}}%;background:var(--high)"></span><span style="width:{{pct .Medium $t}}%;background:var(--med)"></span><span style="width:{{pct .Low $t}}%;background:var(--low)"></span>
</div>
<div class="mut small"><span class="sev critical">critical {{.Critical}}</span> <span class="sev high">high {{.High}}</span> <span class="sev medium">medium {{.Medium}}</span> <span class="sev low">low {{.Low}}</span></div>

<div class="mosca"><b>Risk model: Mosca's inequality.</b> Data protected today by quantum-vulnerable key establishment is exposed when <i>shelf life X + migration time Y &gt; time to a cryptographically relevant quantum computer Z</i>.
This report assumes X = {{f0 .R.Risk.ShelfLifeYears}} y, Y = {{f0 .R.Risk.MigrationYears}} y, CRQC in {{.R.Risk.CRQCYear}} (Z = {{f1 .R.YearsToCRQC}} y). These are planning assumptions, not predictions. Signatures are scored separately because forgery is not retroactive.</div>

<h2>Regulatory timeline</h2>
<div class="tl">{{range .Timeline}}<div><b>{{.Date}}</b><span>{{.Source}}</span><span class="mut">{{.What}}</span></div>{{end}}</div>

<h2>Inventory by algorithm</h2>
<table><tr><th>Algorithm</th><th>Status</th><th>Count</th><th>Max risk</th><th>Found in</th><th>Migrate to</th><th>Standards</th></tr>
{{range .Algs}}<tr><td><b>{{.Name}}</b><div class="mut small">{{.Note}}</div></td><td><span class="st {{.Status}}">{{.Status}}</span></td><td>{{.Count}}</td><td><span class="sev {{.Severity}}">{{.MaxRisk}}</span></td><td class="small">{{.Categories}}</td><td class="small">{{.Replacement}}</td><td class="small">{{range .Standards}}<a href="{{.URL}}" title="{{.Title}}">{{.ID}}</a> {{end}}</td></tr>
{{end}}</table>

<h2>Findings needing action ({{len .All}})</h2>
<div class="controls"><input id="q" placeholder="Filter by path, algorithm, library…" size="40"><select id="sv"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select></div>
<table id="ft"><tr><th>Risk</th><th>Algorithm</th><th>Location</th><th>Finding</th><th>Why / replace with</th></tr>
{{range .All}}<tr data-sev="{{.Severity}}"><td><span class="sev {{.Severity}}">{{.RiskScore}}</span><div class="mut small">{{.Confidence}} conf.{{with index .Details "context"}} · {{.}}{{end}}</div></td><td><b>{{alg .}}</b><br><span class="st {{.QuantumStatus}}">{{.QuantumStatus}}</span></td><td><code>{{where .}}</code><div class="mut small">{{.Category}}{{if .Library}} · {{.Library}}{{end}}</div></td><td>{{.Title}}{{if .Snippet}}<br><code>{{short .Snippet 140}}</code>{{end}}</td><td class="small">{{.RiskNote}}<br><b>→</b> {{.Replacement}}</td></tr>
{{end}}</table>

{{if .R.TLS}}<h2>TLS endpoints</h2><table><tr><th>Target</th><th>Versions</th><th>Negotiated</th><th>Group</th><th>Hybrid PQC</th></tr>
{{range .R.TLS}}<tr><td><code>{{.Target}}</code></td><td>{{join .Versions ", "}}</td><td class="small">{{.NegotiatedVersion}}<br>{{.NegotiatedCipher}}</td><td>{{.NegotiatedGroup}}</td><td>{{if .HybridGroups}}<span class="st hybrid-pqc">✓ {{join .HybridGroups ", "}}</span>{{else}}<span class="st quantum-vulnerable">✗ none</span>{{end}}{{if .Error}}<div class="mut small">{{.Error}}</div>{{end}}</td></tr>{{end}}</table>{{end}}

{{if .R.SSH}}<h2>SSH endpoints</h2><table><tr><th>Target</th><th>Banner</th><th>PQC key exchange</th><th>Host key algorithms</th></tr>
{{range .R.SSH}}<tr><td><code>{{.Target}}</code></td><td class="small">{{.Banner}}</td><td>{{if .PQCKex}}<span class="st hybrid-pqc">✓ {{join .PQCKex ", "}}</span>{{else}}<span class="st quantum-vulnerable">✗ none</span>{{end}}{{if .Error}}<div class="mut small">{{.Error}}</div>{{end}}</td><td class="small">{{join .HostKeys ", "}}</td></tr>{{end}}</table>{{end}}

{{if .Certs}}<h2>Certificates</h2><table><tr><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th><th>Location</th><th>Risk</th></tr>
{{range .Certs}}<tr><td class="small">{{short (index .Details "subject") 90}}</td><td>{{alg .}}</td><td class="small">{{index .Details "signatureAlgorithm"}}</td><td>{{date .Expires}}{{if index .Details "expired"}} <span class="mut">(expired)</span>{{end}}</td><td><code>{{where .}}</code></td><td><span class="sev {{.Severity}}">{{.RiskScore}}</span></td></tr>{{end}}</table>{{end}}

{{if .Deps}}<h2>Cryptographic dependencies</h2><table><tr><th>Package</th><th>Version</th><th>PQC status</th><th>Manifest</th><th>Note</th></tr>
{{range .Deps}}<tr><td><b>{{index .Details "package"}}</b><div class="mut small">{{index .Details "ecosystem"}}</div></td><td>{{index .Details "version"}}</td><td><span class="st {{.QuantumStatus}}">{{.Title}}</span></td><td><code>{{where .}}</code></td><td class="small">{{index .Details "note"}}</td></tr>{{end}}</table>{{end}}

{{if .Positives}}<h2>Already quantum-safe</h2><table><tr><th>Algorithm</th><th>Status</th><th>Location</th></tr>{{range .Positives}}<tr><td>{{alg .}}</td><td><span class="st {{.QuantumStatus}}">{{.QuantumStatus}}</span></td><td><code>{{where .}}</code></td></tr>{{end}}</table>{{end}}

<h2>Standards cited</h2>
<table><tr><th>Standard</th><th>Date</th><th>What it requires</th></tr>{{range .StdList}}<tr><td><a href="{{.URL}}">{{.Title}}</a></td><td>{{.Date}}</td><td class="small">{{.Summary}}</td></tr>{{end}}</table>

<h2>Method and limitations</h2>
<p class="mut">Shorline uses pattern-based static analysis of cryptographic API calls in Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++, C# and Rust; parses PEM/DER/PKCS#12/JKS/SSH key material; reads dependency manifests; and performs ordinary client handshakes against TLS/SSH endpoints you list. It does not follow data flow, so runtime-chosen algorithms and key sizes may appear as unknown and wrapper libraries can hide calls. Test-code and low-confidence findings are down-weighted, not hidden. Use this as the automated first pass of an inventory and have an engineer review it.</p>
<footer>Shorline · find the crypto Shor's algorithm will break · open source (Apache-2.0) · CycloneDX 1.6 CBOM and SARIF 2.1.0 available alongside this report.</footer>
</div>
<script>
const q=document.getElementById('q'),sv=document.getElementById('sv');
function f(){const t=q.value.toLowerCase(),s=sv.value;document.querySelectorAll('#ft tr[data-sev]').forEach(r=>{r.style.display=((!t||r.textContent.toLowerCase().includes(t))&&(!s||r.dataset.sev===s))?'':'none'})}
q.oninput=f;sv.onchange=f;
</script>
</body></html>`

// HTML renders the self-contained executive report.
func HTML(r *scan.Result) ([]byte, error) {
	t, err := template.New("html").Funcs(template.FuncMap(funcs)).Parse(htmlTmpl)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = t.Execute(&b, Build(r))
	return b.Bytes(), err
}
