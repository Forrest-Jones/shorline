// Command shorline inventories quantum-vulnerable cryptography in code, keys,
// certificates, dependencies and network endpoints, and emits CycloneDX 1.6 CBOM,
// SARIF 2.1.0 and an executive report mapped to NIST/OMB/NSA PQC timelines.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Forrest-Jones/shorline/internal/codescan"
	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/policy"
	"github.com/Forrest-Jones/shorline/internal/report"
	"github.com/Forrest-Jones/shorline/internal/scan"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

const usage = `shorline - find the crypto Shor's algorithm will break (post-quantum cryptography migration scanner)

Usage:
  shorline scan [flags] [path ...]      scan code, keys/certs, dependencies, and listed endpoints
  shorline baseline [flags] [path ...]  record current findings as accepted (.shorline-baseline.json)
  shorline rules                        list built-in detection rules
  shorline version

Network probes (--tls, --ssh) perform ordinary client handshakes. Only scan systems
you own or are explicitly authorized to test.

Run "shorline scan -h" for flags.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan", "baseline":
		return cmdScan(args[0], args[1:], stdout, stderr)
	case "rules":
		w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "RULE\tLANGUAGE\tLIBRARY\tCONFIDENCE\tTITLE")
		for _, r := range codescan.Rules {
			l := "any"
			if len(r.Langs) > 0 {
				l = r.Langs[0]
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, l, r.Library, r.Confidence, r.Title)
		}
		w.Flush()
		fmt.Fprintf(stdout, "\n%d source rules, plus certificate/key, dependency (%d libraries), TLS and SSH checks.\n", len(codescan.Rules), len(depLibs()))
		return 0
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "shorline", scan.Version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdScan(mode string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("shorline "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var tlsT, sshT, formats, excludes, kspw, info multi
	out := fs.String("out", "shorline-report", "output directory for reports")
	policyPath := fs.String("policy", "", "policy file (default: .shorline.yml in the first scanned path or cwd, if present)")
	baselinePath := fs.String("baseline", "", "baseline file; with fail_on.new_only only new findings fail")
	fail := fs.Bool("fail", false, "exit 1 when findings violate the policy (CI mode)")
	noTests := fs.Bool("no-tests", false, "skip test/spec/fixture paths")
	name := fs.String("name", "", "project name shown in reports")
	crqc := fs.Int("crqc-year", 0, "assumed year a CRQC exists (Mosca Z); default 2035")
	shelf := fs.Float64("shelf-life", 0, "years data must stay confidential (Mosca X); default 10")
	mig := fs.Float64("migration-years", 0, "years your migration will take (Mosca Y); default 5")
	enum := fs.Bool("tls-ciphers", false, "enumerate TLS 1.2 cipher suites (≈30 extra handshakes per target)")
	timeout := fs.Duration("timeout", 8*time.Second, "network timeout per handshake")
	quiet := fs.Bool("quiet", false, "only print the summary line")
	fs.Var(&tlsT, "tls", "TLS endpoint host[:port] to probe (repeatable; authorized targets only)")
	fs.Var(&sshT, "ssh", "SSH endpoint host[:port] to probe (repeatable; authorized targets only)")
	fs.Var(&formats, "format", "report formats: json,sarif,cbom,md,html (repeatable or comma-separated; default all)")
	fs.Var(&excludes, "exclude", "glob of paths to skip (repeatable)")
	fs.Var(&kspw, "keystore-password", "password to try for PKCS#12 keystores (repeatable)")
	fs.Var(&info, "source-info", "key=value metadata recorded in reports, e.g. commit=abc123 (repeatable)")
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if len(paths) == 0 && len(tlsT) == 0 && len(sshT) == 0 {
		paths = []string{"."}
	}
	pol := policy.Default()
	pp := *policyPath
	if pp == "" {
		root := firstOr(paths, ".")
		// .pqcmap.yml is the legacy name from before the project was renamed; still read for compatibility.
		for _, cand := range []string{filepath.Join(root, ".shorline.yml"), ".shorline.yml", filepath.Join(root, ".pqcmap.yml"), ".pqcmap.yml"} {
			if _, err := os.Stat(cand); err == nil {
				pp = cand
				break
			}
		}
	}
	if pp != "" {
		if pol, err = policy.Load(pp); err != nil {
			fmt.Fprintln(stderr, "policy:", err)
			return 2
		}
	}
	if *crqc != 0 {
		pol.Risk.CRQCYear = *crqc
	}
	if *shelf != 0 {
		pol.Risk.ShelfLifeYears = *shelf
	}
	if *mig != 0 {
		pol.Risk.MigrationYears = *mig
	}
	includeTests := !*noTests
	if pol.IncludeTests != nil && !*noTests {
		includeTests = *pol.IncludeTests
	}
	si := map[string]string{}
	for _, kv := range info {
		if k, v, ok := strings.Cut(kv, "="); ok {
			si[k] = v
		}
	}
	nm := *name
	if nm == "" && len(paths) > 0 {
		if abs, err := filepath.Abs(paths[0]); err == nil {
			nm = filepath.Base(abs)
		}
	}
	res, err := scan.Run(scan.Options{Paths: paths, TLSTargets: tlsT, SSHTargets: sshT, EnumCiphers: *enum, Timeout: *timeout,
		IncludeTests: includeTests, Exclude: append(excludes, pol.ExcludePaths...), KeystorePasswords: kspw, Risk: pol.Risk, Name: nm, SourceInfo: si})
	if err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 2
	}
	if mode == "baseline" {
		bp := *baselinePath
		if bp == "" {
			bp = ".shorline-baseline.json"
		}
		if err := policy.WriteBaseline(bp, res.Findings); err != nil {
			fmt.Fprintln(stderr, "baseline:", err)
			return 2
		}
		fmt.Fprintf(stdout, "Wrote %s with %d findings.\n", bp, len(res.Findings))
		return 0
	}
	if err := writeReports(res, *out, formats); err != nil {
		fmt.Fprintln(stderr, "report:", err)
		return 2
	}
	if !*quiet {
		printSummary(stdout, res)
	}
	fmt.Fprintf(stdout, "shorline: %d findings, %d need action (critical %d, high %d), readiness %d%%. Reports in %s/\n",
		res.Summary.Total, res.Summary.NeedsAction, res.Summary.BySeverity["critical"], res.Summary.BySeverity["high"], res.Summary.Readiness, *out)
	if *fail {
		bp := *baselinePath
		if bp == "" {
			bp = pol.Baseline
		}
		var base map[string]bool
		if bp != "" {
			if base, err = policy.LoadBaseline(bp); err != nil {
				fmt.Fprintln(stderr, "baseline:", err)
				return 2
			}
		}
		v := pol.Evaluate(res.Findings, base, time.Now())
		if len(v) > 0 {
			fmt.Fprintf(stdout, "\nPolicy violations: %d\n", len(v))
			for i, x := range v {
				if i == 20 {
					fmt.Fprintf(stdout, "  ... and %d more (see reports)\n", len(v)-20)
					break
				}
				fmt.Fprintf(stdout, "  [%s %d] %s %s: %s\n", x.Finding.Severity, x.Finding.RiskScore, report.Where(x.Finding), report.AlgorithmLabel(x.Finding), x.Reason)
			}
			return 1
		}
		fmt.Fprintln(stdout, "Policy: passed.")
	}
	return 0
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

func writeReports(res *scan.Result, dir string, formats []string) error {
	want := map[string]bool{}
	for _, f := range formats {
		for _, x := range strings.Split(f, ",") {
			want[strings.TrimSpace(strings.ToLower(x))] = true
		}
	}
	if len(want) == 0 {
		for _, f := range []string{"json", "sarif", "cbom", "md", "html"} {
			want[f] = true
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	type gen struct {
		file string
		fn   func(*scan.Result) ([]byte, error)
	}
	gens := map[string]gen{"json": {"shorline.json", report.JSON}, "sarif": {"shorline.sarif", report.SARIF}, "cbom": {"cbom.cdx.json", report.CBOM},
		"md": {"report.md", report.Markdown}, "html": {"report.html", report.HTML}}
	for f := range want {
		g, ok := gens[f]
		if !ok {
			return fmt.Errorf("unknown format %q", f)
		}
		b, err := g.fn(res)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, g.file), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func printSummary(w io.Writer, r *scan.Result) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "RISK\tSEVERITY\tALGORITHM\tLOCATION\tFINDING")
	n := 0
	for _, f := range r.Findings {
		if !f.NeedsAction() || f.Details["context"] == "comment" {
			continue
		}
		if n == 15 {
			break
		}
		n++
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", f.RiskScore, f.Severity, report.AlgorithmLabel(f), report.Where(f), f.Title)
	}
	tw.Flush()
	var algs []string
	for a, c := range r.Summary.ByAlgorithm {
		algs = append(algs, fmt.Sprintf("%s=%d", a, c))
	}
	sort.Strings(algs)
	fmt.Fprintf(w, "\nAlgorithms: %s\n", strings.Join(algs, " "))
}

func depLibs() []struct{} { return make([]struct{}, len(kbLibs())) }

var _ = kb.Lookup
