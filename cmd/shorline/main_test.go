package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var fixtures = filepath.Join("..", "..", "testdata", "code")

func TestScanWritesAllReports(t *testing.T) {
	out := t.TempDir()
	var so, se bytes.Buffer
	if code := run([]string{"scan", fixtures, "--out", out, "--source-info", "commit=abc"}, &so, &se); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	for _, f := range []string{"shorline.json", "shorline.sarif", "cbom.cdx.json", "report.md", "report.html"} {
		st, err := os.Stat(filepath.Join(out, f))
		if err != nil || st.Size() == 0 {
			t.Errorf("missing %s", f)
		}
	}
	if !strings.Contains(so.String(), "need action") {
		t.Errorf("summary: %s", so.String())
	}
}

func TestFailAndBaseline(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "baseline.json")
	var so, se bytes.Buffer
	if code := run([]string{"scan", fixtures, "--out", dir, "--fail", "--format", "json"}, &so, &se); code != 1 {
		t.Fatalf("expected policy failure, got %d\n%s", code, so.String())
	}
	if !strings.Contains(so.String(), "Policy violations") {
		t.Error("no violations listed")
	}
	if code := run([]string{"baseline", fixtures, "--baseline", base}, &so, &se); code != 0 {
		t.Fatalf("baseline exit %d %s", code, se.String())
	}
	so.Reset()
	if code := run([]string{"scan", fixtures, "--out", dir, "--fail", "--baseline", base, "--format", "json"}, &so, &se); code != 0 {
		t.Fatalf("with baseline expected pass, got %d\n%s", code, so.String())
	}
}

func TestPolicyFileAndFlagsAfterPaths(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "p.yml")
	_ = os.WriteFile(pol, []byte("fail_on:\n  severity: none\n"), 0o644)
	var so, se bytes.Buffer
	if code := run([]string{"scan", fixtures, "--policy", pol, "--fail", "--out", dir, "--format", "md"}, &so, &se); code != 0 {
		t.Fatalf("severity none should pass: %d %s", code, so.String())
	}
	if code := run([]string{"scan", fixtures, "--format", "pdf", "--out", dir}, &so, &se); code != 2 {
		t.Fatalf("unknown format should exit 2, got %d", code)
	}
	if code := run([]string{"scan", "/does/not/exist", "--out", dir}, &so, &se); code != 2 {
		t.Fatalf("missing path should exit 2, got %d", code)
	}
}

func TestMisc(t *testing.T) {
	var so, se bytes.Buffer
	if run([]string{"rules"}, &so, &se) != 0 || !strings.Contains(so.String(), "JAVA-JCA-SIGNATURE") {
		t.Error("rules")
	}
	so.Reset()
	if run([]string{"version"}, &so, &se) != 0 || !strings.HasPrefix(so.String(), "shorline ") {
		t.Error("version")
	}
	if run([]string{"nope"}, &so, &se) != 2 || run(nil, &so, &se) != 2 {
		t.Error("bad command exit code")
	}
}

func TestAutoPolicyAndLegacyName(t *testing.T) {
	src := filepath.Join(fixtures, "python")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".shorline.yml", ".pqcmap.yml"} {
		dir := t.TempDir()
		for _, e := range entries {
			if b, err := os.ReadFile(filepath.Join(src, e.Name())); err == nil && !e.IsDir() {
				_ = os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644)
			}
		}
		want := 1
		if name != "" {
			_ = os.WriteFile(filepath.Join(dir, name), []byte("fail_on:\n  severity: none\n"), 0o644)
			want = 0
		}
		var so, se bytes.Buffer
		if code := run([]string{"scan", dir, "--fail", "--out", t.TempDir(), "--format", "json"}, &so, &se); code != want {
			t.Fatalf("policy %q: exit %d, want %d: %s %s", name, code, want, so.String(), se.String())
		}
	}
}
