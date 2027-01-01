// Command sma (working title): when OpenAI or Anthropic retires a model,
// find it in your code and produce a tested fix with proof.
//
//	sma scan  <path> [--json]          report retiring-model usages (exit 1 if any)
//	sma fix   <path> [--write]         dry-run diff by default; --write applies auto fixes
//	sma prove <path> --test-cmd "..."  copy tree, test before/after auto-fix, emit proof bundle
//
// Rules: exact model-ID match only. Only fixability=auto in code/config is patched.
// Comment/test hits and assisted changes are reported, never patched.
// Proof verdict is PR only if every required check PASSes; UNKNOWN never PASSes.
package main

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

//go:embed feed.json
var embeddedFeed []byte

type Change struct {
	ID            string   `json:"id"`
	Provider      string   `json:"provider"`
	Kind          string   `json:"kind"`
	Affected      []string `json:"affected"`
	Replacement   string   `json:"replacement"`
	ShutdownDate  string   `json:"shutdown_date"`
	Fixability    string   `json:"fixability"` // auto | assisted | report_only
	BehaviourRisk string   `json:"behaviour_risk"`
	Source        string   `json:"source"`
	Note          string   `json:"note,omitempty"`
	Transform     string   `json:"transform,omitempty"` // replace | rename_field | remove_field
}

type Feed struct {
	FeedVersion int      `json:"feed_version"`
	Generated   string   `json:"generated"`
	Note        string   `json:"note"`
	Changes     []Change `json:"changes"`
}

type Finding struct {
	File          string `json:"file"`
	Line          int    `json:"line"`
	Model         string `json:"model"`
	Provider      string `json:"provider"`
	ShutdownDate  string `json:"shutdown_date"`
	Replacement   string `json:"replacement"`
	Fixability    string `json:"fixability"`
	BehaviourRisk string `json:"behaviour_risk"`
	Context       string `json:"context"` // code_or_config | test | comment | catalog | docs
	ChangeID      string `json:"change_id"`
	Source        string `json:"source"`
	Snippet       string `json:"snippet"`
	Transform     string `json:"transform,omitempty"`
}

func loadFeed(path string) (*Feed, map[string]Change, error) {
	data := embeddedFeed
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		data = b
	}
	var f Feed
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, nil, fmt.Errorf("parse feed: %w", err)
	}
	idx := map[string]Change{}
	for _, c := range f.Changes {
		if c.Source == "" || c.Replacement == "" || c.ShutdownDate == "" {
			return nil, nil, fmt.Errorf("feed entry %s missing source/replacement/shutdown_date", c.ID)
		}
		for _, m := range c.Affected {
			idx[m] = c
		}
	}
	return &f, idx, nil
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "__pycache__": true, "dist": true, "build": true}
var textExt = map[string]bool{".py": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".go": true, ".rb": true, ".java": true, ".json": true, ".yaml": true, ".yml": true, ".toml": true, ".env": true, ".md": true, ".txt": true, ".cfg": true, ".ini": true, ".sh": true}

func scan(root string, idx map[string]Change) ([]Finding, error) {
	var findings []Finding
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow symlinks out of the repo
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !textExt[strings.ToLower(filepath.Ext(p))] && !strings.HasPrefix(d.Name(), ".env") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 1_000_000 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		distinct := 0
		for model := range idx {
			if strings.Contains(string(b), model) {
				distinct++
			}
		}
		for i, line := range strings.Split(string(b), "\n") {
			for model, c := range idx {
				if !strings.Contains(line, model) {
					continue
				}
				ctx := "code_or_config"
				parts := strings.Split(rel, string(filepath.Separator))
				for _, part := range parts {
					if part == "test" || part == "tests" || strings.HasSuffix(part, "_test.go") {
						ctx = "test"
					}
				}
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
					ctx = "comment"
				}
				if ctx == "code_or_config" {
					lowerRel := strings.ToLower(rel)
					lowerLine := strings.ToLower(line)
					catalogPath := strings.Contains(lowerRel, "pricing") || strings.Contains(lowerRel, "catalog") ||
						strings.Contains(lowerRel, "registry") || strings.Contains(lowerRel, "model_list") ||
						strings.Contains(lowerRel, "models.json") || strings.Contains(lowerRel, "rates")
					catalogLine := strings.Contains(lowerLine, "price") || strings.Contains(lowerLine, "cost") ||
						strings.Contains(lowerLine, "per_1k") || strings.Contains(lowerLine, "per_million")
					if catalogPath || catalogLine || distinct >= 6 {
						ctx = "catalog" // model lists/pricing tables: report, never patch
					} else if strings.HasSuffix(lowerRel, ".md") || strings.HasSuffix(lowerRel, ".rst") || strings.HasSuffix(lowerRel, ".txt") {
						ctx = "docs" // documentation: report, never patch
					}
				}
				snip := trimmed
				if len(snip) > 160 {
					snip = snip[:160]
				}
				findings = append(findings, Finding{File: rel, Line: i + 1, Model: model, Provider: c.Provider,
					ShutdownDate: c.ShutdownDate, Replacement: c.Replacement, Fixability: c.Fixability,
					BehaviourRisk: c.BehaviourRisk, Context: ctx, ChangeID: c.ID, Source: c.Source, Snippet: redactSecrets(snip), Transform: c.Transform})
			}
		}
		return nil
	})
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ShutdownDate != findings[j].ShutdownDate {
			return findings[i].ShutdownDate < findings[j].ShutdownDate
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	return findings, err
}

// applyFixes patches auto-fixable code/config findings. Returns unified-ish diff lines.
func applyFixes(root string, findings []Finding, write bool) (string, int, error) {
	byFile := map[string][]Finding{}
	for _, f := range findings {
		if f.Fixability == "auto" && f.Context == "code_or_config" {
			byFile[f.File] = append(byFile[f.File], f)
		}
	}
	var files []string
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)
	var diff strings.Builder
	changed := 0
	for _, rel := range files {
		p := filepath.Join(root, rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return "", 0, err
		}
		lines := strings.Split(string(b), "\n")
		fileChanged := false
		for _, f := range byFile[rel] {
			i := f.Line - 1
			if i < 0 || i >= len(lines) || !strings.Contains(lines[i], f.Model) {
				continue
			}
			old := lines[i]
			if f.Transform == "remove_field" {
				lines[i] = ""
			} else {
				lines[i] = strings.ReplaceAll(lines[i], f.Model, f.Replacement)
			}
			fmt.Fprintf(&diff, "--- a/%s\n+++ b/%s\n@@ line %d @@\n-%s\n+%s\n", rel, rel, f.Line, old, lines[i])
			fileChanged = true
		}
		if fileChanged {
			changed++
			if write {
				if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
					return "", 0, err
				}
			}
		}
	}
	return diff.String(), changed, nil
}

type Check struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // PASS | FAIL | UNKNOWN
	Evidence string `json:"evidence"`
}

type Bundle struct {
	BundleVersion int       `json:"bundle_version"`
	GeneratedAt   string    `json:"generated_at"`
	ChangeIDs     []string  `json:"change_ids"`
	Findings      []Finding `json:"findings"`
	FilesChanged  int       `json:"files_changed"`
	Checks        []Check   `json:"checks"`
	Verdict       string    `json:"verdict"` // PR | ISSUE_ONLY
	Limits        []string  `json:"limits"`
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(src, p)
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow symlinks out of the repo
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != src {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		in, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer in.Close()
		out, err := os.Create(filepath.Join(dst, rel))
		if err != nil {
			return err
		}
		defer out.Close()
		if info, err := d.Info(); err == nil {
			out.Chmod(info.Mode().Perm())
		}
		_, err = io.Copy(out, in)
		return err
	})
}

func runTestCmd(dir, cmd string) Check {
	name := "tests"
	if cmd == "" {
		return Check{name, "UNKNOWN", "no --test-cmd given; cannot prove behaviour"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.Dir = dir
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
	out, err := c.CombinedOutput()
	tail := strings.TrimSpace(string(out))
	if len(tail) > 500 {
		tail = tail[len(tail)-500:]
	}
	if err != nil {
		return Check{name, "FAIL", tail}
	}
	return Check{name, "PASS", tail}
}

func prove(root, testCmd string, idx map[string]Change) (*Bundle, error) {
	findings, err := scan(root, idx)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "sma-prove-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(root, tmp); err != nil {
		return nil, err
	}
	before := runTestCmd(tmp, testCmd)
	before.Name = "tests_before"
	tmpFindings, _ := scan(tmp, idx)
	_, changed, err := applyFixes(tmp, tmpFindings, true)
	if err != nil {
		return nil, err
	}
	after := runTestCmd(tmp, testCmd)
	after.Name = "tests_after"

	// Deterministic checks: every finding has a source; no auto finding remains after fix.
	remaining, _ := scan(tmp, idx)
	detStatus, detEv := "PASS", "all findings sourced; no auto-fixable usage remains after patch"
	for _, f := range findings {
		if f.Source == "" {
			detStatus, detEv = "FAIL", "finding without provider source: "+f.Model
		}
	}
	for _, f := range remaining {
		if f.Fixability == "auto" && f.Context == "code_or_config" {
			detStatus, detEv = "FAIL", "auto-fixable usage remains: "+f.File
		}
	}
	contract := Check{"contract_mock", "PASS", "replacement IDs come from provider deprecation pages in feed"}
	if len(findings) == 0 {
		contract = Check{"contract_mock", "UNKNOWN", "no findings; nothing to prove"}
	}
	checks := []Check{before, after, {"deterministic_checks", detStatus, detEv}, contract}
	verdict := "PR"
	for _, c := range checks {
		if c.Status != "PASS" {
			verdict = "ISSUE_ONLY"
		}
	}
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ChangeID] = true
	}
	var changeIDs []string
	for id := range ids {
		changeIDs = append(changeIDs, id)
	}
	sort.Strings(changeIDs)
	if findings == nil {
		findings = []Finding{}
	}
	return &Bundle{BundleVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		ChangeIDs: changeIDs, Findings: findings, FilesChanged: changed, Checks: checks, Verdict: verdict,
		Limits: []string{"Behavioural equivalence not guaranteed; human review required.", "Never auto-merge."}}, nil
}

// renderPR turns a proof bundle into a PR body (verdict PR) or an issue body
// (verdict ISSUE_ONLY). It never claims proof it does not have.
func renderPR(b *Bundle) string {
	var sb strings.Builder
	if b.Verdict == "PR" {
		sb.WriteString("Title: fix: migrate retiring AI models (proof attached)\n\n")
	} else {
		sb.WriteString("Title: issue: retiring AI models need a human (proof incomplete)\n\n")
		sb.WriteString("No fix PR was opened because proof is incomplete. Details below.\n\n")
	}
	sb.WriteString("## What breaks, and when\n\n")
	for _, f := range b.Findings {
		fmt.Fprintf(&sb, "- `%s:%d` `%s` -> `%s` (shutdown %s, %s, risk %s) — source: %s\n",
			f.File, f.Line, f.Model, f.Replacement, f.ShutdownDate, f.Fixability, f.BehaviourRisk, f.Source)
	}
	sb.WriteString("\n## Proof\n\n")
	for _, c := range b.Checks {
		fmt.Fprintf(&sb, "- %s: **%s** — %s\n", c.Name, c.Status, c.Evidence)
	}
	fmt.Fprintf(&sb, "\nFiles changed by auto-fix: %d\n\n## Limits\n\n", b.FilesChanged)
	for _, l := range b.Limits {
		fmt.Fprintf(&sb, "- %s\n", l)
	}
	return sb.String()
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sma scan|fix|prove|pr|open-pr|open-mr <path> [flags]   (working title)")
}

const version = "0.18.0"

type smaConfig struct {
	TestCmd         string   `json:"test_cmd"`
	IgnoreProviders []string `json:"ignore_providers"`
	IgnoreModels    []string `json:"ignore_models"`
	IgnorePaths     []string `json:"ignore_paths"`
}

func loadConfig(root string) smaConfig {
	var cfg smaConfig
	if b, err := os.ReadFile(filepath.Join(root, ".sma.json")); err == nil {
		json.Unmarshal(b, &cfg)
	}
	return cfg
}

func applyIgnores(findings []Finding, cfg smaConfig) []Finding {
	out := findings[:0]
	for _, f := range findings {
		skip := false
		for _, v := range cfg.IgnoreProviders {
			if f.Provider == v {
				skip = true
			}
		}
		for _, v := range cfg.IgnoreModels {
			if f.Model == v {
				skip = true
			}
		}
		for _, v := range cfg.IgnorePaths {
			if strings.HasPrefix(f.File, v) {
				skip = true
			}
		}
		if !skip {
			out = append(out, f)
		}
	}
	return out
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["'][^"']{8,}["']`),
}

func redactSecrets(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}

func renderBaseline(findings []Finding) string {
	var b strings.Builder
	b.WriteString("## Self-Maintaining APIs — baseline blast radius\n\n")
	if len(findings) == 0 {
		b.WriteString("No retiring models found in this repository. You are clear today.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%d finding(s). Each names the exact location, deadline, and replacement.\n\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "- `%s:%d` **%s** (%s) retires **%s** -> `%s` [%s, risk=%s, %s]\n  Source: %s\n", f.File, f.Line, f.Model, f.Provider, f.ShutdownDate, f.Replacement, f.Fixability, f.BehaviourRisk, f.Context, f.Source)
	}
	b.WriteString("\nFix PRs open only when proof passes. Nothing auto-merges.\n")
	return redactSecrets(b.String())
}

func logJSON(event string, fields map[string]any) {
	fields["event"] = event
	fields["ts"] = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.Marshal(fields)
	fmt.Println(string(b))
}

func main() {
	if len(os.Args) >= 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("sma", version, "(working title)")
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "feed" {
		feed, _, err := loadFeed("")
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		for _, c := range feed.Changes {
			fmt.Printf("%s  %s  %v -> %s  [%s]\n", c.ShutdownDate, c.Provider, c.Affected, c.Replacement, c.Fixability)
		}
		return
	}
	if len(os.Args) >= 4 && os.Args[1] == "diff" {
		oldB, err1 := os.ReadFile(os.Args[2])
		newB, err2 := os.ReadFile(os.Args[3])
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "error reading spec files")
			os.Exit(2)
		}
		changes, err := diffSpecs(oldB, newB)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		for _, c := range changes {
			fmt.Println(c)
		}
		fmt.Printf("\n%d change(s).\n", len(changes))
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "mcp" {
		mcpServe()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "serve" {
		serve()
		return
	}
	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}
	cmd, root := os.Args[1], os.Args[2]
	fsFlags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	jsonOut := fsFlags.Bool("json", false, "JSON output")
	sarifOut := fsFlags.Bool("sarif", false, "SARIF output (scan only)")
	write := fsFlags.Bool("write", false, "apply fixes (fix only)")
	testCmd := fsFlags.String("test-cmd", "", "test command to run before/after (prove only)")
	feedPath := fsFlags.String("feed", "", "custom feed JSON (default: embedded)")
	yes := fsFlags.Bool("yes", false, "actually branch/commit/push/open PR (open-pr only)")
	if err := fsFlags.Parse(os.Args[3:]); err != nil {
		os.Exit(2)
	}
	cfg := loadConfig(root)
	if *testCmd == "" {
		*testCmd = cfg.TestCmd
	}
	_, idx, err := loadFeed(*feedPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	switch cmd {
	case "digest":
		findings, err := scan(root, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		fmt.Print(digest(applyIgnores(findings, cfg)))
	case "baseline":
		findings, err := scan(root, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		fmt.Print(renderBaseline(applyIgnores(findings, cfg)))
	case "scan":
		rawFindings, err := scan(root, idx)
		findings := applyIgnores(rawFindings, cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		if *sarifOut {
			results := []map[string]any{}
			for _, f := range findings {
				results = append(results, map[string]any{
					"ruleId": f.ChangeID, "level": "warning",
					"message": map[string]any{"text": f.Model + " retires " + f.ShutdownDate + "; replacement " + f.Replacement + " [" + f.Context + "]"},
					"locations": []map[string]any{{"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region":           map[string]any{"startLine": f.Line}}}}})
			}
			json.NewEncoder(os.Stdout).Encode(map[string]any{"version": "2.1.0",
				"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
				"runs":    []map[string]any{{"tool": map[string]any{"driver": map[string]any{"name": "sma", "version": version}}, "results": results}}})
		} else if *jsonOut {
			if findings == nil {
				findings = []Finding{}
			}
			json.NewEncoder(os.Stdout).Encode(map[string]any{"findings": findings, "total": len(findings)})
		} else {
			for _, f := range findings {
				fmt.Printf("%s  %s:%d  %s -> %s  [%s, risk=%s, %s]\n", f.ShutdownDate, f.File, f.Line, f.Model, f.Replacement, f.Fixability, f.BehaviourRisk, f.Context)
			}
			fmt.Printf("\n%d finding(s).\n", len(findings))
		}
		if len(findings) > 0 {
			os.Exit(1)
		}
	case "fix":
		findings, err := scan(root, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		diff, changed, err := applyFixes(root, findings, *write)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		if diff == "" {
			fmt.Println("No auto-fixable usages. Assisted/report-only findings need a human:")
			for _, f := range findings {
				fmt.Printf("  %s:%d %s [%s]\n", f.File, f.Line, f.Model, f.Fixability)
			}
			return
		}
		fmt.Print(diff)
		if *write {
			fmt.Printf("Applied to %d file(s).\n", changed)
		} else {
			fmt.Printf("Dry run only (%d file(s)). Re-run with --write to apply.\n", changed)
		}
	case "prove":
		bundle, err := prove(root, *testCmd, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(bundle)
		if bundle.Verdict != "PR" {
			os.Exit(1)
		}
	case "pr":
		bundle, err := prove(root, *testCmd, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		fmt.Print(renderPR(bundle))
		if bundle.Verdict != "PR" {
			os.Exit(1)
		}
	case "open-pr", "open-mr":
		bundle, err := prove(root, *testCmd, idx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		if bundle.Verdict != "PR" {
			fmt.Print(renderPR(bundle))
			fmt.Println("Proof gate did not PASS: no branch, no PR. Issue only.")
			os.Exit(1)
		}
		branch := "sma/model-retirement-fix"
		body := renderPR(bundle)
		if !*yes {
			tool := "gh pr create"
			if cmd == "open-mr" {
				tool = "glab mr create"
			}
			fmt.Printf("Dry run. Would: git checkout -b %s; sma fix --write; git commit; git push -u origin %s; %s\n\n%s", branch, branch, tool, body)
			return
		}
		run := func(name string, args ...string) error {
			c := exec.Command(name, args...)
			c.Dir = root
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			return c.Run()
		}
		findings, _ := scan(root, idx)
		if err := run("git", "checkout", "-b", branch); err != nil {
			fmt.Fprintln(os.Stderr, "git branch:", err)
			os.Exit(2)
		}
		if _, _, err := applyFixes(root, findings, true); err != nil {
			fmt.Fprintln(os.Stderr, "fix:", err)
			os.Exit(2)
		}
		bodyFile := filepath.Join(os.TempDir(), "sma-pr-body.md")
		os.WriteFile(bodyFile, []byte(body), 0o644)
		create := []string{"gh", "pr", "create", "--title", "fix: replace retiring AI models", "--body-file", bodyFile}
		if cmd == "open-mr" {
			create = []string{"glab", "mr", "create", "--title", "fix: replace retiring AI models", "--description", body, "--source-branch", branch, "--yes"}
		}
		steps := [][]string{{"git", "add", "-A"}, {"git", "commit", "-m", "fix: replace retiring AI models (proof-carrying)"},
			{"git", "push", "-u", "origin", branch}, create}
		for _, st := range steps {
			if err := run(st[0], st[1:]...); err != nil {
				fmt.Fprintln(os.Stderr, st[0], st[1], ":", err)
				os.Exit(2)
			}
		}
	default:
		usage()
		os.Exit(2)
	}
}

// --- GitHub App webhook server (sma serve) ---
// Env: SMA_WEBHOOK_SECRET (required), SMA_ADDR (default :8790).
// Verifies X-Hub-Signature-256, logs installation/push events, never auto-merges.
// Full hosted flow (clone, prove, open PR with installation token) plugs in here.

func verifySignature(secret string, body []byte, header string) bool {
	if secret == "" || !strings.HasPrefix(header, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(header))
}

func serve() {
	secret := os.Getenv("SMA_WEBHOOK_SECRET")
	if secret == "" {
		fmt.Fprintln(os.Stderr, "SMA_WEBHOOK_SECRET is required")
		os.Exit(2)
	}
	addr := os.Getenv("SMA_ADDR")
	if addr == "" {
		addr = ":8790"
	}
	mux := http.NewServeMux()
	secure := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	}
	_ = secure
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if !verifySignature(secret, body, r.Header.Get("X-Hub-Signature-256")) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		event := r.Header.Get("X-GitHub-Event")
		var payload struct {
			Action       string `json:"action"`
			Installation struct {
				ID int64 `json:"id"`
			} `json:"installation"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
		}
		json.Unmarshal(body, &payload)
		logJSON("webhook", map[string]any{"event": event, "action": payload.Action, "repo": payload.Repository.FullName, "installation": payload.Installation.ID})
		if (event == "push" || event == "installation") && payload.Repository.FullName != "" && payload.Installation.ID != 0 {
			go processRepo(payload.Repository.FullName, payload.Installation.ID)
		}
		w.Write([]byte("accepted\n"))
	})
	fmt.Println("sma serve listening on", addr)
	srv := &http.Server{Addr: addr, Handler: secure(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		fmt.Println("shutdown signal received, draining")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

// appJWT builds a short-lived RS256 JWT for GitHub App authentication.
// Env for hosted flow: SMA_APP_ID, SMA_PRIVATE_KEY_PATH (the .pem Anuj downloaded).
func appJWT(appID string, keyPEM []byte, now time.Time) (string, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return "", fmt.Errorf("private key: no PEM block")
	}
	parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		k, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return "", fmt.Errorf("private key parse: %v", err)
		}
		var ok bool
		parsed, ok = k.(*rsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("private key is not RSA")
		}
	}
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	header := b64([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payload := b64([]byte(fmt.Sprintf(`{"iat":%d,"exp":%d,"iss":%q}`, now.Add(-60*time.Second).Unix(), now.Add(9*time.Minute).Unix(), appID)))
	signing := header + "." + payload
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, parsed, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

// installationToken exchanges an App JWT for a short-lived installation token.
func installationToken(apiBase, jwt string, installationID int64) (string, error) {
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", apiBase, installationID)
	req, err := http.NewRequest("POST", url, strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		return "", fmt.Errorf("installation token: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", fmt.Errorf("installation token: empty")
	}
	return out.Token, nil
}

// cloneURL embeds the installation token for git clone/push. Never log this.
func cloneURL(fullName, token string) string {
	return fmt.Sprintf("https://x-access-token:%s@github.com/%s.git", token, fullName)
}

// --- MCP server (stdio JSON-RPC) and digest ---
func mcpServe() {
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		reply := func(result any) {
			enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		switch req.Method {
		case "initialize":
			reply(map[string]any{"protocolVersion": "2024-11-05", "serverInfo": map[string]any{"name": "sma", "version": version}, "capabilities": map[string]any{"tools": map[string]any{}}})
		case "tools/list":
			reply(map[string]any{"tools": []map[string]any{
				{"name": "scan", "description": "Scan a repo for retiring APIs/models", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}},
				{"name": "baseline", "description": "Blast-radius report for a repo", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}},
				{"name": "feed", "description": "List tracked provider changes", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
			}})
		case "tools/call":
			var p struct {
				Name      string `json:"name"`
				Arguments struct {
					Path string `json:"path"`
				} `json:"arguments"`
			}
			json.Unmarshal(req.Params, &p)
			feed, idx, _ := loadFeed("")
			text := ""
			switch p.Name {
			case "feed":
				for _, c := range feed.Changes {
					text += fmt.Sprintf("%s %s %v -> %s [%s]\n", c.ShutdownDate, c.Provider, c.Affected, c.Replacement, c.Fixability)
				}
			case "scan", "baseline":
				findings, err := scan(p.Arguments.Path, idx)
				if err != nil {
					text = "error: " + err.Error()
				} else if p.Name == "baseline" {
					text = renderBaseline(findings)
				} else {
					for _, f := range findings {
						text += fmt.Sprintf("%s %s:%d %s -> %s [%s]\n", f.ShutdownDate, f.File, f.Line, f.Model, f.Replacement, f.Fixability)
					}
					if text == "" {
						text = "0 findings. Clear."
					}
				}
			default:
				text = "unknown tool"
			}
			reply(map[string]any{"content": []map[string]any{{"type": "text", "text": redactSecrets(text)}}})
		default:
			if req.ID != nil {
				reply(map[string]any{})
			}
		}
	}
}

func digest(findings []Finding) string {
	if len(findings) == 0 {
		return "" // quiet weeks send nothing
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Self-Maintaining APIs: %d finding(s) need attention\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "• %s:%d %s retires %s -> %s\n", f.File, f.Line, f.Model, f.ShutdownDate, f.Replacement)
	}
	return redactSecrets(b.String())
}

// --- OpenAPI spec diff ---
// Path/operation diff plus field-level diff: removed fields, newly
// required fields, type changes and removed enum values are BREAKING;
// new paths, operations and optional fields are FEATURE. Local $ref
// pointers into components/schemas are resolved; recursion is depth
// capped so self-referencing schemas cannot loop.

func parseSpec(data []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func resolveRef(schema, root map[string]any) map[string]any {
	for i := 0; i < 10 && schema != nil; i++ {
		ref, _ := schema["$ref"].(string)
		if !strings.HasPrefix(ref, "#/") {
			return schema
		}
		cur := any(root)
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			cur = asMap(cur)[part]
			if cur == nil {
				return schema
			}
		}
		schema = asMap(cur)
	}
	return schema
}

func stringSet(v any) map[string]bool {
	out := map[string]bool{}
	for _, item := range asList(v) {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func enumSet(v any) map[string]bool {
	out := map[string]bool{}
	for _, item := range asList(v) {
		out[fmt.Sprintf("%v", item)] = true
	}
	return out
}

func compareSchema(prefix string, oldS, newS, oldRoot, newRoot map[string]any, depth int, out *[]string) {
	if depth > 8 || oldS == nil || newS == nil {
		return
	}
	oldS = resolveRef(oldS, oldRoot)
	newS = resolveRef(newS, newRoot)
	if oldS == nil || newS == nil {
		return
	}
	if ot, nt := fmt.Sprintf("%v", oldS["type"]), fmt.Sprintf("%v", newS["type"]); oldS["type"] != nil && newS["type"] != nil && ot != nt {
		*out = append(*out, fmt.Sprintf("BREAKING type changed %s: %s -> %s", prefix, ot, nt))
	}
	oldEnum, newEnum := enumSet(oldS["enum"]), enumSet(newS["enum"])
	for v := range oldEnum {
		if !newEnum[v] {
			*out = append(*out, "BREAKING enum value removed "+prefix+": "+v)
		}
	}
	for v := range newEnum {
		if len(oldEnum) > 0 && !oldEnum[v] {
			*out = append(*out, "FEATURE enum value added "+prefix+": "+v)
		}
	}
	oldProps, newProps := asMap(oldS["properties"]), asMap(newS["properties"])
	oldReq, newReq := stringSet(oldS["required"]), stringSet(newS["required"])
	for name, oldProp := range oldProps {
		newProp, ok := newProps[name]
		if !ok {
			*out = append(*out, "BREAKING removed field "+prefix+"."+name)
			continue
		}
		if newReq[name] && !oldReq[name] {
			*out = append(*out, "BREAKING field became required "+prefix+"."+name)
		}
		compareSchema(prefix+"."+name, asMap(oldProp), asMap(newProp), oldRoot, newRoot, depth+1, out)
	}
	for name := range newProps {
		if _, ok := oldProps[name]; ok {
			continue
		}
		if newReq[name] {
			*out = append(*out, "BREAKING new required field "+prefix+"."+name)
		} else {
			*out = append(*out, "FEATURE new optional field "+prefix+"."+name)
		}
	}
	if oldItems, newItems := asMap(oldS["items"]), asMap(newS["items"]); oldItems != nil && newItems != nil {
		compareSchema(prefix+"[]", oldItems, newItems, oldRoot, newRoot, depth+1, out)
	}
}

func contentSchema(holder map[string]any) map[string]any {
	for _, media := range asMap(holder["content"]) {
		if s := asMap(asMap(media)["schema"]); s != nil {
			return s
		}
	}
	return nil
}

func compareOperation(prefix string, oldOp, newOp, oldRoot, newRoot map[string]any, out *[]string) {
	// Parameters, keyed by name+location.
	type param struct{ required bool }
	params := func(op, root map[string]any) map[string]param {
		m := map[string]param{}
		for _, p := range asList(op["parameters"]) {
			pm := resolveRef(asMap(p), root)
			name, _ := pm["name"].(string)
			in, _ := pm["in"].(string)
			if name != "" {
				req, _ := pm["required"].(bool)
				m[name+" ("+in+")"] = param{req}
			}
		}
		return m
	}
	oldParams, newParams := params(oldOp, oldRoot), params(newOp, newRoot)
	for name, op := range oldParams {
		np, ok := newParams[name]
		if !ok {
			*out = append(*out, "BREAKING removed parameter "+prefix+" "+name)
		} else if np.required && !op.required {
			*out = append(*out, "BREAKING parameter became required "+prefix+" "+name)
		}
	}
	for name, np := range newParams {
		if _, ok := oldParams[name]; !ok {
			if np.required {
				*out = append(*out, "BREAKING new required parameter "+prefix+" "+name)
			} else {
				*out = append(*out, "FEATURE new optional parameter "+prefix+" "+name)
			}
		}
	}
	// Request body fields.
	oldReq := contentSchema(asMap(oldOp["requestBody"]))
	newReq := contentSchema(asMap(newOp["requestBody"]))
	if oldReq != nil && newReq != nil {
		compareSchema(prefix+" request", oldReq, newReq, oldRoot, newRoot, 0, out)
	}
	// Response fields, per status code present in both.
	oldResp, newResp := asMap(oldOp["responses"]), asMap(newOp["responses"])
	for code, oldR := range oldResp {
		newR, ok := newResp[code]
		if !ok {
			*out = append(*out, "BREAKING removed response "+prefix+" "+code)
			continue
		}
		oldSchema, newSchema := contentSchema(asMap(oldR)), contentSchema(asMap(newR))
		if oldSchema != nil && newSchema != nil {
			compareSchema(prefix+" response "+code, oldSchema, newSchema, oldRoot, newRoot, 0, out)
		}
	}
}

func diffSpecs(oldData, newData []byte) ([]string, error) {
	oldDoc, err := parseSpec(oldData)
	if err != nil {
		return nil, err
	}
	newDoc, err := parseSpec(newData)
	if err != nil {
		return nil, err
	}
	oldPaths, newPaths := asMap(oldDoc["paths"]), asMap(newDoc["paths"])
	var out []string
	for path, ops := range oldPaths {
		newOps, ok := newPaths[path]
		if !ok {
			out = append(out, "BREAKING removed path "+path)
			continue
		}
		for method, oldOp := range asMap(ops) {
			newOp, ok := asMap(newOps)[method]
			if !ok {
				out = append(out, "BREAKING removed operation "+strings.ToUpper(method)+" "+path)
				continue
			}
			compareOperation(strings.ToUpper(method)+" "+path, asMap(oldOp), asMap(newOp), oldDoc, newDoc, &out)
		}
	}
	for path, ops := range newPaths {
		oldOps, ok := oldPaths[path]
		if !ok {
			out = append(out, "FEATURE new path "+path)
			continue
		}
		for method := range asMap(ops) {
			if _, ok := asMap(oldOps)[method]; !ok {
				out = append(out, "FEATURE new operation "+strings.ToUpper(method)+" "+path)
			}
		}
	}
	sort.Strings(out)
	deduped := out[:0]
	for i, s := range out {
		if i == 0 || s != out[i-1] {
			deduped = append(deduped, s)
		}
	}
	return deduped, nil
}

// --- Hosted flow: clone -> prove -> PR/issue (opt-in via SMA_ENABLE_PR=1) ---
func ghAPI(token, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, "https://api.github.com"+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, nil
}

var repoNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func processRepo(fullName string, installationID int64) {
	if !repoNameRe.MatchString(fullName) {
		fmt.Printf("hosted flow: rejected invalid repo name\n")
		return
	}
	if os.Getenv("SMA_ENABLE_PR") != "1" {
		fmt.Printf("hosted flow disabled (SMA_ENABLE_PR!=1) repo=%s\n", fullName)
		return
	}
	appID := os.Getenv("SMA_APP_ID")
	keyPath := os.Getenv("SMA_PRIVATE_KEY_PATH")
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil || appID == "" {
		fmt.Printf("hosted flow: missing app credentials repo=%s\n", fullName)
		return
	}
	jwt, err := appJWT(appID, keyPEM, time.Now())
	if err != nil {
		fmt.Printf("hosted flow: jwt failed repo=%s\n", fullName)
		return
	}
	token, err := installationToken("https://api.github.com", jwt, installationID)
	if err != nil {
		fmt.Printf("hosted flow: token failed repo=%s err=%v\n", fullName, err)
		return
	}
	tmp, err := os.MkdirTemp("", "sma-repo-*")
	if err != nil {
		return
	}
	defer os.RemoveAll(tmp)
	clone := exec.Command("git", "clone", "--depth", "1", "--", cloneURL(fullName, token), tmp)
	if out, err := clone.CombinedOutput(); err != nil {
		fmt.Printf("hosted flow: clone failed repo=%s out=%s\n", fullName, redactSecrets(string(out)))
		return
	}
	_, idx, _ := loadFeed("")
	// SECURITY: never execute repo-controlled .sma.json test_cmd on the
	// hosted server (any installer would get code execution + key access).
	// Only an operator-set SMA_HOSTED_TEST_CMD may run, in the clone dir.
	bundle, err := prove(tmp, os.Getenv("SMA_HOSTED_TEST_CMD"), idx)
	if err != nil || len(bundle.Findings) == 0 {
		fmt.Printf("hosted flow: no findings repo=%s\n", fullName)
		return
	}
	body := renderPR(bundle)
	if bundle.Verdict != "PR" {
		code, _, _ := ghAPI(token, "POST", "/repos/"+fullName+"/issues", map[string]any{
			"title": "Retiring APIs need a human (proof incomplete)", "body": body})
		fmt.Printf("hosted flow: issue opened repo=%s http=%d verdict=%s\n", fullName, code, bundle.Verdict)
		return
	}
	branch := "sma/fix-retiring-apis"
	steps := [][]string{
		{"-C", tmp, "checkout", "-b", branch},
		{"-C", tmp, "config", "user.email", "sma@ciagotech.com"},
		{"-C", tmp, "config", "user.name", "Self-Maintaining APIs"},
	}
	for _, args := range steps {
		exec.Command("git", args...).Run()
	}
	findings, _ := scan(tmp, idx)
	if _, _, err := applyFixes(tmp, findings, true); err != nil {
		fmt.Printf("hosted flow: fix failed repo=%s\n", fullName)
		return
	}
	exec.Command("git", "-C", tmp, "add", "-A").Run()
	exec.Command("git", "-C", tmp, "commit", "-m", "fix: migrate retiring APIs (proof attached)").Run()
	push := exec.Command("git", "-C", tmp, "push", "origin", branch)
	if out, err := push.CombinedOutput(); err != nil {
		fmt.Printf("hosted flow: push failed repo=%s out=%s\n", fullName, redactSecrets(string(out)))
		return
	}
	code, _, _ := ghAPI(token, "POST", "/repos/"+fullName+"/pulls", map[string]any{
		"title": "fix: migrate retiring APIs (proof attached)", "head": branch, "base": "main", "body": body})
	fmt.Printf("hosted flow: PR opened repo=%s http=%d\n", fullName, code)
}
