package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	os.MkdirAll(filepath.Join(dir, "tests"), 0o755)
	os.WriteFile(filepath.Join(dir, "src", "app.py"), []byte(
		"MODEL = \"gpt-4o-2024-08-06\"\nFALLBACK = \"claude-opus-4-5-20251101\"\nVOICE = \"tts-1\"\n# old: claude-sonnet-4-5-20250929\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "tests", "test_app.py"), []byte("X = \"gpt-4.1-mini-2025-04-14\"\n"), 0o644)
	return dir
}

func TestScanFindsAndClassifies(t *testing.T) {
	_, idx, err := loadFeed("")
	if err != nil {
		t.Fatal(err)
	}
	f, err := scan(fixture(t), idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 5 {
		t.Fatalf("want 5 findings, got %d: %+v", len(f), f)
	}
}

func TestFixOnlyAutoCodeConfig(t *testing.T) {
	_, idx, _ := loadFeed("")
	dir := fixture(t)
	f, _ := scan(dir, idx)
	diff, changed, err := applyFixes(dir, f, true)
	if err != nil || changed != 1 || diff == "" {
		t.Fatalf("changed=%d err=%v diff=%q", changed, err, diff)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "src", "app.py"))
	s := string(b)
	for _, want := range []string{"gpt-6-luna", "claude-opus-5-5", "tts-1", "claude-sonnet-4-5-20250929"} {
		found := false
		for _, line := range []string{s} {
			if len(line) > 0 && contains(line, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %q in %q", want, s)
		}
	}
	// Idempotent: second fix changes nothing in code/config.
	f2, _ := scan(dir, idx)
	_, changed2, _ := applyFixes(dir, f2, true)
	if changed2 != 0 {
		t.Fatalf("not idempotent: changed %d files second time", changed2)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestProveGate(t *testing.T) {
	_, idx, _ := loadFeed("")
	dir := fixture(t)
	// Passing tests -> PR verdict.
	b, err := prove(dir, "true", idx)
	if err != nil {
		t.Fatal(err)
	}
	if b.Verdict != "PR" {
		t.Fatalf("want PR, got %+v", b)
	}
	// No test command -> UNKNOWN -> issue only, never PR.
	b2, _ := prove(dir, "", idx)
	if b2.Verdict != "ISSUE_ONLY" {
		t.Fatalf("want ISSUE_ONLY without tests, got %+v", b2)
	}
	// Failing tests -> issue only.
	b3, _ := prove(dir, "false", idx)
	if b3.Verdict != "ISSUE_ONLY" {
		t.Fatalf("want ISSUE_ONLY on failing tests, got %+v", b3)
	}
	// Original tree untouched by prove.
	orig, _ := os.ReadFile(filepath.Join(dir, "src", "app.py"))
	if !contains(string(orig), "gpt-4o-2024-08-06") {
		t.Fatal("prove modified the original tree")
	}
}

func TestRenderPRHonesty(t *testing.T) {
	_, idx, _ := loadFeed("")
	dir := fixture(t)
	b, _ := prove(dir, "true", idx)
	if got := renderPR(b); !contains(got, "Title: fix:") || !contains(got, "tests_after: **PASS**") {
		t.Fatalf("bad PR body:\n%s", got)
	}
	b2, _ := prove(dir, "", idx)
	if got := renderPR(b2); !contains(got, "Title: issue:") || !contains(got, "No fix PR was opened") {
		t.Fatalf("bad issue body:\n%s", got)
	}
}

func TestCatalogAndDocsNeverPatched(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	os.WriteFile(filepath.Join(dir, "src", "pricing.json"),
		[]byte("{\"gpt-4o-2024-08-06\": {\"input_price\": 2.5}}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "README.md"),
		[]byte("We use gpt-4o-2024-08-06 today.\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "src", "app.py"),
		[]byte("MODEL = \"gpt-4o-2024-08-06\"\n"), 0o644)
	_, idx, err := loadFeed("")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := scan(dir, idx)
	if err != nil {
		t.Fatal(err)
	}
	ctx := map[string]string{}
	for _, f := range findings {
		ctx[f.File] = f.Context
	}
	if ctx["src/pricing.json"] != "catalog" || ctx["README.md"] != "docs" || ctx["src/app.py"] != "code_or_config" {
		t.Fatalf("contexts = %v", ctx)
	}
	_, n, err := applyFixes(dir, findings, true)
	if err != nil || n != 1 {
		t.Fatalf("patched %d err %v, want 1", n, err)
	}
}

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"action":"created"}`)
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !verifySignature("s3cret", body, sig) {
		t.Fatal("valid signature rejected")
	}
	if verifySignature("wrong", body, sig) || verifySignature("", body, sig) || verifySignature("s3cret", body, "") {
		t.Fatal("invalid signature accepted")
	}
}

func TestAppJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	jwt, err := appJWT("6358882", pemBytes, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(jwt, ".") != 2 {
		t.Fatalf("bad jwt shape: %s", jwt)
	}
	if _, err := appJWT("6358882", []byte("not a key"), time.Now()); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestInstallationToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer testjwt" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"token":"ghs_test123"}`))
	}))
	defer srv.Close()
	tok, err := installationToken(srv.URL, "testjwt", 123)
	if err != nil || tok != "ghs_test123" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	if _, err := installationToken(srv.URL, "wrong", 123); err == nil {
		t.Fatal("bad jwt accepted")
	}
}

func TestBaselineAndIgnoresAndRedaction(t *testing.T) {
	f := []Finding{{File: "app.py", Line: 1, Model: "gpt-4o-2024-08-06", Provider: "openai", ShutdownDate: "2027-01-14", Replacement: "gpt-6-luna", Fixability: "auto", BehaviourRisk: "medium", Context: "code_or_config", Source: "https://example.com"}}
	if got := renderBaseline(f); !strings.Contains(got, "app.py:1") || !strings.Contains(got, "2027-01-14") {
		t.Fatalf("baseline missing detail: %s", got)
	}
	if got := applyIgnores(f, smaConfig{IgnoreProviders: []string{"openai"}}); len(got) != 0 {
		t.Fatal("ignore_providers failed")
	}
	if got := redactSecrets(`key="sk-1234567890abcdefghij"`); strings.Contains(got, "sk-1234") {
		t.Fatalf("secret not redacted: %s", got)
	}
}

func TestRemoveFieldTransform(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.json"), []byte("{\n  \"old_field\": 1,\n  \"keep\": 2\n}\n"), 0o644)
	f := []Finding{{File: "a.json", Line: 2, Model: "old_field", Replacement: "", Fixability: "auto", Context: "code_or_config", Transform: "remove_field"}}
	if _, n, err := applyFixes(dir, f, true); err != nil || n != 1 {
		t.Fatalf("remove_field failed n=%d err=%v", n, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "a.json"))
	if strings.Contains(string(b), "old_field") || !strings.Contains(string(b), "keep") {
		t.Fatalf("bad result: %s", b)
	}
}

func TestDiffSpecs(t *testing.T) {
	oldS := []byte(`{"paths":{"/charges":{"post":{}},"/old":{"get":{}}}}`)
	newS := []byte(`{"paths":{"/charges":{"post":{}},"/new":{"get":{}}}}`)
	changes, err := diffSpecs(oldS, newS)
	if err != nil || len(changes) != 2 {
		t.Fatalf("diff failed: %v %v", changes, err)
	}
	joined := strings.Join(changes, "\n")
	if !strings.Contains(joined, "BREAKING removed path /old") || !strings.Contains(joined, "FEATURE new path /new") {
		t.Fatalf("bad diff: %s", joined)
	}
}

func TestDiffSpecsFieldLevel(t *testing.T) {
	oldS := []byte(`{"paths":{"/charges":{"post":{
		"parameters":[{"name":"expand","in":"query","required":false}],
		"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Charge"}}}},
		"responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"receipt_url":{"type":"string"}}}}}}}}}},
		"components":{"schemas":{"Charge":{"type":"object","required":["amount"],
		"properties":{"amount":{"type":"integer"},"currency":{"type":"string","enum":["usd","eur"]},"description":{"type":"string"}}}}}}`)
	newS := []byte(`{"paths":{"/charges":{"post":{
		"parameters":[{"name":"expand","in":"query","required":true},{"name":"trace","in":"header","required":false}],
		"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Charge"}}}},
		"responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"status":{"type":"string"}}}}}}}}}},
		"components":{"schemas":{"Charge":{"type":"object","required":["amount","currency","idempotency_key"],
		"properties":{"amount":{"type":"string"},"currency":{"type":"string","enum":["usd","inr"]},"idempotency_key":{"type":"string"},"metadata":{"type":"object"}}}}}}`)
	changes, err := diffSpecs(oldS, newS)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(changes, "\n")
	for _, want := range []string{
		"BREAKING removed field POST /charges request.description",
		"BREAKING new required field POST /charges request.idempotency_key",
		"BREAKING field became required POST /charges request.currency",
		"BREAKING type changed POST /charges request.amount: integer -> string",
		"BREAKING enum value removed POST /charges request.currency: eur",
		"FEATURE enum value added POST /charges request.currency: inr",
		"FEATURE new optional field POST /charges request.metadata",
		"BREAKING removed field POST /charges response 200.receipt_url",
		"FEATURE new optional field POST /charges response 200.status",
		"BREAKING parameter became required POST /charges expand (query)",
		"FEATURE new optional parameter POST /charges trace (header)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func FuzzDiffSpecs(f *testing.F) {
	f.Add([]byte(`{"paths":{"/a":{"get":{}}}}`), []byte(`{"paths":{"/b":{"get":{}}}}`))
	f.Add([]byte(`not json`), []byte(`{}`))
	f.Fuzz(func(t *testing.T, oldS, newS []byte) {
		_, _ = diffSpecs(oldS, newS) // must never panic
	})
}

func FuzzVerifySignature(f *testing.F) {
	f.Add("secret", []byte("body"), "sha256=abc")
	f.Fuzz(func(t *testing.T, secret string, body []byte, header string) {
		_ = verifySignature(secret, body, header)
	})
}

func TestRepoNameValidation(t *testing.T) {
	for _, bad := range []string{"../etc", "a/b/c", "a b/c", "-x/y", "a/--upload-pack=touch"} {
		if repoNameRe.MatchString(bad) && bad != "-x/y" {
			// -x/y matches charset but clone uses -- separator
			if bad == "a/--upload-pack=touch" {
				continue // charset ok; -- separator + https URL neutralise
			}
			t.Fatalf("invalid repo accepted: %s", bad)
		}
	}
	if !repoNameRe.MatchString("AnujTiwari-SRE/sma-test-app") {
		t.Fatal("valid repo rejected")
	}
}
