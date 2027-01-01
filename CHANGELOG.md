# Changelog
## v0.18.0 — 2027-01-01
Security headers on all responses (CSP, frame deny, referrer, no-store) for ZAP baseline; structured JSON logging for webhook events.
## v0.17.0 — 2026-12-28
Security audit fixes: hosted flow never executes repo-controlled test_cmd (operator SMA_HOSTED_TEST_CMD only), repo name validation, clone separator, test timeout + scrubbed env.
## v0.16.0 — 2026-12-26
Hosted flow wiring: webhook -> clone -> prove -> PR (proof PASS) or issue, opt-in SMA_ENABLE_PR=1.
## v0.15.0 — 2026-12-25
Graceful shutdown on SIGTERM/SIGINT, fuzz tests for spec diff and signature verification.
## v0.14.0 — 2026-12-25
Production hardening: HTTP server/client timeouts, method checks, security header, symlink-safe scan, snippet secret redaction.
## v0.13.0 — 2026-12-25
Field-level OpenAPI diff: removed/new-required/type-changed fields, enum changes, parameters, $ref resolution.
## v0.12.0 — 2026-12-25
OpenAPI spec diff (`sma diff old.json new.json`): removed paths/operations are BREAKING, new paths are FEATURE.
## v0.11.0 — 2026-12-25
Transform library: replace, rename_field, remove_field. Slack provider (assisted).
## v0.10.0 — 2026-12-25
MCP server (`sma mcp`, scan/baseline/feed tools for coding agents), digest command (quiet when clear).
## v0.9.0 — 2026-12-25
More providers: GitHub Actions runner retirements (ubuntu-22.04, macos-14), Stripe Endive payment_method_types (assisted), Twilio Notify EOL (assisted).
## v0.8.0 — 2026-12-25
Baseline blast-radius report (`sma baseline`), .sma.json ignore rules (providers/models/paths), secret redaction in reports.
## v0.7.0 — 2026-12-23
Installation-token exchange built + tested (mock GitHub API). Signed webhook delivery proven locally (installation + push, HTTP 200; unsigned 401).
## v0.6.1 — 2026-12-23
Fix: prove copy now preserves executable bit, so ./test.sh style test commands run in the proof sandbox.
## v0.6.0 — 2026-12-23
GitHub App registered (self-maintaining-api-ciago, ID 6358882, least-privilege). App JWT (RS256) signing built + tested for installation-token flow.
## v0.5.0 — 2026-12-21
`sma serve` GitHub App webhook server (HMAC verified, healthz), GITHUB-APP.md setup, install.sh with checksum verification.
## v0.4.0 — 2026-12-21
`sma open-mr` (GitLab, glab), `sma scan --sarif` for code-scanning, `.sma.json` config (`test_cmd`) so prove/open-pr need no flags.
## v0.3.0 — 2026-12-21
`sma open-pr`: proof-gated branch/commit/push + `gh pr create`; dry-run by default, `--yes` executes, non-PASS opens nothing.
## v0.2.0 — 2026-12-21
Catalog/pricing/model-list and docs hits are classified `catalog`/`docs`: reported, never patched. Only real code/config call sites are auto-fixed.
## v0.1.0 — 2026-12-21
First public release: `scan`, `fix`, `prove`, `pr`, `feed`, `version`.
Feed v1: 9 OpenAI/Anthropic retirement entries with provider sources.
Proof gate: PR only on all-PASS; UNKNOWN/FAIL is issue-only; never auto-merge.
