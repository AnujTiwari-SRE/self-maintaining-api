<p align="center"><img src="assets/logo-256.png" width="160" alt="Self-Maintaining APIs logo"></p>

# Self-Maintaining APIs (working title)

**When OpenAI or Anthropic retires a model, find it in your code and open a tested fix PR.**

`sma` is a free, self-hosted scanner. Your code never leaves your machine.

## Why
Providers retire models on their schedule. `gpt-4o-2024-08-06` stops working
2027-01-14; `claude-opus-4-5-20251101` on 2027-01-22. Dependabot bumps packages;
it does not see server-side retirements or rewrite call sites. This does.

## Install
Download a binary from Releases (Linux/macOS/Windows) and verify `checksums.txt`, or build:
`go build -o sma .` (Go 1.24+, zero dependencies).

## Use
```
sma feed                    # retiring models this build knows about
sma baseline .   # blast-radius report
sma scan .                  # findings with file:line and shutdown dates (exit 1 if any)
sma scan . --json
sma fix .                   # dry-run diff; only auto-fixable code/config
sma fix . --write
sma prove . --test-cmd "go test ./..."   # tests before/after in a temp copy; proof bundle JSON
sma pr . --test-cmd "..."   # PR title/body if proof PASSes, else honest issue body
sma open-pr . --test-cmd "..."        # dry-run plan
sma open-pr . --test-cmd "..." --yes  # branch, fix, commit, push, gh pr create (proof PASS only)
sma open-mr . --yes                   # GitLab twin (glab mr create)
sma scan . --sarif                    # SARIF for GitHub code scanning
# .sma.json: {"test_cmd": "go test ./..."}  # then prove/open-pr need no --test-cmd
```

## Trust rules
- Exact model-ID match only. Every feed entry carries its provider source.
- Only `fixability=auto` in code/config is patched. Comments, tests and
  high-risk changes, catalog/pricing tables and docs are reported, never patched.
- A fix PR is proposed only when every required check PASSes.
  Any FAIL or UNKNOWN means issue-only. UNKNOWN never PASSes.
- Never auto-merge. Behavioural equivalence is not guaranteed; a human reviews.
- No telemetry, no network calls, no secrets in proof bundles.

## Status
v0.5.0: scanner, fixer, proof gate and PR renderer. GitLab MR flow shipped; hosted GitHub App webhook intake shipped (see GITHUB-APP.md), clone-prove-PR hosted step next. Design partners welcome — open an issue.

## Licence
Apache-2.0. Built by Ciago Technologies.

