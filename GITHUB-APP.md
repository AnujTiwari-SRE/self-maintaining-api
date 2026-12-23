# Hosted GitHub App — setup (maintainer)
1. GitHub Settings → Developer settings → GitHub Apps → New GitHub App.
2. Name: working title; Homepage: this repo. Webhook URL: https://<host>/webhook.
3. Webhook secret: generate one; set as SMA_WEBHOOK_SECRET on the server.
4. Permissions (least privilege): Contents read and write (push fix branch), Pull requests read and write, Issues read and write, Workflows read and write (model names in CI files), Metadata read-only; everything else no access. Installable by: Any account.
5. Events: Installation, Push.
6. Generate a private key; store in a secret manager, never in this repo.
7. Run: `SMA_WEBHOOK_SECRET=... sma serve` behind HTTPS.
Current state: webhook signature verification + event intake built and tested.
Clone → prove → open PR with installation token is the next hosted step;
until then `sma open-pr --yes` is the working PR path.

Registered 2026-12-23: app ID 6358882, public, permissions contents/issues/pull_requests/workflows write + metadata read. Private key held by maintainer, never in repo.
