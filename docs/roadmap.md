# Roadmap

Phases 1 to 3 are in scope. Phase 4 is stretch. See [design.md](design.md) for the reasoning.

## Phase 1: core, dashboard, HA channel, `ask`

Goal: a working approval loop that can't be forged, which is useful on its own.

- [x] Project skeleton: `pyproject.toml` (uv), package `agent_secrets_proxy`, ruff, pytest, CI
- [x] SQLite schema: requests, decisions, hash-chained audit log, plus an `asp audit verify` command
- [x] Request state machine and policy engine (YAML), with unit tests
- [x] MCP server (streamable HTTP, localhost): `list_capabilities`, `request`, `status`, `cancel`
- [x] Executor interface, plus the `ask` executor
- [x] Channel interface and approval router (fan-out, first authenticated answer wins, resolve the rest)
- [x] Home Assistant channel: own HA user, actionable notification with a code unique to the request, websocket listener, `context.user_id` check, clear by tag
- [x] Test: a forged `mobile_app_notification_action` from a non-approver token is rejected
- [x] Dashboard: login (argon2 hash), Pending, History, Request detail, Health with "send test approval"
- [x] systemd unit with hardening (`deploy/agent-secrets-proxy.service`)
- [x] Web Push channel: enrolment with a non-extractable device key, signed one-tap decisions, revoke, encrypted payloads
- [ ] `agent_secrets_proxy` role in the homelab repo (on node-01, HTTPS via `tailscale serve`)
- [ ] Connect Claude Code to the MCP server; use `ask` for confirm-first actions

## Phase 2: Vaultwarden backend and `card.fill`

- [ ] Secret backend interface, plus Vaultwarden via `bw` for a dedicated account (`payments@home`)
- [ ] CDP client: attach to the active tab, walk the frame tree and cross-origin frames
- [ ] Field discovery: `autocomplete` attributes and a table of payment providers (Stripe, Adyen, Braintree, Checkout.com)
- [ ] `card.fill` pre-check (domain, HTTPS, fields, allowed frame origins) and execute (re-check, `Input.insertText`)
- [ ] Policy: per-transaction and daily caps, cooldown, at most one pending
- [ ] Dashboard: Spend view; claimed vs verified details in Request detail
- [ ] Local cross-origin test checkout, plus a Stripe test-mode run
- [ ] Dry-run mode
- [ ] First real use with a virtual card with a low limit

## Phase 3: `login.fill` and `http.request`

- [ ] `login.fill`: username and password fields, domain match against the item's URIs, time-boxed grants
- [ ] Move website logins off the agent-readable `bw-session`
- [ ] `http.request`: host- and path-pinned credentials, scrubbing secret values from responses
- [ ] Move the HA token out of the agent's MCP config

## Phase 4: stretch

- [ ] More channels: ntfy, Telegram (Web Push was moved into phase 1)
- [ ] Screenshot in the HA notification
- [ ] Passkey or fingerprint login (WebAuthn) for dashboard approvals
- [ ] Stripe Link agent wallet as a second card option (single-use card per approved purchase); check UK availability
