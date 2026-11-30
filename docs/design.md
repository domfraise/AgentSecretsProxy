# AgentSecretsProxy: design

Status: draft, agreed 2026-11-27. Phases 1 to 3 are in scope; phase 4 is stretch. See [roadmap.md](roadmap.md).

## Problem

An AI agent (Claude Code on the jumpbox) sometimes needs to use secrets: pay with a card, log in to a website, call an API with a token. Today the secrets are readable by the agent's own Unix user (for example the `bw` session key in `~/.config/bw-session`), so keeping them hidden is a convention the agent follows, not a boundary. Nothing requires a human to approve each use.

## Goals

1. **The agent never holds secret values.** Secrets live where the agent's Unix user cannot read them, and AgentSecretsProxy (ASP) uses them itself.
2. **A human approves each use**, unless a policy says otherwise, through any of several approval channels (Home Assistant first).
3. **The agent cannot approve its own requests**, even though it runs on the same machine and has its own Home Assistant token.
4. **Requests and decisions can be checked afterwards**, through a dashboard and an append-only audit log.
5. **No LLM in the decision path.** Policy and checks are deterministic code.

## Non-goals

- Hiding a card number from the agent after it has been typed into a page the agent also controls. The agent can read the page through CDP or screenshots. A virtual card with a low limit caps that risk.
- Protecting against root on the jumpbox.
- Multi-user or multi-tenant setups. There is one approver (Dom).

## Existing projects (checked 2026-11-27)

None combines self-hosting, isolation from the agent's user, per-use human approval over pluggable channels, filling card fields in cross-origin checkout frames, and a dashboard. Pieces worth borrowing from:

| Project | Useful for | Gap |
|---|---|---|
| pop-pay (`100xPercent/pop-pay-python`, MIT) | Card fill over CDP, budgets, SQLite audit log | Approval is automatic (rules plus keyword or LLM checks); vault in the agent user's `~/.config` |
| Hermes Agent `tools/browser_vault_tool.py` (MIT) | Classifying fields, confirming a payment fill | Built into Hermes; can't reach cross-origin payment frames (their issue #132541) |
| psh-now (`passy-ai/psh-now`, MIT) | Approval flow: blocking request, phone web app, audit log | Approval only, no secrets |
| agentgate (`monteslu/agentgate`, ISC) | Reads pass, writes wait for approval | Fixed set of APIs, no browser |
| Stripe Link agent wallet | Single-use card per approved purchase | Hosted; USD only per Browserless docs. Phase 4 stretch goal |

## Architecture

```
               ┌──────────────── AgentSecretsProxy (system user "asp") ────────────────┐
 Claude ─MCP─▶ │ Request API ─▶ Policy engine ─▶ Approval router ─┬─▶ HA channel ─▶ phone │
 (mobian)      │                                   ▲             ├─▶ Dashboard          │
               │                                   │ decision    └─▶ (ntfy, Telegram…)  │
               │                                   ▼                                    │
               │ Executors: ask · card.fill · login.fill · http.request                 │
               │ Secret backends: Vaultwarden (dedicated account) · local encrypted file│
               │ SQLite: requests, decisions, hash-chained audit log                    │
               └────────────────────────────────────────────────────────────────────────┘
```

Runtime: Python, FastAPI, SQLite, server-rendered HTML (no frontend build). Runs as a systemd service under its own system user on the jumpbox, next to the Chromium that the agent drives over CDP.

### Plug-in points

**Executors** are the actions ASP can carry out. Each one declares:
- a parameter schema (what the agent sends),
- `precheck(params)`: facts ASP verifies for itself before asking, for example the real tab domain, the fields found, a screenshot. These are shown separately from what the agent claimed.
- `execute(params, facts)`: does the work and returns a result with no secret in it.
- re-validation: `execute` re-checks the facts from `precheck` (same tab, same domain, same fields) and fails if anything changed.

| Executor | Phase | What it does |
|---|---|---|
| `ask` | 1 | Approve or deny only. The agent does the action itself. |
| `card.fill` | 2 | Types a stored card into the checkout in the agent's browser |
| `login.fill` | 3 | Types a stored username and password into a login form |
| `http.request` | 3 | Makes an HTTP request with a stored credential added, pinned to allowed hosts |

**Approval channels** implement:
```python
class Channel(Protocol):
    name: str
    async def send(self, req: ApprovalRequest) -> ChannelHandle: ...
    async def decisions(self) -> AsyncIterator[AuthenticatedDecision]: ...
    async def resolve(self, handle: ChannelHandle, outcome: Outcome) -> None: ...  # clear or update the message
    async def health(self) -> ChannelHealth: ...
```
A request goes to every channel the policy allows, all at once. The first *authenticated* decision wins, and the other channels are then resolved (for example, the HA notification is cleared). Each channel is responsible for proving the decision came from the approver, not the agent (see "Approval authenticity").

**Secret backends** implement `list() -> [SecretMeta]` (names, kinds and non-secret metadata such as last 4 digits and expiry month) and `resolve(id) -> Secret`, which is only called inside `execute`. Phase 2 uses Vaultwarden via the `bw` CLI, logged in as a dedicated account (`payments@home`) that can see only its own collection. A local encrypted file is a fallback.

**Policy** is YAML per executor, for example:
```yaml
card.fill:
  require_approval: always
  channels: [home_assistant, dashboard]
  timeout: 5m
  cooldown_after_deny: 10m
  max_pending: 1
  limits: { per_transaction: 150 GBP, per_day: 300 GBP }
  allowed_frame_origins: [js.stripe.com, checkoutshopper-live.adyen.com, assets.braintreegateway.com, frames.checkout.com]
login.fill:
  require_approval: always
  grants: { allow: true, max_duration: 30m }   # "allow example.com for 30 min"
http.request:
  require_approval: first_use_per_host
  hosts:
    homeassistant.local:8123: { secret: ha_token, auth: bearer, paths: ["/api/*"] }
```
Policy changes are deployed through Ansible, so every change is reviewed in git.

### Request lifecycle

```
pending ─▶ approved ─▶ executing ─▶ succeeded | failed
   ├─▶ denied
   ├─▶ expired      (timeout)
   └─▶ cancelled    (by the agent, or because a re-check failed)
auto_denied         (policy rejects it before anyone is asked)
```

### Agent interface (MCP, streamable HTTP on localhost)

- `list_capabilities()`: the available executors, secret names and metadata (never values), and current limits.
- `request(action, params, reason)`: blocks until a final state or until a wait limit is reached, then returns `{request_id, status, result}`.
- `status(request_id)` and `cancel(request_id)`.

The agent's MCP bearer token only says who is asking. It grants nothing on its own.

## Approval authenticity

The agent runs on the same host and can reach localhost, the tailnet and Home Assistant. Each channel has to resist forged approvals.

**Home Assistant channel**
- ASP sends notifications through its own HA user and token, not the agent's.
- Each action ID carries a random code unique to the request (`ASP_APPROVE_<id>_<nonce>`).
- A `mobile_app_notification_action` event is accepted only if its `context.user_id` is the approver's HA user. An event the agent fires with its own token has the agent's user ID and is rejected. **This must have an automated test.**
- The approve button sets `authenticationRequired`, which asks the companion app to require an unlocked phone. Whether Android honours this is still to be checked.
- Requirements on the HA side: the agent's HA user must not be an approver user, and ideally not an admin. The approver's `mobile_app` webhook ID must stay secret, because anyone who knows it can make the app's webhook fire events stamped with the approver's user ID. The agent has no access to HA's `.storage`, where it is kept.
- Events with no `user_id` (for example from automations, which the agent could create through its HA tools) are rejected.
- The notification uses a `tag`, so `resolve` can clear it.

**Web Push channel** (the strong one-tap channel)
- Enrolment (behind the dashboard login, over HTTPS): the phone's browser creates an ECDSA P-256 key pair with a **non-extractable** private key, subscribes to push, and registers the public key and subscription.
- Each approval push carries a random one-time challenge. Payloads are end-to-end encrypted (RFC 8291 `aes128gcm`, with VAPID), so the push service can't read them.
- Tapping Approve or Deny makes the service worker sign `asp-approval|<request_id>|<decision>|<challenge>` and post it to `/push/decide`. ASP accepts it only if the signature verifies against an enrolled, unrevoked device and the challenge is the one sent for that request. A challenge works once.
- The agent can't produce a valid decision: it would need the device's private key. Enrolling a new device needs the dashboard password.
- A push service answer of 404 or 410 revokes the device's subscription automatically. Devices can be revoked on the dashboard.

**Why HA buttons aren't enough for high-risk actions:** on node-01, Home Assistant runs as a rootless container under the same user the agent can SSH in as. The agent could read HA's `.storage`, including the phone's `mobile_app` webhook ID, and fire a reply stamped as the approver. So policy restricts deploys and card fills to `web_push` (and `dashboard`); HA buttons are only for low-risk `ask` requests.

**Dashboard channel**
- Approving or denying requires a login session. In phase 1 the password is stored as an argon2 hash in the Ansible vault; passkey or fingerprint login (WebAuthn) is a phase 4 upgrade.
- CSRF protection, `SameSite=Strict` cookies, and the service bound to the Tailscale address. Tailscale is an extra layer, not the protection, because the agent is on the tailnet too.

## Isolation

- System user `asp`, no login shell. Data directory `/var/lib/agent-secrets-proxy` (systemd `StateDirectory`) with mode 0700. The agent's user has no sudo rule for `asp`.
- The systemd unit uses `ProtectHome=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict` with the state directory as the only writable path, and `PrivateTmp=yes`.
- Its own secrets (the HA token, the Vaultwarden login, the dashboard password hash) come from the Ansible vault, which Dom populates.
- The CDP port (`127.0.0.1:9222`) is shared with the agent. That's inherent to filling forms in the agent's browser.

## `card.fill` in detail

1. The agent reaches the checkout and calls `request("card.fill", {card, amount, currency, description})`.
2. In `precheck`, ASP attaches to Chromium over CDP and reads the active tab's top-level URL, which must be HTTPS. It walks the frame tree, attaching to cross-origin frames, which run as separate targets with site isolation. It finds card fields by:
   - the `autocomplete` attributes `cc-number`, `cc-exp`, `cc-exp-month`, `cc-exp-year`, `cc-csc` and `cc-name`;
   - a table of known payment providers' frames and field patterns (Stripe, Adyen, Braintree, Checkout.com, to be confirmed against live pages).

   Fields must be in the top-level page or in a frame whose origin is on `allowed_frame_origins`. The agent may pass a hint (which frame), but ASP checks it the same way.
3. Policy runs: amount caps, the daily cap, cooldown, at most one pending request.
4. The approval notification shows the verified domain and the fields found next to the claimed amount, description and the card's last 4 digits.
5. On approval, ASP re-checks that the tab, domain and fields are unchanged, focuses each field and types it with `Input.insertText` (not by setting `.value`, which providers' scripts ignore). It handles a single "MM / YY" field or separate dropdowns.
6. It returns `{filled: ["number", "expiry", "cvc"], provider: "stripe"}`. The agent clicks "Place order", and 3-D Secure in the banking app works as a second, independent approval.

If ASP can't confidently identify the fields, it refuses.

## Audit log

An append-only table where each row stores the SHA-256 of the previous row (a hash chain). Each row records the request, the claimed parameters (secret values never), the verified facts, the policy outcome, the channels notified, the decision with channel and approver identity, the execution result and timestamps. A `verify` command checks the chain. Optionally, entries are mirrored to the HA logbook.

## Dashboard

| View | Contents |
|---|---|
| Pending | Live requests, approve and deny, a countdown to timeout |
| History | Filter by executor, status, channel and date |
| Request detail | Timeline, claimed vs verified details, screenshot, the policy rules that applied |
| Health | Status of each channel, secret backend (unlocked?) and browser (reachable?), plus "send test approval" per channel |
| Spend | Card fills today and this month against the caps |
| Policy | Read-only view of the current policy |

## Testing

- Unit tests for the policy engine and the request state machine.
- A test that a **forged HA approval** (an event fired with a non-approver token) is rejected.
- A local test checkout: a shop page on one origin with a card frame from another origin, served locally, filled through a real Chromium.
- A Stripe test-mode checkout with the test card `4242 4242 4242 4242`.
- A dry-run mode: the executor runs everything except the final write or typing.

## Deployment

The code lives in this repo. Deployment to the jumpbox goes through an `agent_secrets_proxy` role in the homelab repo, which installs a tagged release, the systemd unit, the system user, the policy and the secrets. The rule that only `main` is deployed applies there.

## Open questions

- Can the HA Android companion app require the phone to be unlocked for a notification action?
- The `asp` user needs its own HA account. Which permissions does it need to subscribe to `mobile_app_notification_action`? `claude_login_watch` needed an admin token for this.
- The exact field patterns for each payment provider, to be confirmed against live checkouts.
