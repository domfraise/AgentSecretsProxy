# AgentSecretsProxy

Lets an AI agent use secrets (payment cards, website logins, API tokens) without ever holding them, and only with a human's approval.

The agent asks AgentSecretsProxy (ASP) to do something, such as "fill my card into this checkout". ASP checks the page for itself and asks you to approve through Home Assistant or its dashboard. If you approve, ASP does the action. The agent gets back a result, never the secret.

Status: phase 1 (approval loop) is built: the `ask` action, the Web Push, Home Assistant and dashboard channels, the MCP interface and the audit log. Card and login filling come in phases 2 and 3. See [docs/design.md](docs/design.md) and [docs/roadmap.md](docs/roadmap.md).

## How it fits together

- **Agents** connect over MCP (streamable HTTP on localhost) with a bearer token, and call `list_capabilities`, `request`, `status` and `cancel`.
- **Approvers** get Approve/Deny buttons in their phone's notification shade. Web Push taps are signed by a key that never leaves the phone. Home Assistant notifications and the dashboard also work. Policy says which channels may approve each action, and the first authenticated answer wins.
- **ASP** runs as its own system user, so the agent's Unix user can't read its data or secrets.

## Running it

```sh
uv sync
uv run asp hash-password            # dashboard password hash, saved to a file only ASP can read
uv run asp new-agent-token          # a token for the agent, plus the hash for ASP's config
uv run asp serve -c config.yaml     # see deploy/config.example.yaml
uv run asp audit-verify -c config.yaml
```

`deploy/agent-secrets-proxy.service` is a hardened reference systemd unit. `deploy/requirements.txt` holds the hash-pinned runtime dependencies used for deployment (`pip install --require-hashes`). Regenerate it after changing dependencies:

```sh
uv export --frozen --no-dev --no-emit-project --format requirements-txt -o deploy/requirements.txt
```

### Connecting Claude Code

```sh
claude mcp add --transport http agent-secrets-proxy http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer <token from asp new-agent-token>"
```

### Enrolling a phone for Web Push

The dashboard must be served over HTTPS (for example with `tailscale serve`). On the phone, in Chrome: open the dashboard, log in, go to **Devices** and tap **Enable approvals on this phone**. Then use **Health → Send test via web_push**.

### Home Assistant requirements

These matter for security. See "Approval authenticity" in the design doc.

- ASP uses **its own HA user and token** to send notifications and receive replies.
- `approver_user_ids` is the HA user that **your phone's companion app is registered to**.
- The agent's HA user must **not** be an approver user. Ideally it shouldn't be an HA admin either.
- Never log in to the dashboard from a browser the agent controls.

## Development

```sh
uv run pytest -q
uv run ruff check src tests
```
