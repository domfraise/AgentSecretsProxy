# AgentSecretsProxy

Lets an AI agent use secrets (payment cards, website logins, API tokens) without ever holding them, and only with a human's approval.

The agent asks AgentSecretsProxy (ASP) to do something, such as "fill my card into this checkout". ASP checks the page for itself and asks you to approve through Home Assistant or its dashboard. If you approve, ASP does the action. The agent gets back a result, never the secret.

Status: design stage. See [docs/design.md](docs/design.md) and [docs/roadmap.md](docs/roadmap.md).
