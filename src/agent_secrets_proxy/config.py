"""Configuration loading.

Secrets (tokens, password hashes) are referenced by `*_file` paths so the main config file can be
world-readable while the secret files stay owned by the service user with mode 0600.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_DURATION = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: Any) -> int:
    """Parse `90`, `"30s"`, `"5m"`, `"2h"` or `"1d"` into seconds."""
    if isinstance(value, bool):
        raise ValueError(f"invalid duration: {value!r}")
    if isinstance(value, int):
        return value
    m = _DURATION.match(str(value))
    if not m:
        raise ValueError(f"invalid duration: {value!r}")
    return int(m.group(1)) * _UNITS[m.group(2)]


def vapid_subject_from_url(url: str | None) -> str:
    """A VAPID `sub` from the dashboard URL: push services want https://host, no port or path."""
    from urllib.parse import urlsplit

    host = urlsplit(url).hostname if url else None
    return f"https://{host}" if host else "https://localhost"


def valid_vapid_subject(sub: str) -> bool:
    from py_vapid import _check_sub

    return bool(_check_sub(sub))


def _read_secret(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text().strip()


@dataclass
class AgentConfig:
    name: str
    token_sha256: str


@dataclass
class McpConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    # Extra Host header values to accept (e.g. "node-01.example.ts.net:8443" behind a proxy).
    allowed_hosts: list[str] = field(default_factory=list)


@dataclass
class DashboardConfig:
    host: str = "127.0.0.1"
    port: int = 8766
    public_url: str | None = None
    approver_name: str = "approver"
    password_hash: str | None = None
    cookie_secure: bool = False
    session_ttl_s: int = 12 * 3600


@dataclass
class HomeAssistantConfig:
    enabled: bool = False
    url: str = ""
    token: str | None = None
    notify_service: str = ""
    approver_user_ids: list[str] = field(default_factory=list)
    require_unlock: bool = True


@dataclass
class WebPushConfig:
    enabled: bool = False
    vapid_key_file: str | None = None  # created on first start if missing
    subject: str | None = None  # VAPID contact: an https: or mailto: URL


@dataclass
class ActionPolicyConfig:
    require_approval: str = "always"  # always | never | deny
    channels: list[str] | None = None  # None means every enabled channel
    timeout_s: int = 300
    cooldown_after_deny_s: int = 0
    max_pending: int = 1
    max_per_hour: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Config:
    database: str
    mcp: McpConfig
    dashboard: DashboardConfig
    agents: list[AgentConfig]
    home_assistant: HomeAssistantConfig
    web_push: WebPushConfig
    dashboard_channel_enabled: bool
    policy: dict[str, ActionPolicyConfig]


_POLICY_KEYS = {
    "require_approval",
    "channels",
    "timeout",
    "cooldown_after_deny",
    "max_pending",
    "max_per_hour",
}


def _policy_from_dict(d: dict[str, Any]) -> ActionPolicyConfig:
    mode = d.get("require_approval", "always")
    if mode not in ("always", "never", "deny"):
        raise ValueError(f"require_approval must be always, never or deny, not {mode!r}")
    channels = d.get("channels")
    if channels is not None and not isinstance(channels, list):
        raise ValueError("policy channels must be a list")
    return ActionPolicyConfig(
        require_approval=mode,
        channels=channels,
        timeout_s=parse_duration(d.get("timeout", "5m")),
        cooldown_after_deny_s=parse_duration(d.get("cooldown_after_deny", 0)),
        max_pending=int(d.get("max_pending", 1)),
        max_per_hour=d.get("max_per_hour"),
        extra={k: v for k, v in d.items() if k not in _POLICY_KEYS},
    )


def config_from_dict(raw: dict[str, Any]) -> Config:
    mcp = McpConfig(**raw.get("mcp", {}))

    d = dict(raw.get("dashboard", {}))
    password_hash = d.pop("password_hash", None) or _read_secret(d.pop("password_hash_file", None))
    d.pop("password_hash_file", None)
    if "session_ttl" in d:
        d["session_ttl_s"] = parse_duration(d.pop("session_ttl"))
    dashboard = DashboardConfig(password_hash=password_hash, **d)

    agents = [AgentConfig(**a) for a in raw.get("agents", [])]
    for a in agents:
        if not re.fullmatch(r"[0-9a-f]{64}", a.token_sha256):
            raise ValueError(f"agent {a.name}: token_sha256 must be 64 lowercase hex characters")

    channels = raw.get("channels", {})
    ha_raw = dict(channels.get("home_assistant", {}))
    token = ha_raw.pop("token", None) or _read_secret(ha_raw.pop("token_file", None))
    ha_raw.pop("token_file", None)
    ha = HomeAssistantConfig(token=token, **ha_raw)
    if ha.enabled:
        missing = [k for k in ("url", "notify_service") if not getattr(ha, k)]
        if not ha.token:
            missing.append("token or token_file")
        if not ha.approver_user_ids:
            missing.append("approver_user_ids")
        if missing:
            raise ValueError(f"home_assistant channel is missing: {', '.join(missing)}")

    dash_channel = channels.get("dashboard", {}).get("enabled", True)
    web_push = WebPushConfig(**channels.get("web_push", {}))
    database = raw.get("database", "asp.db")
    if web_push.enabled:
        if not web_push.vapid_key_file:
            web_push.vapid_key_file = str(Path(database).parent / "vapid_private.pem")
        if not web_push.subject:
            web_push.subject = vapid_subject_from_url(dashboard.public_url)
        if not valid_vapid_subject(web_push.subject):
            raise ValueError("web_push subject must be mailto:user@host or https://host "
                             f"(no port or path), not {web_push.subject!r}")

    policy = {name: _policy_from_dict(p or {}) for name, p in raw.get("policy", {}).items()}

    return Config(
        database=database,
        mcp=mcp,
        dashboard=dashboard,
        agents=agents,
        home_assistant=ha,
        web_push=web_push,
        dashboard_channel_enabled=dash_channel,
        policy=policy,
    )


def load_config(path: str | Path) -> Config:
    with open(path) as f:
        raw = yaml.safe_load(f) or {}
    return config_from_dict(raw)
