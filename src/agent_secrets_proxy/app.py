"""Wires the broker, channels, MCP server and dashboard together and runs them."""

from __future__ import annotations

import asyncio
import logging

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings

from .broker import Broker
from .channels import DashboardChannel, HomeAssistantChannel
from .channels.base import Channel
from .channels.web_push import WebPushChannel
from .config import Config
from .db import Database
from .executors import default_executors
from .mcp_server import BearerAuth, build_mcp
from .policy import PolicyEngine
from .web import build_dashboard

log = logging.getLogger(__name__)


def build(cfg: Config) -> tuple[Broker, object, object]:
    db = Database(cfg.database)
    channels: dict[str, Channel] = {}
    dashboard_channel = None
    if cfg.dashboard_channel_enabled:
        dashboard_channel = DashboardChannel()
        channels[dashboard_channel.name] = dashboard_channel
    ha = cfg.home_assistant
    if ha.enabled:
        channels["home_assistant"] = HomeAssistantChannel(
            url=ha.url, token=ha.token or "", notify_service=ha.notify_service,
            approver_user_ids=ha.approver_user_ids, require_unlock=ha.require_unlock,
            dashboard_url=cfg.dashboard.public_url,
        )
    web_push = None
    if cfg.web_push.enabled:
        web_push = WebPushChannel(db, cfg.web_push.vapid_key_file, cfg.web_push.subject or "",
                                  dashboard_url=cfg.dashboard.public_url)
        channels[web_push.name] = web_push
    policy = PolicyEngine(cfg.policy, enabled_channels=list(channels))
    broker = Broker(db, policy, default_executors(), channels)

    mcp = build_mcp(broker)
    security = None
    if cfg.mcp.allowed_hosts:
        hosts = [f"{cfg.mcp.host}:*", "127.0.0.1:*", "localhost:*", *cfg.mcp.allowed_hosts]
        security = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                             allowed_hosts=hosts, allowed_origins=[])
    mcp_app = BearerAuth(
        mcp.streamable_http_app(stateless_http=True, json_response=True, host=cfg.mcp.host,
                                transport_security=security),
        cfg.agents,
    )
    dashboard_app = build_dashboard(broker, cfg.dashboard, dashboard_channel, web_push=web_push)
    return broker, mcp_app, dashboard_app


async def serve(cfg: Config, log_level: str = "info") -> None:
    if not cfg.agents:
        log.warning("no agents configured: nobody can use the MCP endpoint")
    if not cfg.dashboard.password_hash:
        log.warning("no dashboard password set: nobody can log in to the dashboard")
    broker, mcp_app, dashboard_app = build(cfg)
    await broker.start()
    servers = [
        uvicorn.Server(uvicorn.Config(mcp_app, host=cfg.mcp.host, port=cfg.mcp.port,
                                      log_level=log_level, lifespan="on")),
        uvicorn.Server(uvicorn.Config(dashboard_app, host=cfg.dashboard.host,
                                      port=cfg.dashboard.port, log_level=log_level,
                                      lifespan="off", proxy_headers=False)),
    ]
    try:
        await asyncio.gather(*(s.serve() for s in servers))
    finally:
        await broker.stop()
