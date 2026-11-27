from __future__ import annotations

import pytest

from agent_secrets_proxy.broker import Broker
from agent_secrets_proxy.channels import DashboardChannel
from agent_secrets_proxy.config import ActionPolicyConfig
from agent_secrets_proxy.db import Database
from agent_secrets_proxy.executors import default_executors
from agent_secrets_proxy.policy import PolicyEngine


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "asp.db")
    yield d
    d.close()


def make_broker(db, channel_map, **policy_kw) -> Broker:
    policy_kw.setdefault("max_pending", 5)
    policy = PolicyEngine({"ask": ActionPolicyConfig(**policy_kw)}, enabled_channels=list(channel_map))
    return Broker(db, policy, default_executors(), channel_map)


@pytest.fixture
async def dash_broker(db):
    ch = DashboardChannel()
    broker = make_broker(db, {"dashboard": ch})
    await broker.start()
    yield broker, ch
    await broker.stop()


ASK = {"question": "Restart Home Assistant?"}
