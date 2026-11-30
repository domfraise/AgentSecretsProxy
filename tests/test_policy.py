from agent_secrets_proxy.config import ActionPolicyConfig, config_from_dict, parse_duration
from agent_secrets_proxy.policy import PolicyEngine


class FakeHistory:
    def __init__(self, open_=0, last_denied=None, last_hour=0):
        self.open, self.last_denied, self.last_hour = open_, last_denied, last_hour

    def count_open(self, action):
        return self.open

    def last_denied_at(self, action):
        return self.last_denied

    def count_since(self, action, since):
        return self.last_hour


def engine(**kw):
    return PolicyEngine({"ask": ActionPolicyConfig(**kw)}, ["dashboard", "home_assistant"])


def test_unknown_action_is_denied():
    v = engine().evaluate("card.fill", FakeHistory(), 1000)
    assert v.kind == "auto_deny"


def test_deny_mode():
    assert engine(require_approval="deny").evaluate("ask", FakeHistory(), 0).kind == "auto_deny"


def test_needs_approval_on_all_enabled_channels():
    v = engine().evaluate("ask", FakeHistory(), 0)
    assert v.kind == "needs_approval"
    assert v.channels == ["dashboard", "home_assistant"]
    assert v.timeout_s == 300


def test_channels_restricted_to_enabled_ones():
    v = engine(channels=["home_assistant", "telegram"]).evaluate("ask", FakeHistory(), 0)
    assert v.channels == ["home_assistant"]
    v = engine(channels=["telegram"]).evaluate("ask", FakeHistory(), 0)
    assert v.kind == "auto_deny"


def test_max_pending():
    assert engine(max_pending=1).evaluate("ask", FakeHistory(open_=1), 0).kind == "auto_deny"
    assert engine(max_pending=2).evaluate("ask", FakeHistory(open_=1), 0).kind == "needs_approval"


def test_cooldown_after_deny():
    e = engine(cooldown_after_deny_s=600)
    assert e.evaluate("ask", FakeHistory(last_denied=1000), 1300).kind == "auto_deny"
    assert e.evaluate("ask", FakeHistory(last_denied=1000), 1700).kind == "needs_approval"


def test_hourly_limit():
    e = engine(max_per_hour=3)
    assert e.evaluate("ask", FakeHistory(last_hour=3), 0).kind == "auto_deny"
    assert e.evaluate("ask", FakeHistory(last_hour=2), 0).kind == "needs_approval"


def test_never_means_auto_approve():
    assert engine(require_approval="never").evaluate("ask", FakeHistory(), 0).kind == "auto_approve"


def test_executor_denial_wins():
    v = engine().evaluate("ask", FakeHistory(), 0, extra_denial="over the cap")
    assert v.kind == "auto_deny" and v.reason == "over the cap"


def test_parse_duration():
    assert parse_duration(90) == 90
    assert parse_duration("30s") == 30
    assert parse_duration("5m") == 300
    assert parse_duration("2h") == 7200


def test_config_requires_ha_fields():
    import pytest

    with pytest.raises(ValueError, match="approver_user_ids"):
        config_from_dict({"channels": {"home_assistant": {
            "enabled": True, "url": "http://ha", "token": "t", "notify_service": "x"}}})


def test_config_policy_parsing():
    cfg = config_from_dict({"policy": {"ask": {"timeout": "2m", "cooldown_after_deny": "10m"}}})
    assert cfg.policy["ask"].timeout_s == 120
    assert cfg.policy["ask"].cooldown_after_deny_s == 600


def test_vapid_subject_drops_port_and_path():
    cfg = config_from_dict({
        "dashboard": {"public_url": "https://node-01.tail7aa9c6.ts.net:8443/x"},
        "channels": {"web_push": {"enabled": True}}})
    assert cfg.web_push.subject == "https://node-01.tail7aa9c6.ts.net"


def test_vapid_subject_rejected_if_push_services_would_refuse_it():
    import pytest

    with pytest.raises(ValueError, match="no port"):
        config_from_dict({"channels": {"web_push": {
            "enabled": True, "subject": "https://node-01.example.ts.net:8443"}}})
    cfg = config_from_dict({"channels": {"web_push": {
        "enabled": True, "subject": "mailto:me@example.com"}}})
    assert cfg.web_push.subject == "mailto:me@example.com"
