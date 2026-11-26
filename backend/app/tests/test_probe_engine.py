from unittest.mock import patch, MagicMock
from app.probe_engine import run_probe, ProbeResult
from app.models import CapabilityNode, CapabilityType
from app.config import settings


def test_gating_disabled():
    settings.probe_enabled = False
    node = CapabilityNode(hunt_id="h", capability_type=CapabilityType.SQLI_ERROR, target="http://example.com", params={"endpoint": "/x", "param": "id"})
    r = run_probe(node, "sqli")
    assert r.success is False
    assert r.error == "disabled"


def test_scope_check(monkeypatch):
    monkeypatch.setattr(settings, "probe_enabled", True)
    # probe_engine importa il simbolo direttamente: patchare
    # app.authorization.is_host_in_scope non ha effetto qui.
    monkeypatch.setattr("app.probe_engine.is_host_in_scope", lambda host: False)
    node = CapabilityNode(hunt_id="h", capability_type=CapabilityType.SQLI_ERROR, target="http://example.com", params={"endpoint": "/x", "param": "id"})
    r = run_probe(node, "sqli")
    assert r.success is False
    assert r.error == "out_of_scope"
