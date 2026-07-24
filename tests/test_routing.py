import pytest
from backend.app.agent.intent_router import IntentRouter

def test_ioc_ip_routing():
    res = IntentRouter.parse_query("Is 45.83.122.10 malicious?")
    assert res.intent == "IOC_LOOKUP"
    assert res.target_entity == "45.83.122.10"
    assert res.entity_type == "ip"

def test_actor_ttp_routing():
    res = IntentRouter.parse_query("What TTPs is APT29 known for?")
    assert res.intent == "ACTOR_TTP"
    assert res.target_entity == "APT29"

def test_exposure_reasoning_routing():
    res = IntentRouter.parse_query("We run Confluence 7.13 — are we exposed?")
    assert res.intent == "EXPOSURE_REASONING"
    assert "confluence" in res.software.lower()
    assert res.version == "7.13"

def test_pivoting_routing():
    res = IntentRouter.parse_query("Pivot from 45.83.122.10 to related domains.")
    assert res.intent == "PIVOTING"
    assert res.target_entity == "45.83.122.10"
