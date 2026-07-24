import pytest
from backend.app.agent.memory import ContextMemory

def test_multi_turn_pronoun_resolution():
    mem = ContextMemory()
    mem.record_turn(
        user_query="Is 45.83.122.10 malicious?",
        intent="IOC_LOOKUP",
        response_summary="IP 45.83.122.10 is malicious.",
        target_entity="45.83.122.10",
        entity_type="ip"
    )

    resolved, was_res, ref = mem.resolve_reference("and what's its ASN?")
    assert was_res is True
    assert ref == "45.83.122.10"
    assert "45.83.122.10" in resolved

def test_pivot_reference_resolution():
    mem = ContextMemory()
    mem.record_turn(
        user_query="Check reputation of 45.83.122.10",
        intent="IOC_LOOKUP",
        response_summary="Malicious IP",
        target_entity="45.83.122.10",
        entity_type="ip"
    )

    resolved, was_res, ref = mem.resolve_reference("pivot from that IP to related domains")
    assert was_res is True
    assert "45.83.122.10" in resolved
