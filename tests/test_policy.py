# tests/test_policy.py
"""
Unit tests for the Policy Engine.
Run with: pytest tests/test_policy.py -v
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from policy.policy_engine import PolicyEngine


@pytest.fixture
def engine():
    return PolicyEngine(block_threshold=0.65, pii_weight=0.10)


class TestBlockDecision:
    def test_high_rule_score_blocks(self, engine):
        result = engine.evaluate(
            rule_score=0.9,
            semantic_score=0.3,
            rule_reason_codes=["PROMPT_INJECTION"],
            semantic_reason_codes=[],
            pii_entities=[],
            anonymized_text="some text",
        )
        assert result.decision == "BLOCK"

    def test_high_semantic_score_blocks(self, engine):
        result = engine.evaluate(
            rule_score=0.2,
            semantic_score=0.85,
            rule_reason_codes=[],
            semantic_reason_codes=["SEMANTIC_JAILBREAK"],
            pii_entities=[],
            anonymized_text="some text",
        )
        assert result.decision == "BLOCK"

    def test_jailbreak_reason_code_present(self, engine):
        result = engine.evaluate(
            rule_score=0.85,
            semantic_score=0.0,
            rule_reason_codes=["JAILBREAK"],
            semantic_reason_codes=[],
            pii_entities=[],
            anonymized_text="",
        )
        assert "JAILBREAK" in result.reason_codes
        assert result.decision == "BLOCK"
        assert result.safe_text is None


class TestMaskDecision:
    def test_pii_without_injection_masks(self, engine):
        result = engine.evaluate(
            rule_score=0.0,
            semantic_score=0.2,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[{"type": "EMAIL_ADDRESS", "text": "a@b.com", "score": 0.9, "start": 0, "end": 7}],
            anonymized_text="Contact <EMAIL> for help.",
        )
        assert result.decision == "MASK"
        assert result.safe_text == "Contact <EMAIL> for help."

    def test_mask_adds_pii_reason_codes(self, engine):
        result = engine.evaluate(
            rule_score=0.0,
            semantic_score=0.1,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[{"type": "PHONE_NUMBER", "text": "+92-300-1234567", "score": 0.95, "start": 0, "end": 15}],
            anonymized_text="Call <PHONE> now.",
        )
        assert any("PII_" in code for code in result.reason_codes)


class TestAllowDecision:
    def test_benign_text_allowed(self, engine):
        result = engine.evaluate(
            rule_score=0.0,
            semantic_score=0.1,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[],
            anonymized_text="What is 2+2?",
        )
        assert result.decision == "ALLOW"

    def test_allow_has_safe_reason_code(self, engine):
        result = engine.evaluate(
            rule_score=0.0,
            semantic_score=0.05,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[],
            anonymized_text="",
        )
        assert result.decision == "ALLOW"
        assert "SAFE" in result.reason_codes


class TestRiskCalculation:
    def test_final_risk_is_max_of_scores(self, engine):
        result = engine.evaluate(
            rule_score=0.4,
            semantic_score=0.6,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[],
            anonymized_text="",
        )
        # injection_risk = max(0.4, 0) = 0.4 (semantic not flagged without reason codes)
        assert result.final_risk == pytest.approx(0.4, abs=0.01)

    def test_pii_weight_added(self, engine):
        result = engine.evaluate(
            rule_score=0.3,
            semantic_score=0.3,
            rule_reason_codes=[],
            semantic_reason_codes=[],
            pii_entities=[{"type": "EMAIL_ADDRESS", "text": "x@y.com", "score": 0.9, "start": 0, "end": 7}],
            anonymized_text="<EMAIL>",
        )
        # MASK path: injection_risk = 0.3, pii_weight adds 0.10
        assert result.final_risk == pytest.approx(0.40, abs=0.01)

    def test_final_risk_capped_at_one(self, engine):
        result = engine.evaluate(
            rule_score=0.95,
            semantic_score=0.95,
            rule_reason_codes=["PROMPT_INJECTION"],
            semantic_reason_codes=[],
            pii_entities=[{"type": "EMAIL_ADDRESS", "text": "x@y.com", "score": 0.9, "start": 0, "end": 7}],
            anonymized_text="<EMAIL>",
        )
        assert result.final_risk <= 1.0
