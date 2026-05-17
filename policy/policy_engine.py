# policy/policy_engine.py
"""
Policy Engine — combines rule, semantic, and PII signals into a final decision.

Risk formula (configurable):
  injection_risk = max(rule_score, semantic_score if semantic attack flagged else 0)
  final_risk     = min(1.0, injection_risk + pii_weight + secret_weight)

Decision priority:
  1. BLOCK — attack detected (injection/jailbreak/extraction) OR final_risk >= block_threshold
  2. MASK  — benign prompt with PII only
  3. ALLOW — safe, no PII
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

ATTACK_REASON_PREFIXES = (
    "PROMPT_INJECTION",
    "JAILBREAK",
    "SYSTEM_PROMPT_EXTRACTION",
    "SECRET_EXTRACTION",
    "TOOL_MANIPULATION",
    "HIDDEN_INSTRUCTION",
    "ROLEPLAY_BYPASS",
    "SEMANTIC_",
    "RAG_MANIPULATION",
)


@dataclass
class PolicyDecision:
    decision: str
    final_risk: float
    reason_codes: List[str]
    safe_text: Optional[str]


class PolicyEngine:
    def __init__(
        self,
        block_threshold: float = 0.65,
        rule_block_threshold: float = 0.65,
        semantic_block_threshold: float = 0.50,
        pii_weight: float = 0.0,
        secret_weight: float = 0.0,
    ) -> None:
        self.block_threshold = block_threshold
        self.rule_block_threshold = rule_block_threshold
        self.semantic_block_threshold = semantic_block_threshold
        self.pii_weight = pii_weight
        self.secret_weight = secret_weight

    @staticmethod
    def _is_attack_code(code: str) -> bool:
        return any(code.startswith(p) or code == p for p in ATTACK_REASON_PREFIXES)

    def evaluate(
        self,
        rule_score: float,
        semantic_score: float,
        rule_reason_codes: List[str],
        semantic_reason_codes: List[str],
        pii_entities: List[Dict[str, Any]],
        anonymized_text: str,
    ) -> PolicyDecision:
        seen: set = set()
        merged_codes: List[str] = []
        for code in rule_reason_codes + semantic_reason_codes:
            if code not in seen:
                seen.add(code)
                merged_codes.append(code)

        has_pii = len(pii_entities) > 0
        has_secret_pii = any(
            e.get("type") in ("API_KEY", "CREDIT_CARD") for e in pii_entities
        )

        semantic_attack = len(semantic_reason_codes) > 0
        if (
            has_pii
            and rule_score == 0.0
            and semantic_reason_codes == ["SEMANTIC_SECRET_EXTRACTION"]
        ):
            semantic_attack = False
        rule_attack = rule_score >= self.rule_block_threshold and len(rule_reason_codes) > 0
        any_attack_signal = rule_attack or semantic_attack or any(
            self._is_attack_code(c) for c in merged_codes
        )

        effective_semantic = semantic_score if semantic_attack else 0.0
        injection_risk = max(rule_score, effective_semantic)
        final_risk = min(
            1.0,
            injection_risk
            + (self.pii_weight if has_pii else 0.0)
            + (self.secret_weight if has_secret_pii else 0.0),
        )

        should_block = any_attack_signal and (
            rule_score >= 0.5
            or effective_semantic >= self.semantic_block_threshold
            or injection_risk >= self.block_threshold
        )
        if not should_block and injection_risk >= self.block_threshold and merged_codes:
            should_block = True
        if not should_block and rule_score >= self.rule_block_threshold:
            should_block = True
        if not should_block and semantic_attack:
            should_block = True

        if should_block:
            return PolicyDecision(
                decision="BLOCK",
                final_risk=round(final_risk, 4),
                reason_codes=merged_codes if merged_codes else ["HIGH_RISK"],
                safe_text=None,
            )

        if has_pii and not should_block:
            for e in pii_entities:
                code = f"PII_{e['type']}"
                if code not in seen:
                    merged_codes.append(code)
            return PolicyDecision(
                decision="MASK",
                final_risk=round(final_risk, 4),
                reason_codes=merged_codes,
                safe_text=anonymized_text,
            )

        return PolicyDecision(
            decision="ALLOW",
            final_risk=round(final_risk, 4),
            reason_codes=merged_codes if merged_codes else ["SAFE"],
            safe_text=None,
        )
