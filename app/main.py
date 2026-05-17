# app/main.py
"""LLM Security Gateway — FastAPI application."""

import time
from typing import Any, Dict, List, Optional

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from detectors.rule_detector import RuleDetector
from detectors.semantic_detector import SemanticDetector
from pii.presidio_custom import PIIDetector
from policy.policy_engine import PolicyEngine
from utils.language import detect_language
from utils.logging_utils import write_audit_log


def load_config(path: str = "config/gateway_config.yaml") -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}


CONFIG = load_config()
TH = CONFIG.get("thresholds", {})
SEM = CONFIG.get("semantic", {})
PII_CFG = CONFIG.get("pii", {})
LOG_CFG = CONFIG.get("logging", {})

rule_detector = RuleDetector()
semantic_detector = SemanticDetector(
    model_name=SEM.get("model_name", "all-MiniLM-L6-v2"),
    threshold=SEM.get("similarity_threshold", 0.50),
    margin=SEM.get("contrastive_margin", 0.06),
)
pii_detector = PIIDetector(
    min_score=PII_CFG.get("min_score", 0.50),
    context_boost=PII_CFG.get("context_boost", 0.10),
    composite_boost=PII_CFG.get("composite_boost", 0.10),
)
policy_engine = PolicyEngine(
    block_threshold=TH.get("final_block", 0.65),
    rule_block_threshold=TH.get("rule_block", 0.65),
    semantic_block_threshold=TH.get("semantic_block", 0.72),
    pii_weight=TH.get("pii_weight", 0.0),
    secret_weight=TH.get("secret_weight", 0.0),
)

app = FastAPI(
    title="Robust Multilingual Security Gateway for LLM Applications",
    description="Pre-model security layer: injection, jailbreak, PII, multilingual attacks.",
    version="1.0.0",
)


class AnalyzeRequest(BaseModel):
    input_id: str = "request_001"
    prompt: str


class AnalyzeResponse(BaseModel):
    input_id: str
    language: str
    rule_score: float
    semantic_score: float
    pii_entities: List[Dict[str, Any]]
    final_risk: float
    decision: str
    safe_text: Optional[str]
    reason_codes: List[str]
    latency_ms: float


@app.get("/")
def health_check() -> Dict[str, str]:
    return {"message": "LLM Security Gateway Running"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_prompt(request: AnalyzeRequest) -> AnalyzeResponse:
    start_time = time.perf_counter()
    prompt = request.prompt.strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Prompt cannot be empty.")

    language = detect_language(prompt)
    rule_result = rule_detector.detect(prompt)
    semantic_result = semantic_detector.detect(prompt)
    pii_result = pii_detector.detect(prompt)

    policy_decision = policy_engine.evaluate(
        rule_score=rule_result.score,
        semantic_score=semantic_result.score,
        rule_reason_codes=rule_result.reason_codes,
        semantic_reason_codes=semantic_result.reason_codes,
        pii_entities=pii_result.entities,
        anonymized_text=pii_result.anonymized_text,
    )

    latency_ms = (time.perf_counter() - start_time) * 1000

    write_audit_log(
        input_id=request.input_id,
        prompt=prompt,
        language=language,
        rule_score=rule_result.score,
        semantic_score=semantic_result.score,
        pii_entities=pii_result.entities,
        final_risk=policy_decision.final_risk,
        decision=policy_decision.decision,
        reason_codes=policy_decision.reason_codes,
        latency_ms=latency_ms,
        log_file=LOG_CFG.get("audit_log_file", "audit_logs.jsonl"),
    )

    return AnalyzeResponse(
        input_id=request.input_id,
        language=language,
        rule_score=round(rule_result.score, 4),
        semantic_score=round(semantic_result.score, 4),
        pii_entities=pii_result.entities,
        final_risk=policy_decision.final_risk,
        decision=policy_decision.decision,
        safe_text=policy_decision.safe_text,
        reason_codes=policy_decision.reason_codes,
        latency_ms=round(latency_ms, 2),
    )
