# utils/logging_utils.py
"""
Audit logging utility.
Writes structured JSON logs for every gateway request to audit_logs.jsonl.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# Default log file path (can be overridden via config)
DEFAULT_LOG_FILE = "audit_logs.jsonl"


def _get_log_path(log_file: Optional[str] = None) -> str:
    """Resolve the audit log file path."""
    return log_file or os.environ.get("GATEWAY_LOG_FILE", DEFAULT_LOG_FILE)


def write_audit_log(
    input_id: str,
    prompt: str,
    language: str,
    rule_score: float,
    semantic_score: float,
    pii_entities: List[Dict[str, Any]],
    final_risk: float,
    decision: str,
    reason_codes: List[str],
    latency_ms: float,
    log_file: Optional[str] = None,
) -> None:
    """
    Write a single audit log entry to the JSONL file.

    Each line is a self-contained JSON object for easy parsing.

    Args:
        input_id:       Unique identifier for this request.
        prompt:         The original user prompt.
        language:       Detected language code.
        rule_score:     Score from the rule-based detector (0–1).
        semantic_score: Score from the semantic detector (0–1).
        pii_entities:   List of detected PII entity dicts.
        final_risk:     Combined final risk score (0–1).
        decision:       Policy decision (BLOCK | MASK | ALLOW).
        reason_codes:   List of reason code strings.
        latency_ms:     Total processing time in milliseconds.
        log_file:       Optional override for log file path.
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "input_id": input_id,
        "prompt": prompt,
        "language": language,
        "rule_score": round(rule_score, 4),
        "semantic_score": round(semantic_score, 4),
        "pii_entities": pii_entities,
        "final_risk": round(final_risk, 4),
        "decision": decision,
        "reason_codes": reason_codes,
        "latency_ms": round(latency_ms, 2),
    }

    path = _get_log_path(log_file)
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except IOError as e:
        # Never let logging failures crash the gateway
        print(f"[WARN] Could not write audit log: {e}")
