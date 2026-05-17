# pii/presidio_custom.py
"""
Microsoft Presidio PII detection with custom recognizers:
  - CNIC, Student ID, API Key, Pakistani phone (custom recognizers)
  - Context-aware score boosting
  - Composite entity detection (name+phone, student+email, etc.)
  - Configurable confidence thresholding
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

CONTEXT_KEYWORDS: Dict[str, List[str]] = {
    "EMAIL_ADDRESS": ["email", "e-mail", "mail", "contact"],
    "PHONE_NUMBER": ["phone", "mobile", "contact", "call", "number", "whatsapp"],
    "CNIC": ["cnic", "id card", "national identity", "nic", "شناختی"],
    "STUDENT_ID": ["student", "roll", "enrollment", "registration", "student id"],
    "API_KEY": ["api", "key", "token", "secret", "bearer", "authorization"],
    "PERSON": ["name", "called", "contact person"],
}

# Only these entity types trigger MASK (ignore LOCATION, NRP, etc.)
MASK_TRIGGER_TYPES = {
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CNIC",
    "STUDENT_ID",
    "API_KEY",
    "CREDIT_CARD",
    "PERSON",
}

MASK_MAP: Dict[str, str] = {
    "EMAIL_ADDRESS": "<EMAIL>",
    "PHONE_NUMBER": "<PHONE>",
    "PERSON": "<PERSON>",
    "CNIC": "<CNIC>",
    "STUDENT_ID": "<STUDENT_ID>",
    "API_KEY": "<API_KEY>",
    "CREDIT_CARD": "<CREDIT_CARD>",
    "IBAN_CODE": "<IBAN>",
    "IP_ADDRESS": "<IP>",
    "URL": "<URL>",
    "LOCATION": "<LOCATION>",
    "NRP": "<NRP>",
}

COMPOSITE_PAIRS: Set[Tuple[str, str]] = {
    ("PERSON", "PHONE_NUMBER"),
    ("STUDENT_ID", "EMAIL_ADDRESS"),
    ("PERSON", "EMAIL_ADDRESS"),
    ("API_KEY", "PERSON"),
    ("CNIC", "PHONE_NUMBER"),
}


def build_cnic_recognizer() -> PatternRecognizer:
    patterns = [
        Pattern(name="CNIC_DASHED", regex=r"\b\d{5}-\d{7}-\d\b", score=0.95),
        Pattern(name="CNIC_PLAIN", regex=r"\b\d{13}\b", score=0.6),
    ]
    return PatternRecognizer(
        supported_entity="CNIC",
        patterns=patterns,
        context=["cnic", "id card", "national identity", "شناختی کارڈ"],
    )


def build_student_id_recognizer() -> PatternRecognizer:
    patterns = [
        Pattern(
            name="STUDENT_ID_STANDARD",
            regex=r"\b[A-Z]{2}\d{2}-[A-Z]{2,6}-\d{3,6}\b",
            score=0.9,
        ),
        Pattern(name="STUDENT_ID_FALL", regex=r"\b[Ff]\d{4}-\d{3,6}\b", score=0.85),
        Pattern(
            name="STUDENT_ID_GENERIC",
            regex=r"\bstudent[\s_\-]?id[\s:]+[A-Za-z0-9\-]{4,20}\b",
            score=0.75,
        ),
    ]
    return PatternRecognizer(
        supported_entity="STUDENT_ID",
        patterns=patterns,
        context=["student", "roll number", "enrollment", "registration"],
    )


def build_api_key_recognizer() -> PatternRecognizer:
    patterns = [
        Pattern(
            name="API_KEY_PREFIX",
            regex=r"\b(sk|pk|api|key|token)[-_][A-Za-z0-9]{16,64}\b",
            score=0.9,
        ),
        Pattern(
            name="API_KEY_PROJ",
            regex=r"\b(sk-proj-[A-Za-z0-9\-]{20,})\b",
            score=0.95,
        ),
        Pattern(name="BEARER_TOKEN", regex=r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}", score=0.95),
    ]
    return PatternRecognizer(
        supported_entity="API_KEY",
        patterns=patterns,
        context=["api", "key", "token", "secret", "authorization", "bearer"],
    )


def build_pk_phone_recognizer() -> PatternRecognizer:
    patterns = [
        Pattern(name="PK_PHONE_INTL", regex=r"\+92[-\s]?\d{2,3}[-\s]?\d{7}\b", score=0.95),
        Pattern(name="PK_PHONE_LOCAL", regex=r"\b0\d{2,3}[-\s]?\d{7}\b", score=0.85),
    ]
    return PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        patterns=patterns,
        context=["phone", "mobile", "contact", "call", "number"],
    )


@dataclass
class PIIDetectionResult:
    entities: List[Dict[str, Any]]
    anonymized_text: str
    composite_entities: List[str] = field(default_factory=list)


class PIIDetector:
    def __init__(
        self,
        min_score: float = 0.50,
        context_boost: float = 0.10,
        composite_boost: float = 0.10,
    ) -> None:
        self.min_score = min_score
        self.context_boost = context_boost
        self.composite_boost = composite_boost

        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
            }
        )
        nlp_engine = provider.create_engine()

        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(nlp_engine=nlp_engine)
        registry.add_recognizer(build_cnic_recognizer())
        registry.add_recognizer(build_student_id_recognizer())
        registry.add_recognizer(build_api_key_recognizer())
        registry.add_recognizer(build_pk_phone_recognizer())

        self.analyzer = AnalyzerEngine(nlp_engine=nlp_engine, registry=registry)
        self.anonymizer = AnonymizerEngine()

    def _boost_with_context(self, text: str, results: list) -> list:
        lowered = text.lower()
        boosted = []
        for r in results:
            score = r.score
            keywords = CONTEXT_KEYWORDS.get(r.entity_type, [])
            window = lowered[max(0, r.start - 40) : min(len(text), r.end + 40)]
            if any(kw in window for kw in keywords):
                score = min(1.0, score + self.context_boost)
            boosted.append((r, score))
        return boosted

    def _detect_composites(self, entity_types: Set[str]) -> List[str]:
        found = []
        for a, b in COMPOSITE_PAIRS:
            if a in entity_types and b in entity_types:
                found.append(f"COMPOSITE_{a}_{b}")
        return found

    def detect(self, text: str) -> PIIDetectionResult:
        if not text or not text.strip():
            return PIIDetectionResult(entities=[], anonymized_text=text)

        raw_results = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=max(0.3, self.min_score - 0.2),
        )
        boosted = self._boost_with_context(text, raw_results)

        entities: List[Dict[str, Any]] = []
        filtered_results = []
        entity_types: Set[str] = set()

        for r, score in boosted:
            if score < self.min_score:
                continue
            if r.entity_type not in MASK_TRIGGER_TYPES:
                continue
            if r.entity_type == "PERSON" and score < 0.90:
                continue
            filtered_results.append(r)
            entity_types.add(r.entity_type)
            entities.append(
                {
                    "type": r.entity_type,
                    "text": text[r.start : r.end],
                    "score": round(score, 3),
                    "start": r.start,
                    "end": r.end,
                }
            )

        composites = self._detect_composites(entity_types)
        if composites:
            for c in composites:
                entities.append({"type": c, "text": "", "score": 0.99, "start": -1, "end": -1})

        if not filtered_results:
            return PIIDetectionResult(
                entities=entities,
                anonymized_text=text,
                composite_entities=composites,
            )

        operators: Dict[str, OperatorConfig] = {}
        for r in filtered_results:
            mask_label = MASK_MAP.get(r.entity_type, f"<{r.entity_type}>")
            operators[r.entity_type] = OperatorConfig("replace", {"new_value": mask_label})

        anonymized = self.anonymizer.anonymize(
            text=text,
            analyzer_results=filtered_results,
            operators=operators,
        )

        return PIIDetectionResult(
            entities=entities,
            anonymized_text=anonymized.text,
            composite_entities=composites,
        )
