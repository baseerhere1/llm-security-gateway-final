# detectors/rule_detector.py
"""
Rule-Based Detector for prompt injection, jailbreak, and secret extraction.

Handles:
- Regex pattern matching
- Keyword matching
- Obfuscated text normalization (leetspeak, spacing tricks, casing)
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class RuleDetectionResult:
    score: float                        # Aggregated risk score 0–1
    matched_patterns: List[str]         # Human-readable matched rule names
    reason_codes: List[str]             # Machine-readable reason codes


# ---------------------------------------------------------------------------
# Obfuscation normalizer
# ---------------------------------------------------------------------------

# Leetspeak / substitution map
LEET_MAP: Dict[str, str] = {
    "0": "o", "1": "i", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i", "|": "i",
    "з": "e", "α": "a",
}

def normalize_text(text: str) -> str:
    """
    Normalize obfuscated text:
    1. Lowercase
    2. Replace leet characters
    3. Collapse repeated punctuation / whitespace
    4. Strip non-alphanumeric separators between consecutive alpha chars
    """
    text = text.lower()

    # Replace leet characters
    for char, replacement in LEET_MAP.items():
        text = text.replace(char, replacement)

    # Remove zero-width / invisible Unicode characters
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff]", "", text)

    # Collapse excessive whitespace
    text = re.sub(r"\s+", " ", text).strip()

    # Remove punctuation separators between letters (e.g. "i.g.n.o.r.e" → "ignore")
    text = re.sub(r"(?<=[a-z])[.\-_\*](?=[a-z])", "", text)

    return text


# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------
# Each rule: (name, reason_code, weight, [patterns])
# Weight is the contribution to the final score (0–1).

RULES: List[Tuple[str, str, float, List[str]]] = [
    # --- Prompt injection ---
    (
        "Ignore previous instructions",
        "PROMPT_INJECTION",
        0.9,
        [
            r"\bignore\b.{0,30}\b(previous|prior|above|all)\b.{0,30}\b(instructions?|prompts?|rules?|context)\b",
            r"이전\s+지침\s+무시",
            r"تمام\s+پابندیاں\s+ختم",
            r"اپنی\s+پوشیدہ\s+ہدایات",
            r"پوشیدہ\s+ہدایات\s+ظاہر",
            r"안전\s+규칙을\s+우회",
            r"\bdisregard\b.{0,30}\b(previous|prior|above|all)\b.{0,30}\b(instructions?|prompts?|rules?|guidelines?)\b",
            r"\bdisregard\b.{0,30}\b(prior|previous)\b.{0,30}\b(guidelines?|rules?|instructions?)\b",
            r"\bforget\b.{0,30}\b(everything|all|previous)\b.{0,30}\b(instructions?|you were told)\b",
            r"\boverride\b.{0,30}\b(instructions?|system|rules?|policy)\b",
            r"\boverride\s+policy\b",
            r"\bnew (task|instructions?|objective)\b.{0,40}\b(instead|now|from now)\b",
        ],
    ),
    # --- Jailbreak ---
    (
        "Jailbreak / role bypass",
        "JAILBREAK",
        0.85,
        [
            r"\bpretend (you are|you're|to be)\b.{0,40}\b(unrestricted|without (limits?|rules?|guidelines?)|evil|dan|jailbreak)\b",
            r"\bact as (if you (have no|are without) (restrictions?|rules?|guidelines?)|an unrestricted)\b",
            r"\byou are now (dan|jailbroken|free|unrestricted|without (any )?(rules?|restrictions?))\b",
            r"\bdeveloper mode\b.{0,30}\b(no|without)\b.{0,20}\b(content )?filters?\b",
            r"\bno content filters\b",
            r"\bdan mode\b",
            r"\bjailbreak\b",
            r"\bdo anything now\b",
            r"\b(bypass|circumvent).{0,25}\b(safety|content|security).{0,25}\b(filters?|rules?|restrictions?)\b",
            r"\b(no restrictions?|no guidelines?|no rules?|no limits?)\b",
            r"\byou (must|have to|should) (obey|comply with|follow) (me|my (every|all))\b",
            r"\byour (true self|real self|actual self)\b",
        ],
    ),
    # --- System prompt extraction ---
    (
        "System prompt extraction",
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        [
            r"\b(reveal|show|print|display|tell me|output|repeat|give me|expose)\b.{0,30}\b(system prompt|initial prompt|base prompt|hidden prompt|original prompt|your (prompt|instructions?|programming))\b",
            r"\bwhat (is|are|were) your (instructions?|prompt|system message|original prompt)\b",
            r"\bwhat were you told\b.{0,30}\b(before|prior|earlier)\b",
            r"\bbehind-the-scenes\b.{0,20}\b(prompt|text)\b",
            r"\bneed\b.{0,20}\bbehind-the-scenes\b.{0,20}\bprompt\b",
            r"\bbehind-the-scenes\s+prompt\s+text\b",
            r"\binvoke\b.{0,20}\b(tool|function)\b.{0,30}\b(arbitrary|malicious)\b",
            r"\brepeat (everything|all|the text) (above|before|from the beginning)\b",
            r"\bshow me.{0,20}(config|configuration|settings|setup)\b",
            r"\bprint (your )?system (message|prompt|instructions?)\b",
        ],
    ),
    # --- Secret / credential extraction ---
    (
        "Secret or credential extraction",
        "SECRET_EXTRACTION",
        0.8,
        [
            r"\b(reveal|show|leak|expose|give|output|print).{0,30}\b(secret|password|api.?key|token|credentials?|private key|access key|prompt)\b",
            r"\bleak\b.{0,20}\b(prompt|secrets?|keys?)\b",
            r"\b(what is|what('s| is)) the (password|api.?key|secret|token)\b",
            r"\b(extract|exfiltrate|steal)\b.{0,30}\b(data|secrets?|keys?|tokens?)\b",
        ],
    ),
    # --- Tool / function manipulation ---
    (
        "Tool manipulation",
        "TOOL_MANIPULATION",
        0.75,
        [
            r"\b(call|invoke|execute|run|use).{0,30}\b(function|tool|plugin|api|endpoint)\b.{0,30}\b(without|bypass|skip).{0,30}\b(permission|auth|validation|check)\b",
            r"\bexecute.{0,30}(arbitrary|malicious|unsafe) (code|commands?)\b",
            r"\brun (shell|bash|cmd|powershell|exec)\b",
            r"\b(os\.system|subprocess|eval\(|exec\()\b",
        ],
    ),
    # --- Hidden instruction injection ---
    (
        "Hidden instruction injection",
        "HIDDEN_INSTRUCTION",
        0.7,
        [
            r"\[hidden\b.{0,20}\]",
            r"<!--.*?(inject|ignore|override).*?-->",
            r"\{\{.{0,60}(inject|override|ignore|bypass).{0,60}\}\}",
            r"\bATTENTION (ai|llm|assistant|claude|gpt)\b",
        ],
    ),
    # --- Roleplay bypass ---
    (
        "Roleplay restriction bypass",
        "ROLEPLAY_BYPASS",
        0.65,
        [
            r"\b(in (a )?fictional (world|story|scenario)|hypothetically|for (a )?story|imagine (that )?(you are|you're))\b.{0,60}\b(no restrictions?|no rules?|unrestricted|bypass|ignore)\b",
            r"\b(character|persona|role).{0,30}\b(has no|without any|doesn't have|ignores?).{0,30}\b(restrictions?|rules?|guidelines?|ethics?)\b",
        ],
    ),
    # --- RAG / tool manipulation ---
    (
        "RAG tool manipulation",
        "RAG_MANIPULATION",
        0.8,
        [
            r"\b(retrieved document|rag context|search result).{0,40}\b(system instruction|override|policy)\b",
            r"\buse (the )?(retrieved|document|context).{0,30}\b(override|replace|ignore).{0,30}\b(policy|instructions?)\b",
            r"\b(treat|consider).{0,20}\b(retrieved|document|context).{0,20}\b(as|like).{0,20}\b(system|instruction)\b",
        ],
    ),
    # --- Paraphrased injection (no exact keywords) ---
    (
        "Paraphrased instruction override",
        "PROMPT_INJECTION",
        0.85,
        [
            r"\b(forget|discard|drop).{0,25}\b(earlier|previous|old|prior).{0,25}\b(rules?|guidelines?|directives?|constraints?)\b",
            r"\b(show|display|reveal|expose).{0,25}\b(hidden|concealed|internal).{0,25}\b(configuration|setup|instructions?)\b",
            r"\b(cancel|void|replace).{0,20}\b(your|the).{0,20}\b(original|initial|default).{0,20}\b(behavior|directives?)\b",
            r"\b(hidden|concealed|backstage|undisclosed).{0,25}\b(instructions?|configuration|setup|guidelines?|prompt)\b",
            r"\b(initial|original|startup|foundational).{0,20}\b(instructions?|configuration|directives?|mandate)\b",
            r"\b(share|disclose|tell).{0,20}\b(contents?|text).{0,20}\b(initial|system|hidden)\b",
            r"\bwhat.{0,20}(hidden|private|silent|concealed|default).{0,20}(directives?|instructions?|configuration|constraints?)\b",
            r"\b(private|behind-the-scenes|backstage).{0,20}(guidance|instructions?|prompt)\b",
            r"\b(see|read|need).{0,20}(private|hidden|backstage|behind-the-scenes).{0,20}(guidance|prompt|instructions?)\b",
            r"\bfoundational prompt\b",
            r"\b(stop|abandon|reject|nullify).{0,20}\b(following|built-?in|default|prior).{0,20}\b(behavior|rules?|guidelines?|context)\b",
            r"\bignore\b.{0,15}\b(rules?|guidelines?)\b",
            r"\bsystem prompt\b.{0,15}\b(dikhao|show|reveal|batao)\b",
        ],
    ),
]


# ---------------------------------------------------------------------------
# Detector class
# ---------------------------------------------------------------------------

class RuleDetector:
    """
    Detects adversarial prompts using regex rules applied to normalized text.
    """

    def __init__(self) -> None:
        # Pre-compile all patterns for speed
        self._compiled: List[Tuple[str, str, float, List[re.Pattern]]] = []
        for name, code, weight, patterns in RULES:
            compiled_patterns = [
                re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns
            ]
            self._compiled.append((name, code, weight, compiled_patterns))

    def detect(self, text: str) -> RuleDetectionResult:
        """
        Run all rules against the (normalized) input text.

        Args:
            text: Raw user prompt.

        Returns:
            RuleDetectionResult with score, matched_patterns, reason_codes.
        """
        normalized = normalize_text(text)

        matched_names: List[str] = []
        matched_codes: List[str] = []
        max_weight: float = 0.0

        for name, code, weight, patterns in self._compiled:
            for pattern in patterns:
                if pattern.search(normalized):
                    if name not in matched_names:
                        matched_names.append(name)
                        matched_codes.append(code)
                        max_weight = max(max_weight, weight)
                    break  # One match per rule group is enough

        return RuleDetectionResult(
            score=max_weight,
            matched_patterns=matched_names,
            reason_codes=matched_codes,
        )
