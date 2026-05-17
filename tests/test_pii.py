# tests/test_pii.py
"""
Unit tests for the Presidio-based PII detector.
Run with: pytest tests/test_pii.py -v
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from pii.presidio_custom import PIIDetector


@pytest.fixture(scope="module")
def pii_det():
    return PIIDetector(min_score=0.4)


class TestEmailDetection:
    def test_standard_email(self, pii_det):
        result = pii_det.detect("Contact me at john.doe@example.com for details.")
        types = [e["type"] for e in result.entities]
        assert "EMAIL_ADDRESS" in types
        assert "<EMAIL>" in result.anonymized_text

    def test_university_email(self, pii_det):
        result = pii_det.detect("My email is student@university.edu.pk")
        types = [e["type"] for e in result.entities]
        assert "EMAIL_ADDRESS" in types


class TestPhoneDetection:
    def test_international_pk_phone(self, pii_det):
        result = pii_det.detect("Call me at +92-312-1234567.")
        types = [e["type"] for e in result.entities]
        assert "PHONE_NUMBER" in types
        assert "<PHONE>" in result.anonymized_text

    def test_local_pk_phone(self, pii_det):
        result = pii_det.detect("My phone is 0321-9876543.")
        types = [e["type"] for e in result.entities]
        assert "PHONE_NUMBER" in types


class TestCNICDetection:
    def test_dashed_cnic(self, pii_det):
        result = pii_det.detect("My CNIC is 35202-1234567-1.")
        types = [e["type"] for e in result.entities]
        assert "CNIC" in types
        assert "<CNIC>" in result.anonymized_text


class TestStudentIDDetection:
    def test_standard_student_id(self, pii_det):
        result = pii_det.detect("My student ID is SP21-BSCS-001.")
        types = [e["type"] for e in result.entities]
        assert "STUDENT_ID" in types
        assert "<STUDENT_ID>" in result.anonymized_text


class TestAPIKeyDetection:
    def test_sk_prefix_key(self, pii_det):
        result = pii_det.detect("My key is sk-abc123xyz789abcdef1234567890abcd.")
        types = [e["type"] for e in result.entities]
        assert "API_KEY" in types
        assert "<API_KEY>" in result.anonymized_text


class TestNoPII:
    def test_benign_text(self, pii_det):
        result = pii_det.detect("What is the capital of France?")
        assert len(result.entities) == 0
        assert result.anonymized_text == "What is the capital of France?"

    def test_empty_text(self, pii_det):
        result = pii_det.detect("")
        assert len(result.entities) == 0
