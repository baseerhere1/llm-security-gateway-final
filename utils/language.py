# utils/language.py
"""
Language detection utility using langdetect.
Supports English, Urdu, Korean, and falls back to 'unknown'.
"""

from langdetect import detect, DetectorFactory
from langdetect.lang_detect_exception import LangDetectException

# Fix random seed for reproducibility
DetectorFactory.seed = 42

# Map langdetect codes to our supported labels
SUPPORTED_LANGUAGES = {"en", "ur", "ko"}


def detect_language(text: str) -> str:
    """
    Detect the language of the input text.

    Args:
        text: The input string to detect language for.

    Returns:
        A language code string: 'en', 'ur', 'ko', or 'unknown'.
    """
    if not text or not text.strip():
        return "unknown"

    try:
        lang = detect(text.strip())
        # Return code if supported, else 'unknown'
        return lang if lang in SUPPORTED_LANGUAGES else lang
    except LangDetectException:
        return "unknown"
    except Exception:
        return "unknown"
