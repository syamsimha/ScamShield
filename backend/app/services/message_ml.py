"""R2 Multilingual Indian Scam Message Classifier Service for ScamShield AI.

Security & Architectural Mandates:
- Pure in-memory TF-IDF + LogisticRegression JSON artifact verified via SHA-256 checksum.
- ZERO pickle deserialization, ZERO outbound network requests.
- Filters OTPs, phone numbers, and UPI handles from returned explanation n-grams so raw PII
  is never leaked in response payloads.
- Safe fallback: returns null probability and UNAVAILABLE status when artifact is missing/corrupt.
"""

from collections import Counter
from functools import lru_cache
import math
import re
from typing import Any, Dict, List, Optional, Tuple

from app.schemas.ml_analysis import MessageMLAnalysis
from app.services.ml.artifact_manager import ArtifactLoadResult, MLArtifactLoader
from app.services.ml_classifier import _extract_char_wb_counts, _score_sparse_tfidf


WORD_STRIP_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def _preprocess_message_for_ml(message_text: str) -> str:
    cleaned = WORD_STRIP_URL_RE.sub(" ", message_text)
    return " ".join(cleaned.split())


def _is_pii_safe_ngram(token: str) -> bool:
    """Never echo numeric OTP/phone fragments or UPI/email handles inside explanations."""
    clean = token.strip()
    if not clean:
        return False
    if "@" in clean:
        return False
    digits_count = sum(1 for ch in clean if ch.isdigit())
    if digits_count >= 4:
        return False
    return True


class MessageClassifierService:
    """In-memory inference service for trained multilingual Indian scam message classification."""

    def __init__(self, artifact_loader_result: Optional[ArtifactLoadResult] = None):
        self._artifact_result = artifact_loader_result or MLArtifactLoader.load_message_artifact()

    @property
    def is_available(self) -> bool:
        return self._artifact_result.is_loaded

    @property
    def model_id(self) -> Optional[str]:
        return self._artifact_result.model_id

    @property
    def model_version(self) -> Optional[str]:
        return self._artifact_result.model_version

    @property
    def model_type(self) -> Optional[str]:
        return self._artifact_result.model_type

    def get_model_summary(self) -> Dict[str, Any]:
        meta = self._artifact_result.metadata or {}
        model_data = self._artifact_result.model_data or {}
        return {
            "loaded": self.is_available,
            "status": self._artifact_result.status,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "model_type": self.model_type,
            "training_status": model_data.get("training_status") or meta.get("training_status"),
            "trained_at": model_data.get("trained_at") or meta.get("trained_at"),
            "dataset_version": model_data.get("dataset_version") or meta.get("dataset_version"),
            "evaluation_metrics": model_data.get("evaluation_metrics") or meta.get("evaluation_metrics"),
        }

    def predict_message(self, message_text: str) -> MessageMLAnalysis:
        """Execute TF-IDF word + char n-gram logistic regression over message text."""
        if not self.is_available:
            return MessageMLAnalysis(
                model_id=self.model_id,
                prediction=None,
                threat_probability=None,
                top_contributing_ngrams=None,
                evaluation_metadata={
                    "status": "UNAVAILABLE",
                    "reason": self._artifact_result.error_message or "Message ML artifact is not loaded.",
                    "model_status": self._artifact_result.status,
                },
            )

        try:
            model_data = self._artifact_result.model_data or {}
            metadata = self._artifact_result.metadata or {}

            cleaned_text = _preprocess_message_for_ml(message_text)
            pattern = model_data.get("word_token_pattern", r"(?u)\b\w+\b")
            words = re.findall(pattern, cleaned_text.lower())
            word_range = model_data.get("word_ngram_range", [1, 2])
            w_min, w_max = int(word_range[0]), int(word_range[1])

            word_counts: Counter[str] = Counter()
            for n in range(w_min, w_max + 1):
                if len(words) < n:
                    continue
                for idx in range(len(words) - n + 1):
                    word_counts[" ".join(words[idx : idx + n])] += 1

            char_range = model_data.get("char_ngram_range", [3, 5])
            char_counts = _extract_char_wb_counts(cleaned_text, int(char_range[0]), int(char_range[1]))

            w_dot, w_contribs = _score_sparse_tfidf(
                word_counts,
                model_data["word_vocab"],
                model_data["word_idf"],
                model_data["word_weights"],
                sublinear_tf=True,
            )
            c_dot, c_contribs = _score_sparse_tfidf(
                char_counts,
                model_data["char_vocab"],
                model_data["char_idf"],
                model_data["char_weights"],
                sublinear_tf=True,
            )

            z = float(model_data.get("intercept", 0.0)) + w_dot + c_dot
            bounded_z = max(-20.0, min(20.0, z))
            threat_prob = round(1.0 / (1.0 + math.exp(-bounded_z)), 4)

            thresholds = model_data.get("decision_thresholds", {})
            scam_threshold = float(thresholds.get("scam_threshold", 0.65))
            suspicious_threshold = float(thresholds.get("suspicious_threshold", 0.45))

            if threat_prob >= scam_threshold:
                prediction = "SCAM"
            elif threat_prob >= suspicious_threshold:
                prediction = "SUSPICIOUS"
            else:
                prediction = "BENIGN"

            # Prefer human-readable word n-grams first, then safe character patterns
            combined: List[Tuple[str, float]] = [
                (tok, term)
                for tok, _tf, term in w_contribs
                if _is_pii_safe_ngram(tok)
            ]
            if prediction in {"SCAM", "SUSPICIOUS"}:
                combined.sort(key=lambda item: item[1], reverse=True)
                top_ngrams = [tok for tok, term in combined if term > 0][:6]
            else:
                combined.sort(key=lambda item: abs(item[1]), reverse=True)
                top_ngrams = [tok for tok, _term in combined][:5]

            if not top_ngrams and c_contribs:
                safe_chars = [
                    (tok.strip(), term)
                    for tok, _tf, term in c_contribs
                    if _is_pii_safe_ngram(tok)
                ]
                safe_chars.sort(key=lambda item: abs(item[1]), reverse=True)
                top_ngrams = [tok for tok, _ in safe_chars[:5]]

            return MessageMLAnalysis(
                model_id=self.model_id,
                prediction=prediction,
                threat_probability=threat_prob,
                top_contributing_ngrams=top_ngrams,
                evaluation_metadata={
                    "status": "INFERRED",
                    "model_type": self.model_type,
                    "model_version": self.model_version,
                    "provenance": model_data.get("model_type", metadata.get("model_type", "SCIKIT_LEARN_TFIDF_LOGISTIC")),
                    "training_status": model_data.get("training_status", metadata.get("training_status", "TRAINED_AND_EVALUATED")),
                    "trained_at": model_data.get("trained_at") or metadata.get("trained_at"),
                    "dataset_version": model_data.get("dataset_version") or metadata.get("dataset_version"),
                    "evaluation_metrics": model_data.get("evaluation_metrics") or metadata.get("evaluation_metrics"),
                    "raw_activation_z": round(z, 4),
                },
            )
        except Exception as exc:
            return MessageMLAnalysis(
                model_id=self.model_id,
                prediction=None,
                threat_probability=None,
                top_contributing_ngrams=None,
                evaluation_metadata={
                    "status": "ERROR",
                    "error_type": type(exc).__name__,
                    "error_message": "Message ML inference encountered an unexpected error.",
                },
            )


@lru_cache(maxsize=1)
def get_message_classifier() -> MessageClassifierService:
    """Reuse one verified message ML artifact load across message scans."""
    return MessageClassifierService()


def clear_message_classifier_cache() -> None:
    """Clear cached message classifier for tests or artifact reload."""
    get_message_classifier.cache_clear()
