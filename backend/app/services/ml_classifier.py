"""Phase 6 + R2 Machine Learning URL Classifier Inference Service for ScamShield AI.

Security & Architectural Mandates:
- Strictly passive: evaluates static 32-feature lexical/structural representations and
  normalized scheme-free character n-grams.
- ZERO outbound HTTP/HTTPS requests, ZERO DNS queries, ZERO socket connections.
- Validates model artifact integrity (SHA-256) via MLArtifactLoader (no pickle).
- Safe fallback: if model is missing, corrupt, or unexecuted, returns strictly null probability
  and UNAVAILABLE status without ever inventing a false clean (benign) verdict.
"""

from collections import Counter
from functools import lru_cache
import math
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from app.schemas.ml_analysis import MLFeatureImpact, URLMLAnalysis
from app.schemas.url_normalization import NormalizedURLComponents, URLNormalizationResult
from app.services.ml.artifact_manager import ArtifactLoadResult, MLArtifactLoader
from app.services.scanners.url_extractor import URLFeatureExtractor, URLFeatures
from app.services.url_normalizer import URLNormalizer


def _extract_char_wb_counts(text: str, ngram_min: int, ngram_max: int) -> Counter[str]:
    counts: Counter[str] = Counter()
    for word in text.lower().split():
        padded = f" {word} "
        word_len = len(padded)
        for n in range(ngram_min, ngram_max + 1):
            if word_len < n:
                continue
            for idx in range(word_len - n + 1):
                counts[padded[idx : idx + n]] += 1
    return counts


def _score_sparse_tfidf(
    counts: Counter[str],
    vocab: Dict[str, int],
    idf: List[float],
    weights: List[float],
    *,
    sublinear_tf: bool = True,
) -> Tuple[float, List[Tuple[str, float, float]]]:
    """Compute exact scikit-learn L2-normalized TF-IDF dot product and top token impacts."""
    if not counts:
        return 0.0, []
    weighted: Dict[int, Tuple[str, float, int]] = {}
    sq_sum = 0.0
    for token, tf in counts.items():
        idx = vocab.get(token)
        if idx is None or idx >= len(idf) or idx >= len(weights):
            continue
        tf_val = (1.0 + math.log(tf)) if sublinear_tf else float(tf)
        val = tf_val * float(idf[idx])
        weighted[idx] = (token, val, tf)
        sq_sum += val * val

    if not weighted or sq_sum <= 0.0:
        return 0.0, []

    norm = math.sqrt(sq_sum)
    dot = 0.0
    contribs: List[Tuple[str, float, float]] = []
    for idx, (token, val, tf) in weighted.items():
        norm_val = val / norm
        term = norm_val * float(weights[idx])
        dot += term
        contribs.append((token, float(tf), term))
    return dot, contribs


def _scheme_stripped_url_text(canonical_url: str) -> str:
    sp = urlsplit(canonical_url)
    host = (sp.hostname or "").lower()
    path = sp.path or "/"
    query = f"?{sp.query}" if sp.query else ""
    return f"{host}{path}{query}"


class URLClassifierService:
    """Synchronous/passive inference service for R2 hybrid lexical + char-ngram URL classification."""

    def __init__(self, artifact_loader_result: Optional[ArtifactLoadResult] = None):
        self._artifact_result = artifact_loader_result or MLArtifactLoader.load_artifact()

    @property
    def is_available(self) -> bool:
        """True if a valid, verified model artifact is successfully loaded in memory."""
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

    @property
    def evaluation_metrics(self) -> Optional[Dict[str, Any]]:
        if not self._artifact_result.is_loaded:
            return None
        meta = self._artifact_result.metadata or {}
        model_data = self._artifact_result.model_data or {}
        metrics = model_data.get("evaluation_metrics") or meta.get("evaluation_metrics")
        return dict(metrics) if isinstance(metrics, dict) else None

    def get_model_summary(self) -> Dict[str, Any]:
        """Return safe non-secret metadata and evaluated metrics for health/dashboard telemetry."""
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
            "evaluation_metrics": self.evaluation_metrics,
        }

    def predict_from_features(
        self,
        features: URLFeatures,
        canonical_url: Optional[str] = None,
    ) -> URLMLAnalysis:
        """Execute deterministic inference over 32 static URL features and optional char n-grams."""
        if not self.is_available:
            return URLMLAnalysis(
                model_id=self.model_id,
                prediction=None,
                threat_probability=None,
                top_contributing_features=None,
                evaluation_metadata={
                    "status": "UNAVAILABLE",
                    "reason": self._artifact_result.error_message or "Model artifact is not loaded.",
                    "model_status": self._artifact_result.status,
                },
            )

        try:
            model_data = self._artifact_result.model_data or {}
            metadata = self._artifact_result.metadata or {}
            weights: Dict[str, float] = model_data.get("weights", {})
            standardized_weights: Optional[Dict[str, float]] = model_data.get("standardized_weights")
            scaler_means: Optional[Dict[str, float]] = model_data.get("scaler_means")
            scaler_scales: Optional[Dict[str, float]] = model_data.get("scaler_scales")

            intercept: float = float(model_data.get("intercept", 0.0))
            thresholds: Dict[str, float] = model_data.get("decision_thresholds", {})
            malicious_threshold: float = float(thresholds.get("malicious_threshold", 0.80))
            suspicious_threshold: float = float(thresholds.get("suspicious_threshold", 0.55))

            feature_dict = features.to_dict()
            z = intercept
            contributions: List[Tuple[str, float, float]] = []

            if standardized_weights and scaler_means and scaler_scales:
                for feat_name, std_w in standardized_weights.items():
                    val = float(feature_dict.get(feat_name, 0.0))
                    mean = float(scaler_means.get(feat_name, 0.0))
                    scale = float(scaler_scales.get(feat_name, 1.0)) or 1.0
                    term = ((val - mean) / scale) * float(std_w)
                    z += term
                    if abs(term) > 0.01:
                        contributions.append((feat_name, val, term))
            else:
                for feat_name, weight in weights.items():
                    val = float(feature_dict.get(feat_name, 0.0))
                    term = float(weight) * val
                    z += term
                    if abs(term) > 0.001:
                        contributions.append((feat_name, val, term))

            char_vocab = model_data.get("char_ngram_vocab")
            char_idf = model_data.get("char_ngram_idf")
            char_weights = model_data.get("char_ngram_weights")
            if canonical_url and char_vocab and char_idf and char_weights:
                ngram_range = model_data.get("char_ngram_range", [3, 5])
                sublinear = bool(model_data.get("char_ngram_sublinear_tf", True))
                url_text = _scheme_stripped_url_text(canonical_url)
                counts = _extract_char_wb_counts(url_text, int(ngram_range[0]), int(ngram_range[1]))
                ngram_dot, ngram_contribs = _score_sparse_tfidf(
                    counts, char_vocab, char_idf, char_weights, sublinear_tf=sublinear
                )
                z += ngram_dot
                for tok, tf_count, term in sorted(
                    ngram_contribs, key=lambda item: abs(item[2]), reverse=True
                )[:4]:
                    clean_tok = tok.strip()
                    if clean_tok and abs(term) > 0.02:
                        contributions.append((f"url_ngram:{clean_tok}", tf_count, term))

            bounded_z = max(-20.0, min(20.0, z))
            threat_prob = round(1.0 / (1.0 + math.exp(-bounded_z)), 4)

            if threat_prob >= malicious_threshold:
                if features.has_ip_address > 0:
                    prediction = "MALICIOUS"
                elif (
                    features.has_banking_keyword > 0
                    or features.has_kyc_keyword > 0
                    or features.has_login_keyword > 0
                    or features.has_upi_keyword > 0
                ):
                    prediction = "PHISHING"
                else:
                    prediction = "MALICIOUS"
            elif threat_prob >= suspicious_threshold:
                prediction = "SUSPICIOUS"
            else:
                prediction = "BENIGN"

            positive_contributors = sorted(
                [c for c in contributions if c[2] > 0],
                key=lambda item: item[2],
                reverse=True,
            )
            top_impacts: List[MLFeatureImpact] = []
            for feat, val, _ in positive_contributors[:5]:
                top_impacts.append(
                    MLFeatureImpact(
                        feature=feat,
                        value=float(val),
                        impact="POSITIVE_RISK",
                    )
                )

            if not top_impacts:
                negative_contributors = sorted(
                    [c for c in contributions if c[2] < 0],
                    key=lambda item: item[2],
                )
                for feat, val, _ in negative_contributors[:3]:
                    top_impacts.append(
                        MLFeatureImpact(
                            feature=feat,
                            value=float(val),
                            impact="NEGATIVE_RISK",
                        )
                    )
            if not top_impacts:
                top_impacts = URLFeatureExtractor.to_ml_feature_impacts(features, top_n=3)

            return URLMLAnalysis(
                model_id=self.model_id,
                prediction=prediction,
                threat_probability=threat_prob,
                top_contributing_features=top_impacts,
                evaluation_metadata={
                    "status": "INFERRED",
                    "model_type": self.model_type,
                    "model_version": self.model_version,
                    "provenance": model_data.get("model_type", metadata.get("model_type", "SCIKIT_LEARN_LOGISTIC_HYBRID")),
                    "training_status": model_data.get("training_status", metadata.get("training_status", "TRAINED_AND_EVALUATED")),
                    "trained_at": model_data.get("trained_at") or metadata.get("trained_at"),
                    "dataset_version": model_data.get("dataset_version") or metadata.get("dataset_version"),
                    "evaluation_metrics": model_data.get("evaluation_metrics") or metadata.get("evaluation_metrics"),
                    "raw_activation_z": round(z, 4),
                    "active_features_count": len(contributions),
                },
            )
        except Exception as exc:
            return URLMLAnalysis(
                model_id=self.model_id,
                prediction=None,
                threat_probability=None,
                top_contributing_features=None,
                evaluation_metadata={
                    "status": "ERROR",
                    "error_type": type(exc).__name__,
                    "error_message": "Inference computation encountered an unexpected error.",
                },
            )

    def predict_target(
        self, target: Union[str, NormalizedURLComponents, URLNormalizationResult, URLFeatures]
    ) -> URLMLAnalysis:
        """Extract features and perform inference across any standard target representation."""
        if isinstance(target, URLFeatures):
            return self.predict_from_features(target)

        try:
            canonical: Optional[str] = None
            if isinstance(target, str):
                norm = URLNormalizer.normalize(target, raise_on_error=True)
                canonical = norm.canonical_url
                features = URLFeatureExtractor.extract(norm)
            elif isinstance(target, URLNormalizationResult):
                canonical = target.canonical_url
                features = URLFeatureExtractor.extract(target)
            else:
                features = URLFeatureExtractor.extract(target)
            return self.predict_from_features(features, canonical_url=canonical)
        except Exception as exc:
            return URLMLAnalysis(
                model_id=self.model_id,
                prediction=None,
                threat_probability=None,
                top_contributing_features=None,
                evaluation_metadata={
                    "status": "EXTRACTION_FAILURE",
                    "error_message": f"Feature extraction failed: {exc}",
                },
            )


@lru_cache(maxsize=1)
def get_url_classifier() -> URLClassifierService:
    """Reuse one verified artifact load across URL scans."""
    return URLClassifierService()


def clear_url_classifier_cache() -> None:
    """Clear the cached classifier for tests or artifact reload events."""
    get_url_classifier.cache_clear()
