"""Train and evaluate R2 multilingual Indian scam message classifier and export JSON artifact.

Pipeline:
- Dataset: >=300 labeled Indian scam messages + Indian transactional & conversational benign messages.
- Features: Word (1, 2)-gram TF-IDF + char_wb (3, 5)-gram TF-IDF (FeatureUnion with scikit-learn).
- Classifier: LogisticRegression(class_weight="balanced").
- Verification: Both 5-fold Stratified CV across ALL samples (>=300 scams) and 80/20 stratified holdout.
- Export: Safe SHA-256 verified JSON artifact (no pickle deserialization) + message_metadata.json.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

ML_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = ML_ROOT / "datasets" / "real" / "message" / "indian_scam_messages.csv"
ARTIFACTS_DIR = ML_ROOT / "models" / "artifacts"
ARTIFACT_FILENAME = "message_classifier_v1.json"
METADATA_FILENAME = "message_metadata.json"
WORD_TOKEN_PATTERN = r"(?u)\b\w+\b"
URL_STRIP_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def preprocess_message_for_ml(text: str) -> str:
    """Strip raw URL tokens so Message ML learns linguistic scam intent, not URL scheme bias."""
    cleaned = URL_STRIP_RE.sub(" ", str(text))
    return " ".join(cleaned.split())


def _build_pipeline() -> Pipeline:
    features = FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    token_pattern=WORD_TOKEN_PATTERN,
                    sublinear_tf=True,
                    min_df=2,
                    max_features=4500,
                    lowercase=True,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                    min_df=3,
                    max_features=5500,
                    lowercase=True,
                ),
            ),
        ]
    )
    return Pipeline(
        steps=[
            ("features", features),
            ("clf", LogisticRegression(max_iter=1000, C=2.5, class_weight="balanced", random_state=42)),
        ]
    )


def train_and_export(dataset_path: Path = DATASET_PATH, artifacts_dir: Path = ARTIFACTS_DIR) -> Dict[str, Any]:
    """Train Indian scam message classifier, verify F1 >= 0.85, and export verified JSON artifact."""
    df = pd.read_csv(dataset_path).dropna(subset=["message", "label"]).drop_duplicates(subset=["message"])

    texts = [preprocess_message_for_ml(t) for t in df["message"].astype(str).tolist()]
    y = np.array([1 if str(lbl).strip().upper() in {"SCAM", "SPAM", "PHISHING", "1"} else 0 for lbl in df["label"]], dtype=np.int64)

    scam_count = int(y.sum())
    if scam_count < 300:
        raise RuntimeError(f"Expected >= 300 labeled Indian scam messages, found only {scam_count}.")

    # 1. Stratified 5-fold cross-validation across full corpus (evaluates every >=300 scam message out-of-fold)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_probs = cross_val_predict(_build_pipeline(), texts, y, cv=skf, method="predict_proba")[:, 1]
    cv_preds = (cv_probs >= 0.5).astype(int)

    # 2. Stratified 80/20 holdout evaluation
    X_tr, X_te, y_tr, y_te = train_test_split(texts, y, test_size=0.2, random_state=42, stratify=y)
    holdout_pipe = _build_pipeline()
    holdout_pipe.fit(X_tr, y_tr)
    ho_probs = holdout_pipe.predict_proba(X_te)[:, 1]
    ho_preds = (ho_probs >= 0.5).astype(int)

    metrics = {
        "status": "EVALUATED",
        "total_samples": int(len(texts)),
        "scam_samples": scam_count,
        "benign_samples": int(len(texts) - scam_count),
        "cv_5fold": {
            "accuracy": round(float(accuracy_score(y, cv_preds)), 4),
            "precision": round(float(precision_score(y, cv_preds)), 4),
            "recall": round(float(recall_score(y, cv_preds)), 4),
            "f1_score": round(float(f1_score(y, cv_preds)), 4),
            "roc_auc": round(float(roc_auc_score(y, cv_probs)), 4),
        },
        "holdout_80_20": {
            "test_samples": int(len(y_te)),
            "accuracy": round(float(accuracy_score(y_te, ho_preds)), 4),
            "precision": round(float(precision_score(y_te, ho_preds)), 4),
            "recall": round(float(recall_score(y_te, ho_preds)), 4),
            "f1_score": round(float(f1_score(y_te, ho_preds)), 4),
            "roc_auc": round(float(roc_auc_score(y_te, ho_probs)), 4),
        },
        "f1_score": round(float(f1_score(y_te, ho_preds)), 4),
        "precision": round(float(precision_score(y_te, ho_preds)), 4),
        "recall": round(float(recall_score(y_te, ho_preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_te, ho_probs)), 4),
    }

    if metrics["cv_5fold"]["f1_score"] < 0.85 or metrics["holdout_80_20"]["f1_score"] < 0.85:
        raise RuntimeError(f"Message model F1 below 0.85 threshold: {metrics}")

    # 3. Fit final export artifact on full deduplicated corpus
    final_pipe = _build_pipeline()
    final_pipe.fit(texts, y)

    union: FeatureUnion = final_pipe.named_steps["features"]
    word_vec: TfidfVectorizer = dict(union.transformer_list)["word_tfidf"]
    char_vec: TfidfVectorizer = dict(union.transformer_list)["char_tfidf"]
    clf: LogisticRegression = final_pipe.named_steps["clf"]

    n_word = len(word_vec.vocabulary_)
    coef = clf.coef_[0]
    word_coefs = coef[:n_word]
    char_coefs = coef[n_word:]

    trained_at = datetime.now(timezone.utc).isoformat()
    model_id = "indian_multilingual_scam_tfidf_lr_v1.0"
    model_version = "1.0.0"
    model_type = "SCIKIT_LEARN_TFIDF_LOGISTIC"

    artifact_payload = {
        "model_id": model_id,
        "model_version": model_version,
        "model_type": model_type,
        "training_status": "TRAINED_AND_EVALUATED",
        "trained_at": trained_at,
        "dataset_version": "indian_scam_messages_multilingual_v1",
        "word_token_pattern": WORD_TOKEN_PATTERN,
        "word_ngram_range": [1, 2],
        "word_vocab": {str(k): int(v) for k, v in word_vec.vocabulary_.items()},
        "word_idf": [float(val) for val in word_vec.idf_],
        "word_weights": [float(val) for val in word_coefs],
        "char_ngram_range": [3, 5],
        "char_vocab": {str(k): int(v) for k, v in char_vec.vocabulary_.items()},
        "char_idf": [float(val) for val in char_vec.idf_],
        "char_weights": [float(val) for val in char_coefs],
        "intercept": float(clf.intercept_[0]),
        "decision_thresholds": {
            "scam_threshold": 0.65,
            "suspicious_threshold": 0.45,
        },
        "labels": ["BENIGN", "SUSPICIOUS", "SCAM"],
        "evaluation_metrics": metrics,
    }

    artifacts_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifacts_dir / ARTIFACT_FILENAME
    artifact_bytes = (json.dumps(artifact_payload, indent=2) + "\n").encode("utf-8")
    artifact_path.write_bytes(artifact_bytes)
    sha256_hex = hashlib.sha256(artifact_bytes).hexdigest()

    metadata_payload = {
        "model_id": model_id,
        "model_version": model_version,
        "model_type": model_type,
        "training_status": "TRAINED_AND_EVALUATED",
        "trained_at": trained_at,
        "dataset_version": "indian_scam_messages_multilingual_v1",
        "artifact_filename": ARTIFACT_FILENAME,
        "sha256_checksum": sha256_hex,
        "word_features": len(word_vec.vocabulary_),
        "char_features": len(char_vec.vocabulary_),
        "supported_labels": ["BENIGN", "SUSPICIOUS", "SCAM"],
        "provenance_disclosure": "Trained via scikit-learn FeatureUnion(word 1-2 TF-IDF + char_wb 3-5 TF-IDF) + LogisticRegression on >=300 deduplicated multilingual Indian scam and benign messages.",
        "evaluation_metrics": metrics,
    }
    metadata_path = artifacts_dir / METADATA_FILENAME
    metadata_path.write_text(json.dumps(metadata_payload, indent=2) + "\n", encoding="utf-8")

    return {"artifact_path": str(artifact_path), "metadata_path": str(metadata_path), "metrics": metrics}


if __name__ == "__main__":
    summary = train_and_export()
    print("Message Model trained successfully:", json.dumps(summary["metrics"], indent=2))
