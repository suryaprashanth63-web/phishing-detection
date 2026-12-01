"""Train the phishing URL detection model and save it to model/phishing_model.joblib."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURE_NAMES, UrlLexicalTransformer, validate_and_normalize_url

URL_COLUMNS = ["url", "URL", "Url", "link", "website"]
LABEL_COLUMNS = ["label", "Label", "result", "Result", "class", "Class", "type", "status"]
PHISHING_VALUES = {"1", "-1", "bad", "phishing", "malicious", "unsafe", "spam"}

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "phishing_urls.csv"
MODEL_DIR = BASE_DIR / "model"
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
META_PATH = MODEL_DIR / "model_meta.json"


def _find_column(columns: list[str], candidates: list[str], kind: str) -> str:
    for col in candidates:
        if col in columns:
            return col
    raise ValueError(
        f"Could not find a {kind} column. Expected one of {candidates}, found {columns}."
    )


def build_pipeline() -> Pipeline:
    """Create the hybrid character n-gram + cybersecurity lexical feature pipeline."""
    features = FeatureUnion(
        transformer_list=[
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    lowercase=True,
                    min_df=2,
                    max_features=50000,
                    sublinear_tf=True,
                ),
            ),
            (
                "lexical",
                Pipeline(
                    steps=[
                        ("extract", UrlLexicalTransformer()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )

    return Pipeline(
        steps=[
            ("features", features),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    C=1.5,
                    random_state=42,
                ),
            ),
        ]
    )


def load_dataset(path: Path) -> tuple[pd.Series, pd.Series, dict[str, int]]:
    """Load, validate, and label-encode the training dataset."""
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at '{path}'. Place a CSV at data/phishing_urls.csv "
            "or run 'python scripts/generate_sample_dataset.py' to create a starter dataset."
        )

    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    url_col = _find_column(list(df.columns), URL_COLUMNS, "URL")
    label_col = _find_column(list(df.columns), LABEL_COLUMNS, "label")

    df = df[[url_col, label_col]].copy()
    df[url_col] = df[url_col].astype(str).str.strip()
    df[label_col] = df[label_col].astype(str).str.strip()
    df = df[(df[url_col] != "") & (df[label_col] != "")]

    raw_label_counts = df[label_col].value_counts().to_dict()

    normalized_urls: list[str] = []
    valid_mask: list[bool] = []
    for raw_u in df[url_col]:
        norm, _, err = validate_and_normalize_url(raw_u)
        if err is None and norm is not None:
            normalized_urls.append(norm)
            valid_mask.append(True)
        else:
            valid_mask.append(False)

    df = df[valid_mask].copy()
    df["normalized_url"] = normalized_urls
    df = df.drop_duplicates(subset=["normalized_url"])

    y = df[label_col].str.lower().isin(PHISHING_VALUES).astype(int)
    if y.nunique() < 2:
        raise ValueError(
            "Dataset must contain both phishing and safe examples after mapping labels. "
            f"Observed label values: {raw_label_counts}"
        )

    return df["normalized_url"].reset_index(drop=True), y.reset_index(drop=True), raw_label_counts


def main() -> int:
    try:
        X, y, raw_label_counts = load_dataset(DATA_PATH)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    phishing_count = int((y == 1).sum())
    safe_count = int((y == 0).sum())

    print("Dataset summary")
    print("---------------")
    print(f"Source file        : {DATA_PATH}")
    print(f"Raw label values   : {raw_label_counts}")
    print(f"Usable unique URLs : {len(X)} (phishing={phishing_count}, safe={safe_count})\n")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    eval_pipeline = build_pipeline()
    eval_pipeline.fit(X_train, y_train)

    y_pred = eval_pipeline.predict(X_test)
    y_prob = eval_pipeline.predict_proba(X_test)[:, 1]

    roc_auc = float(roc_auc_score(y_test, y_prob))
    pr_auc = float(average_precision_score(y_test, y_prob))
    cm = confusion_matrix(y_test, y_pred).tolist()

    print("Holdout evaluation (80/20 stratified split)")
    print("-------------------------------------------")
    print(classification_report(y_test, y_pred, target_names=["safe", "phishing"], digits=4))
    print(f"ROC-AUC : {roc_auc:.4f}")
    print(f"PR-AUC  : {pr_auc:.4f}")
    print(f"Confusion matrix [[TN, FP], [FN, TP]]: {cm}\n")

    # Refit on all validated samples before persisting the production artifact.
    final_pipeline = build_pipeline()
    final_pipeline.fit(X, y)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_pipeline, MODEL_PATH)

    meta = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_rows": len(X),
        "phishing_rows": phishing_count,
        "safe_rows": safe_count,
        "holdout_roc_auc": round(roc_auc, 4),
        "holdout_pr_auc": round(pr_auc, 4),
        "confusion_matrix": cm,
        "lexical_features": FEATURE_NAMES,
        "model_type": "FeatureUnion(char_wb_tfidf_3_5 + scaled_lexical) + LogisticRegression",
    }
    META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"Saved model to {MODEL_PATH}")
    print(f"Saved metadata to {META_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
