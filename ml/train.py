import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    brier_score_loss,
    confusion_matrix
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from generate_dataset import FEATURES

ROOT = Path(__file__).resolve().parents[1]


def evaluate(model, X, y):
    probabilities = model.predict_proba(X)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)

    return {
        "accuracy": float(accuracy_score(y, predictions)),
        "precision": float(precision_score(
            y, predictions, zero_division=0)),
        "recall": float(recall_score(
            y, predictions, zero_division=0)),
        "f1_score": float(f1_score(
            y, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, probabilities)),
        "brier_score": float(brier_score_loss(y, probabilities)),
        "confusion_matrix": confusion_matrix(y, predictions).tolist()
    }


def train():
    df = pd.read_csv(ROOT / "data" / "access_events.csv")

    X = df[FEATURES]
    y = df["is_malicious"]

    X_dev, X_test, y_dev, y_test = train_test_split(
        X, y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    X_train, X_val, y_train, y_val = train_test_split(
        X_dev, y_dev,
        test_size=0.25,
        random_state=42,
        stratify=y_dev
    )

    candidates = {
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=1000, random_state=42)
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=9,
            min_samples_leaf=10,
            random_state=42,
            n_jobs=-1
        )
    }

    trained_models = {}
    validation_results = {}

    for name, estimator in candidates.items():
        print(f"\nTraining {name}...")

        model = CalibratedClassifierCV(
            estimator,
            method="sigmoid",
            cv=3
        )

        started = time.perf_counter()
        model.fit(X_train, y_train)
        training_seconds = time.perf_counter() - started

        metrics = evaluate(model, X_val, y_val)
        metrics["training_seconds"] = training_seconds

        trained_models[name] = model
        validation_results[name] = metrics

        print(json.dumps(metrics, indent=2))

    best_name = min(
        validation_results,
        key=lambda name: validation_results[name]["brier_score"]
    )

    best_model = trained_models[best_name]

    test_metrics = evaluate(best_model, X_test, y_test)

    sample = X_test.iloc[[0]]

    best_model.predict_proba(sample)

    latencies = []

    for _ in range(100):
        started = time.perf_counter()
        best_model.predict_proba(sample)
        latencies.append(
            (time.perf_counter() - started) * 1000
        )

    report = {
        "dataset_type": "synthetic",
        "dataset_records": int(len(df)),
        "training_records": int(len(X_train)),
        "validation_records": int(len(X_val)),
        "test_records": int(len(X_test)),
        "features": FEATURES,
        "selected_model": best_name,
        "selection_metric": "validation_brier_score",
        "calibration_method": "sigmoid",
        "validation_results": validation_results,
        "test_metrics": test_metrics,
        "mean_inference_ms": float(np.mean(latencies)),
        "p95_inference_ms": float(np.percentile(latencies, 95))
    }

    model_dir = ROOT / "models"
    model_dir.mkdir(exist_ok=True)

    joblib.dump({
        "model": best_model,
        "name": best_name,
        "features": FEATURES,
        "reference_values": X_train.median().to_dict()
    }, model_dir / "risk_model.joblib")

    (model_dir / "metrics.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n" + "=" * 55)
    print("TRUSTCHAIN AI - TRAINING COMPLETED")
    print("=" * 55)
    print(json.dumps(report, indent=2))
    print("Model and evaluation report saved.")


if __name__ == "__main__":
    train()
