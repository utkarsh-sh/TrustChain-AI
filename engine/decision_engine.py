import math
from pathlib import Path
from functools import lru_cache

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

LIMITS = {
    "identity_verified": (0, 1),
    "mfa_enabled": (0, 1),
    "device_trusted": (0, 1),
    "network_risk": (0, 1),
    "behavior_anomaly": (0, 1),
    "failed_logins": (0, 20),
    "location_change": (0, 1),
    "off_hours": (0, 1),
    "resource_sensitivity": (1, 3),
    "account_age_days": (1, 1500),
    "session_anomaly": (0, 1)
}

INTEGER_FEATURES = {
    "identity_verified", "mfa_enabled",
    "device_trusted", "failed_logins",
    "location_change", "off_hours",
    "resource_sensitivity", "account_age_days"
}


@lru_cache(maxsize=1)
def load_model():
    path = ROOT / "models" / "risk_model.joblib"

    if not path.exists():
        raise RuntimeError("Train the ML model first.")

    return joblib.load(path)


def validate_input(payload):
    if not isinstance(payload, dict):
        raise ValueError("A JSON object is required.")

    clean = {}

    for feature, (minimum, maximum) in LIMITS.items():
        if feature not in payload:
            raise ValueError(f"Missing feature: {feature}")

        value = payload[feature]

        if isinstance(value, bool):
            value = int(value)

        if not isinstance(value, (int, float)):
            raise ValueError(f"Invalid number: {feature}")

        if not math.isfinite(value):
            raise ValueError(f"Non-finite value: {feature}")

        if not minimum <= value <= maximum:
            raise ValueError(f"Out of range: {feature}")

        if feature in INTEGER_FEATURES and value != int(value):
            raise ValueError(f"Integer required: {feature}")

        clean[feature] = value

    return clean


def predict_risk(payload):
    clean = validate_input(payload)

    bundle = load_model()
    model = bundle["model"]
    features = bundle["features"]

    frame = pd.DataFrame([clean], columns=features)

    probability = float(model.predict_proba(frame)[0, 1])

    explanations = []

    for feature in features:
        modified = frame.copy()
        reference = bundle["reference_values"][feature]

        modified[feature] = float(reference)

        reference_probability = float(
            model.predict_proba(modified)[0, 1]
        )

        explanations.append({
            "feature": feature,
            "observed_value": float(clean[feature]),
            "reference_value": float(reference),
            "risk_difference": round(
                probability - reference_probability, 6
            )
        })

    explanations.sort(
        key=lambda item: abs(item["risk_difference"]),
        reverse=True
    )

    return {
        "model": bundle["name"],
        "malicious_probability": round(probability, 6),
        "risk_score": round(probability * 100, 2),
        "predicted_class": (
            "MALICIOUS" if probability >= 0.5
            else "LEGITIMATE"
        ),
        "class_probability": round(
            max(probability, 1 - probability), 6
        ),
        "feature_explanations": explanations,
        "explanation_method": "single_feature_reference_perturbation",
        "dataset_type": "synthetic"
    }
