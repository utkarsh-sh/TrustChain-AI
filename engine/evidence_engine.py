from datetime import datetime, timezone

from engine.decision_engine import (
    LIMITS,
    INTEGER_FEATURES,
    validate_input,
    load_model
)


SOURCES = {
    "identity_verified": "Identity Provider",
    "mfa_enabled": "Authentication Service",
    "device_trusted": "Endpoint Security",
    "network_risk": "Network Monitor",
    "behavior_anomaly": "Behavior Analytics",
    "failed_logins": "Authentication Logs",
    "location_change": "Location Monitor",
    "off_hours": "Access Gateway",
    "resource_sensitivity": "Resource Registry",
    "account_age_days": "Identity Directory",
    "session_anomaly": "Session Monitor"
}

SOURCE_RELIABILITY = {
    "Identity Provider": 0.98,
    "Authentication Service": 0.98,
    "Endpoint Security": 0.95,
    "Network Monitor": 0.90,
    "Behavior Analytics": 0.85,
    "Authentication Logs": 0.98,
    "Location Monitor": 0.85,
    "Access Gateway": 0.95,
    "Resource Registry": 0.99,
    "Identity Directory": 0.98,
    "Session Monitor": 0.90
}


def collect_evidence(payload):
    if not isinstance(payload, dict):
        raise ValueError("A JSON object is required.")

    unknown = set(payload) - set(LIMITS)
    if unknown:
        raise ValueError(
            f"Unknown features: {', '.join(sorted(unknown))}"
        )

    timestamp = datetime.now(timezone.utc).isoformat()
    references = load_model()["reference_values"]

    evidence = []
    missing = []
    model_input = {}

    for feature in LIMITS:
        source = SOURCES[feature]

        if feature not in payload or payload[feature] is None:
            missing.append(feature)

            value = float(references[feature])

            if feature in INTEGER_FEATURES:
                value = int(round(value))

            model_input[feature] = value

            evidence.append({
                "feature": feature,
                "observed_value": None,
                "model_value": value,
                "source": source,
                "status": "IMPUTED",
                "reliability": 0.0,
                "provenance_type": "SIMULATED",
                "recorded_at": timestamp
            })

        else:
            value = payload[feature]
            model_input[feature] = value

            evidence.append({
                "feature": feature,
                "observed_value": value,
                "model_value": value,
                "source": source,
                "status": "OBSERVED",
                "reliability": SOURCE_RELIABILITY[source],
                "provenance_type": "SIMULATED",
                "recorded_at": timestamp
            })

    model_input = validate_input(model_input)

    completeness = (
        len(LIMITS) - len(missing)
    ) / len(LIMITS)

    reliability = sum(
        item["reliability"] for item in evidence
    ) / len(evidence)

    return {
        "evidence": evidence,
        "missing_features": missing,
        "completeness": round(completeness, 6),
        "source_reliability": round(reliability, 6),
        "model_input": model_input
    }
