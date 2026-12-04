import json

from engine.decision_engine import predict_risk

normal = {
    "identity_verified": 1,
    "mfa_enabled": 1,
    "device_trusted": 1,
    "network_risk": 0.05,
    "behavior_anomaly": 0.05,
    "failed_logins": 0,
    "location_change": 0,
    "off_hours": 0,
    "resource_sensitivity": 1,
    "account_age_days": 800,
    "session_anomaly": 0.05
}

suspicious = {
    "identity_verified": 0,
    "mfa_enabled": 0,
    "device_trusted": 0,
    "network_risk": 0.98,
    "behavior_anomaly": 0.95,
    "failed_logins": 15,
    "location_change": 1,
    "off_hours": 1,
    "resource_sensitivity": 3,
    "account_age_days": 2,
    "session_anomaly": 0.95
}

for name, payload in [
    ("NORMAL ACCESS", normal),
    ("SUSPICIOUS ACCESS", suspicious)
]:
    result = predict_risk(payload)

    print("\n" + "=" * 55)
    print(name)
    print("=" * 55)
    print("Model:", result["model"])
    print("Risk Score:", result["risk_score"])
    print("Prediction:", result["predicted_class"])
    print("Class Probability:", result["class_probability"])
    print("\nTop 5 influencing features:")

    print(json.dumps(
        result["feature_explanations"][:5],
        indent=2
    ))
