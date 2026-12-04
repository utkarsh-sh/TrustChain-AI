from engine.orchestrator import make_decision

NORMAL = {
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

SCENARIOS = [
    (
        "NORMAL ACCESS",
        NORMAL,
        None
    ),
    (
        "MISSING TELEMETRY",
        dict(NORMAL, network_risk=None),
        None
    ),
    (
        "CONFLICTING BEHAVIOR",
        dict(NORMAL, behavior_anomaly=0.95),
        None
    ),
    (
        "IDENTITY POLICY VIOLATION",
        dict(NORMAL, identity_verified=0),
        None
    ),
    (
        "CONFIDENTIAL RESOURCE WITHOUT MFA",
        dict(NORMAL, resource_sensitivity=3, mfa_enabled=0),
        None
    ),
    (
        "DIRECT SOURCE CONTRADICTION",
        NORMAL,
        [
            {
                "feature": "device_trusted",
                "source": "Endpoint Security A",
                "value": 1
            },
            {
                "feature": "device_trusted",
                "source": "Endpoint Security B",
                "value": 0
            }
        ]
    ),
    (
        "HIGH-RISK ACCESS",
        dict(
            NORMAL,
            identity_verified=0,
            mfa_enabled=0,
            device_trusted=0,
            network_risk=0.98,
            behavior_anomaly=0.95,
            failed_logins=15,
            resource_sensitivity=3
        ),
        None
    )
]

for name, payload, reports in SCENARIOS:
    result = make_decision(payload, reports)

    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    print("Decision:", result["decision"])
    print("ML Risk:", result["risk_score"], "%")
    print(
        "Evidence-adjusted confidence:",
        round(result["decision_confidence"] * 100, 2),
        "%"
    )
    print(
        "Evidence completeness:",
        round(result["evidence_completeness"] * 100, 2),
        "%"
    )
    print("Conflicts:", result["conflict_count"])
    print(
        "Policy violations:",
        result["policies"]["violation_count"]
    )

    for reason in result["decision_reasons"]:
        print("Reason:", reason)

    for conflict in result["conflicts"]:
        print("Conflict:", conflict["message"])

print("\nDEMONSTRATION COMPLETED")
