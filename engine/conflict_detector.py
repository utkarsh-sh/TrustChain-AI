def detect_conflicts(payload, source_reports=None):
    conflicts = []

    def add(code, severity, message, features):
        conflicts.append({
            "code": code,
            "severity": severity,
            "message": message,
            "features": features,
            "type": "CONFLICTING_SIGNALS"
        })

    def high(feature, threshold):
        value = payload.get(feature)
        return value is not None and value >= threshold

    if (
        payload.get("identity_verified") == 1
        and high("behavior_anomaly", 0.75)
    ):
        add(
            "IDENTITY_BEHAVIOR_CONFLICT",
            "HIGH",
            "Verified identity but abnormal behavior.",
            ["identity_verified", "behavior_anomaly"]
        )

    if (
        payload.get("device_trusted") == 1
        and high("session_anomaly", 0.75)
    ):
        add(
            "DEVICE_SESSION_CONFLICT",
            "HIGH",
            "Trusted device with suspicious session activity.",
            ["device_trusted", "session_anomaly"]
        )

    if (
        payload.get("mfa_enabled") == 1
        and high("failed_logins", 8)
    ):
        add(
            "MFA_LOGIN_CONFLICT",
            "MEDIUM",
            "MFA enabled but repeated failed login attempts.",
            ["mfa_enabled", "failed_logins"]
        )

    if (
        payload.get("identity_verified") == 1
        and payload.get("location_change") == 1
        and high("network_risk", 0.70)
    ):
        add(
            "IDENTITY_LOCATION_CONFLICT",
            "HIGH",
            "Verified identity with risky location change.",
            [
                "identity_verified",
                "location_change",
                "network_risk"
            ]
        )

    if source_reports is not None:
        if not isinstance(source_reports, list):
            raise ValueError("source_reports must be a list.")

        from engine.decision_engine import (
            LIMITS, INTEGER_FEATURES
        )
        import math

        grouped = {}

        for report in source_reports:
            if not isinstance(report, dict):
                raise ValueError("Invalid source report.")

            feature = report.get("feature")
            source = report.get("source")
            value = report.get("value")

            if feature not in LIMITS:
                raise ValueError("Unknown report feature.")

            if not isinstance(source, str) or not source.strip():
                raise ValueError("Report source is required.")

            if not isinstance(value, (int, float)):
                raise ValueError("Invalid report value.")

            low, high_limit = LIMITS[feature]

            if not math.isfinite(value) or not low <= value <= high_limit:
                raise ValueError("Report value out of range.")

            if feature in INTEGER_FEATURES and value != int(value):
                raise ValueError("Integer report value required.")

            grouped.setdefault(feature, []).append({
                "source": source.strip(),
                "value": value
            })

        for feature, reports in grouped.items():
            primary = payload.get(feature)

            comparisons = list(reports)

            if primary is not None:
                comparisons.append({
                    "source": "Primary Input",
                    "value": primary
                })

            low, high_limit = LIMITS[feature]

            tolerance = (
                0 if feature in INTEGER_FEATURES
                else (high_limit - low) * 0.20
            )

            inconsistent = any(
                a["source"] != b["source"]
                and abs(a["value"] - b["value"]) > tolerance
                for i, a in enumerate(comparisons)
                for b in comparisons[i + 1:]
            )

            if inconsistent:
                conflicts.append({
                    "code": "SOURCE_DISAGREEMENT",
                    "severity": "HIGH",
                    "type": "DIRECT_CONTRADICTION",
                    "message": (
                        f"Sources disagree about {feature}."
                    ),
                    "features": [feature],
                    "reports": comparisons
                })

    return conflicts
