from datetime import datetime, timezone
from uuid import uuid4

from engine.decision_engine import predict_risk
from engine.evidence_engine import collect_evidence
from engine.conflict_detector import detect_conflicts
from engine.policy_engine import evaluate_policies


APPROVAL_THRESHOLD = 0.20
DENIAL_THRESHOLD = 0.75


def make_decision(payload, source_reports=None):
    evidence = collect_evidence(payload)

    observed = {
        item["feature"]: item["observed_value"]
        for item in evidence["evidence"]
        if item["status"] == "OBSERVED"
    }

    prediction = predict_risk(evidence["model_input"])

    conflicts = detect_conflicts(
        observed, source_reports
    )

    policies = evaluate_policies(observed)

    probability = prediction["malicious_probability"]

    conflict_factor = max(
        0.30, 1 - 0.15 * len(conflicts)
    )

    evidence_quality = evidence["source_reliability"]

    confidence = (
        prediction["class_probability"]
        * evidence_quality
        * conflict_factor
    )

    reasons = []

    if policies["violations"]:
        decision = "DENY"
        reasons.extend(
            item["description"]
            for item in policies["violations"]
        )

    elif evidence["missing_features"]:
        decision = "REVIEW"
        reasons.append("Required evidence is missing.")

    elif conflicts:
        decision = "REVIEW"
        reasons.append("Conflicting evidence detected.")

    elif policies["unresolved"]:
        decision = "REVIEW"
        reasons.append("Policy compliance is unresolved.")

    elif probability >= DENIAL_THRESHOLD:
        decision = "DENY"
        reasons.append("Predicted malicious risk is high.")

    elif probability >= APPROVAL_THRESHOLD:
        decision = "REVIEW"
        reasons.append(
            "Risk exceeds the automatic approval threshold."
        )

    elif confidence < 0.65:
        decision = "REVIEW"
        reasons.append("Insufficient evidence confidence.")

    else:
        decision = "APPROVE"
        reasons.append(
            "Low predicted risk and mandatory policies passed."
        )

    if evidence["missing_features"]:
        reasons.append(
            "Missing features: "
            + ", ".join(evidence["missing_features"])
        )

    return {
        "decision_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": decision,
        "requires_human_review": decision == "REVIEW",
        "risk_score": prediction["risk_score"],
        "decision_confidence": round(confidence, 6),
        "confidence_type": "HEURISTIC_EVIDENCE_ADJUSTED",
        "uncertainty_index": round(1 - confidence, 6),
        "prediction": prediction,
        "evidence": evidence["evidence"],
        "missing_features": evidence["missing_features"],
        "evidence_completeness": evidence["completeness"],
        "source_reliability": evidence_quality,
        "source_reports": source_reports or [],
        "conflicts": conflicts,
        "conflict_count": len(conflicts),
        "policies": policies,
        "policy_override": bool(policies["violations"]),
        "decision_reasons": reasons,
        "decision_thresholds": {
            "approve_below": APPROVAL_THRESHOLD,
            "deny_at_or_above": DENIAL_THRESHOLD
        },
        "trace": [
            "Evidence collected and validated",
            "Missing features identified",
            "ML risk probability calculated",
            "Conflicting evidence evaluated",
            "Mandatory policies checked",
            "Evidence confidence calculated",
            f"Final decision: {decision}"
        ],
        "environment": "SIMULATION"
    }
