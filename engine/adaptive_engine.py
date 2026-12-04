from engine.feedback_engine import get_reliability


def apply_adaptive_confidence(result):
    predicted_class = result["prediction"]["predicted_class"]

    reliability = get_reliability(predicted_class)

    base_confidence = result["decision_confidence"]

    historical = reliability["estimated_reliability"]

    prior_mean = (
        reliability["prior_alpha"]
        / (
            reliability["prior_alpha"]
            + reliability["prior_beta"]
        )
    )

    if reliability["feedback_count"] == 0:
        factor = 1.0
    else:
        factor = min(
            1.0,
            historical / prior_mean
        )

    adjusted = min(
        1.0,
        max(0.0, base_confidence * factor)
    )

    original_decision = result["decision"]

    result["adaptive_learning"] = {
        "enabled": True,
        "base_confidence": base_confidence,
        "historical_reliability": historical,
        "feedback_count": reliability["feedback_count"],
        "adjustment_factor": round(factor, 6),
        "adjusted_confidence": round(adjusted, 6),
        "original_decision": original_decision,
        "method": "BAYESIAN_RELIABILITY_PENALTY",
        "model_retrained": False
    }

    result["decision_confidence"] = round(adjusted, 6)
    result["uncertainty_index"] = round(1 - adjusted, 6)

    result["confidence_type"] = (
        "HEURISTIC_WITH_ADAPTIVE_RELIABILITY"
    )

    if (
        original_decision == "APPROVE"
        and adjusted < 0.65
    ):
        result["decision"] = "REVIEW"
        result["requires_human_review"] = True

        result["decision_reasons"].append(
            "Historical reliability requires human review."
        )

    result["trace"].append(
        "Historical outcome reliability evaluated"
    )

    result["trace"].append(
        "Adaptive final decision: " + result["decision"]
    )

    return result
