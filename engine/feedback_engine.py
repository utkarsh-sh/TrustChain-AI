import json
import hashlib

from datetime import datetime, timezone

from engine.audit_engine import (
    database,
    initialize_database,
    canonical_json,
    get_decision,
    verify_chain
)


PRIOR_ALPHA = 8
PRIOR_BETA = 2

VALID_OUTCOMES = {
    "LEGITIMATE",
    "MALICIOUS"
}


def initialize_feedback():
    initialize_database()

    with database() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS outcome_feedback (
                decision_id TEXT PRIMARY KEY,
                predicted_class TEXT NOT NULL,
                actual_outcome TEXT NOT NULL,
                correct INTEGER NOT NULL,
                payload TEXT NOT NULL,
                feedback_hash TEXT NOT NULL,
                FOREIGN KEY (decision_id)
                    REFERENCES audit_records(decision_id)
            )
        """)


def get_feedback(decision_id):
    initialize_feedback()

    with database() as connection:
        row = connection.execute("""
            SELECT *
            FROM outcome_feedback
            WHERE decision_id = ?
        """, (decision_id,)).fetchone()

    if row is None:
        return None

    payload = json.loads(row["payload"])
    payload["feedback_hash"] = row["feedback_hash"]

    return payload


def attribute_error(decision, actual):
    prediction = decision["prediction"]
    predicted = prediction["predicted_class"]

    if predicted == actual:
        return {
            "error_type": "NONE",
            "candidate_factors": [],
            "message": "Prediction matched the supplied outcome."
        }

    error_type = (
        "FALSE_NEGATIVE"
        if actual == "MALICIOUS"
        else "FALSE_POSITIVE"
    )

    factors = []

    if decision["missing_features"]:
        factors.append({
            "category": "MISSING_EVIDENCE",
            "features": decision["missing_features"]
        })

    if decision["conflicts"]:
        factors.append({
            "category": "CONFLICTING_EVIDENCE",
            "details": [
                c["message"]
                for c in decision["conflicts"]
            ]
        })

    probability = prediction["malicious_probability"]

    if 0.35 <= probability <= 0.65:
        factors.append({
            "category": "DECISION_BOUNDARY",
            "details": "Prediction near classification threshold."
        })

    explanations = prediction["feature_explanations"]

    misleading = [
        item for item in explanations
        if (
            item["risk_difference"] < 0
            if error_type == "FALSE_NEGATIVE"
            else item["risk_difference"] > 0
        )
    ]

    for item in misleading[:3]:
        factors.append({
            "category": "MODEL_SENSITIVITY",
            "feature": item["feature"],
            "risk_difference": item["risk_difference"]
        })

    factors.append({
        "category": "MODEL_LIMITATION",
        "details": "Model trained on synthetic security events."
    })

    return {
        "error_type": error_type,
        "candidate_factors": factors,
        "message": (
            "Potential contributing factors identified. "
            "These are not proven causal explanations."
        )
    }


def submit_feedback(
    decision_id,
    actual_outcome,
    notes=""
):
    initialize_feedback()

    if not isinstance(actual_outcome, str):
        raise ValueError("Outcome must be a string.")

    actual = actual_outcome.strip().upper()

    if actual not in VALID_OUTCOMES:
        raise ValueError(
            "Outcome must be LEGITIMATE or MALICIOUS."
        )

    if not isinstance(notes, str):
        raise ValueError("Notes must be a string.")

    if len(notes) > 1000:
        raise ValueError("Notes exceed 1000 characters.")

    if not verify_chain()["valid"]:
        raise RuntimeError("Audit chain integrity failed.")

    decision = get_decision(decision_id)

    if decision is None:
        raise LookupError("Decision not found.")

    predicted = decision["prediction"]["predicted_class"]

    correct = predicted == actual

    attribution = attribute_error(decision, actual)

    if decision["decision"] == "REVIEW":
        action_assessment = "ESCALATED"

    elif (
        decision["decision"] == "APPROVE"
        and actual == "MALICIOUS"
    ):
        action_assessment = "UNSAFE_APPROVAL"

    elif (
        decision["decision"] == "DENY"
        and actual == "LEGITIMATE"
    ):
        action_assessment = (
            "POLICY_DENIAL"
            if decision["policy_override"]
            else "LEGITIMATE_EVENT_DENIED"
        )

    else:
        action_assessment = "OUTCOME_ALIGNED"

    payload = {
        "decision_id": decision_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "predicted_class": predicted,
        "actual_outcome": actual,
        "prediction_correct": correct,
        "original_decision": decision["decision"],
        "original_confidence": decision["decision_confidence"],
        "action_assessment": action_assessment,
        "error_attribution": attribution,
        "notes": notes.strip(),
        "outcome_source": "SIMULATED_ANALYST_FEEDBACK",
        "decision_record_hash": decision["audit"]["record_hash"]
    }

    serialized = canonical_json(payload)

    feedback_hash = hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()

    with database() as connection:
        connection.execute("BEGIN IMMEDIATE")

        existing = connection.execute("""
            SELECT decision_id
            FROM outcome_feedback
            WHERE decision_id = ?
        """, (decision_id,)).fetchone()

        if existing:
            raise ValueError(
                "Feedback already exists for this decision."
            )

        connection.execute("""
            INSERT INTO outcome_feedback (
                decision_id,
                predicted_class,
                actual_outcome,
                correct,
                payload,
                feedback_hash
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            decision_id,
            predicted,
            actual,
            int(correct),
            serialized,
            feedback_hash
        ))

    payload["feedback_hash"] = feedback_hash

    return payload


def feedback_records():
    initialize_feedback()

    with database() as connection:
        rows = connection.execute("""
            SELECT *
            FROM outcome_feedback
            ORDER BY rowid ASC
        """).fetchall()

    records = []

    for row in rows:
        expected_hash = hashlib.sha256(
            row["payload"].encode("utf-8")
        ).hexdigest()

        if expected_hash != row["feedback_hash"]:
            raise RuntimeError(
                "Feedback integrity verification failed."
            )

        record = json.loads(row["payload"])

        if (
            record["decision_id"] != row["decision_id"]
            or record["predicted_class"] != row["predicted_class"]
            or record["actual_outcome"] != row["actual_outcome"]
            or int(record["prediction_correct"]) != row["correct"]
        ):
            raise RuntimeError(
                "Feedback metadata mismatch."
            )

        record["feedback_hash"] = row["feedback_hash"]

        records.append(record)

    return records


def get_reliability(predicted_class=None):
    records = feedback_records()

    if predicted_class is not None:
        records = [
            item for item in records
            if item["predicted_class"] == predicted_class
        ]

    correct = sum(
        item["prediction_correct"]
        for item in records
    )

    total = len(records)

    incorrect = total - correct

    reliability = (
        PRIOR_ALPHA + correct
    ) / (
        PRIOR_ALPHA + PRIOR_BETA + total
    )

    return {
        "predicted_class": predicted_class,
        "feedback_count": total,
        "correct_predictions": correct,
        "incorrect_predictions": incorrect,
        "estimated_reliability": round(reliability, 6),
        "prior_alpha": PRIOR_ALPHA,
        "prior_beta": PRIOR_BETA,
        "method": "BETA_BERNOULLI"
    }


def get_feedback_statistics():
    records = feedback_records()

    correct = sum(
        item["prediction_correct"]
        for item in records
    )

    total = len(records)

    false_negatives = sum(
        item["error_attribution"]["error_type"]
        == "FALSE_NEGATIVE"
        for item in records
    )

    false_positives = sum(
        item["error_attribution"]["error_type"]
        == "FALSE_POSITIVE"
        for item in records
    )

    unsafe_approvals = sum(
        item["action_assessment"] == "UNSAFE_APPROVAL"
        for item in records
    )

    return {
        "total_feedback": total,
        "correct_predictions": correct,
        "incorrect_predictions": total - correct,
        "observed_accuracy": (
            round(correct / total, 6)
            if total else None
        ),
        "false_negatives": false_negatives,
        "false_positives": false_positives,
        "unsafe_approvals": unsafe_approvals,
        "overall_reliability": get_reliability(),
        "class_reliability": {
            "LEGITIMATE": get_reliability("LEGITIMATE"),
            "MALICIOUS": get_reliability("MALICIOUS")
        },
        "feedback_environment": "SIMULATION"
    }
