import pytest

from run import app

from engine.audit_engine import (
    record_decision,
    get_decision,
    verify_chain,
    database
)

from engine.orchestrator import make_decision

from engine.feedback_engine import (
    submit_feedback,
    get_feedback,
    get_feedback_statistics,
    get_reliability,
    feedback_records
)

from engine.adaptive_engine import apply_adaptive_confidence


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

MALICIOUS = dict(
    NORMAL,
    identity_verified=0,
    mfa_enabled=0,
    device_trusted=0,
    network_risk=0.98,
    behavior_anomaly=0.95,
    failed_logins=15,
    resource_sensitivity=3
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def save(payload=None):
    result = make_decision(
        NORMAL if payload is None else payload
    )

    result["audit"] = record_decision(result)

    return result


def test_empty_feedback():
    assert get_feedback_statistics()["total_feedback"] == 0


def test_initial_reliability():
    assert get_reliability()["estimated_reliability"] == 0.8


def test_correct_prediction():
    decision = save()

    feedback = submit_feedback(
        decision["decision_id"],
        "LEGITIMATE"
    )

    assert feedback["prediction_correct"]


def test_false_negative():
    decision = save()

    feedback = submit_feedback(
        decision["decision_id"],
        "MALICIOUS"
    )

    assert feedback["error_attribution"]["error_type"] == (
        "FALSE_NEGATIVE"
    )


def test_false_positive():
    decision = save(MALICIOUS)

    feedback = submit_feedback(
        decision["decision_id"],
        "LEGITIMATE"
    )

    assert feedback["error_attribution"]["error_type"] == (
        "FALSE_POSITIVE"
    )


def test_duplicate_feedback():
    decision = save()
    identifier = decision["decision_id"]

    submit_feedback(identifier, "LEGITIMATE")

    with pytest.raises(ValueError):
        submit_feedback(identifier, "MALICIOUS")


def test_unknown_decision():
    with pytest.raises(LookupError):
        submit_feedback("unknown", "LEGITIMATE")


def test_invalid_outcome():
    decision = save()

    with pytest.raises(ValueError):
        submit_feedback(
            decision["decision_id"],
            "INVALID"
        )


def test_feedback_persistence():
    decision = save()

    feedback = submit_feedback(
        decision["decision_id"],
        "LEGITIMATE",
        "Simulated analyst review"
    )

    assert get_feedback(
        decision["decision_id"]
    ) == feedback


def test_reliability_increases():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "LEGITIMATE"
    )

    assert get_reliability()["estimated_reliability"] > 0.8


def test_reliability_decreases():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "MALICIOUS"
    )

    assert get_reliability()["estimated_reliability"] < 0.8


def test_class_specific_reliability():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "MALICIOUS"
    )

    assert get_reliability(
        "LEGITIMATE"
    )["feedback_count"] == 1

    assert get_reliability(
        "MALICIOUS"
    )["feedback_count"] == 0


def test_no_feedback_no_penalty():
    decision = make_decision(NORMAL)
    original = decision["decision_confidence"]

    result = apply_adaptive_confidence(decision)

    assert result["decision_confidence"] == original


def test_adaptive_confidence_penalty():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "MALICIOUS"
    )

    result = apply_adaptive_confidence(
        make_decision(NORMAL)
    )

    adaptive = result["adaptive_learning"]

    assert adaptive["adjusted_confidence"] < (
        adaptive["base_confidence"]
    )


def test_adaptive_review_escalation():
    for _ in range(5):
        decision = save()

        submit_feedback(
            decision["decision_id"],
            "MALICIOUS"
        )

    result = apply_adaptive_confidence(
        make_decision(NORMAL)
    )

    assert result["decision"] == "REVIEW"


def test_audit_record_unchanged():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "LEGITIMATE"
    )

    assert get_decision(
        decision["decision_id"]
    ) == decision

    assert verify_chain()["valid"]


def test_feedback_tamper_detection():
    decision = save()

    submit_feedback(
        decision["decision_id"],
        "LEGITIMATE"
    )

    with database() as connection:
        connection.execute("""
            UPDATE outcome_feedback
            SET payload = '{}'
        """)

    with pytest.raises(RuntimeError):
        feedback_records()


def test_feedback_statistics():
    first = save()
    second = save()

    submit_feedback(
        first["decision_id"],
        "LEGITIMATE"
    )

    submit_feedback(
        second["decision_id"],
        "MALICIOUS"
    )

    stats = get_feedback_statistics()

    assert stats["total_feedback"] == 2
    assert stats["observed_accuracy"] == 0.5
    assert stats["false_negatives"] == 1
    assert stats["unsafe_approvals"] == 1


def test_feedback_api(client):
    decision = client.post(
        "/api/decision",
        json=NORMAL
    ).json

    identifier = decision["decision_id"]

    response = client.post(
        "/api/feedback/" + identifier,
        json={"actual_outcome": "LEGITIMATE"}
    )

    assert response.status_code == 201

    duplicate = client.post(
        "/api/feedback/" + identifier,
        json={"actual_outcome": "MALICIOUS"}
    )

    assert duplicate.status_code == 409


def test_adaptive_api_integration(client):
    response = client.post(
        "/api/decision",
        json=NORMAL
    )

    assert response.status_code == 200
    assert "adaptive_learning" in response.json

    assert client.get(
        "/api/feedback/statistics"
    ).status_code == 200

    assert client.get(
        "/api/feedback/reliability"
    ).status_code == 200
