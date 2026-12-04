import pytest

from run import app
from engine.evidence_engine import collect_evidence
from engine.conflict_detector import detect_conflicts
from engine.policy_engine import evaluate_policies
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


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_evidence_collection():
    result = collect_evidence(NORMAL)
    assert len(result["evidence"]) == 11


def test_evidence_provenance():
    result = collect_evidence(NORMAL)
    assert all(
        e["source"] and e["recorded_at"]
        for e in result["evidence"]
    )


def test_complete_evidence():
    result = collect_evidence(NORMAL)
    assert result["completeness"] == 1


def test_missing_evidence():
    payload = NORMAL.copy()
    del payload["network_risk"]
    result = collect_evidence(payload)
    assert "network_risk" in result["missing_features"]


def test_imputed_evidence():
    payload = dict(NORMAL, network_risk=None)
    result = collect_evidence(payload)
    item = next(
        e for e in result["evidence"]
        if e["feature"] == "network_risk"
    )
    assert item["status"] == "IMPUTED"
    assert item["observed_value"] is None
    assert item["reliability"] == 0


def test_invalid_evidence():
    with pytest.raises(ValueError):
        collect_evidence(dict(NORMAL, network_risk=9))


def test_normal_no_conflicts():
    assert detect_conflicts(NORMAL) == []


def test_behavior_conflict():
    payload = dict(NORMAL, behavior_anomaly=0.90)
    conflicts = detect_conflicts(payload)
    assert any(
        c["code"] == "IDENTITY_BEHAVIOR_CONFLICT"
        for c in conflicts
    )


def test_session_conflict():
    payload = dict(NORMAL, session_anomaly=0.90)
    assert len(detect_conflicts(payload)) > 0


def test_direct_source_conflict():
    reports = [
        {
            "feature": "device_trusted",
            "source": "Endpoint A",
            "value": 1
        },
        {
            "feature": "device_trusted",
            "source": "Endpoint B",
            "value": 0
        }
    ]

    conflicts = detect_conflicts(NORMAL, reports)

    assert any(
        c["type"] == "DIRECT_CONTRADICTION"
        for c in conflicts
    )


def test_normal_policy_compliance():
    assert evaluate_policies(NORMAL)["policy_compliant"]


def test_identity_policy():
    result = evaluate_policies(
        dict(NORMAL, identity_verified=0)
    )
    assert result["violation_count"] >= 1


def test_sensitive_resource_policy():
    payload = dict(
        NORMAL,
        resource_sensitivity=3,
        mfa_enabled=0
    )

    result = evaluate_policies(payload)

    assert any(
        p["policy_id"] == "POL-002"
        for p in result["violations"]
    )


def test_normal_approval():
    assert make_decision(NORMAL)["decision"] == "APPROVE"


def test_policy_denial():
    payload = dict(NORMAL, identity_verified=0)
    result = make_decision(payload)
    assert result["decision"] == "DENY"
    assert result["policy_override"]


def test_missing_data_review():
    payload = dict(NORMAL, network_risk=None)
    assert make_decision(payload)["decision"] == "REVIEW"


def test_conflicting_data_review():
    payload = dict(NORMAL, behavior_anomaly=0.95)
    assert make_decision(payload)["decision"] == "REVIEW"


def test_confidence_penalty():
    normal = make_decision(NORMAL)
    missing = make_decision(
        dict(NORMAL, network_risk=None)
    )

    assert (
        missing["decision_confidence"]
        < normal["decision_confidence"]
    )


def test_decision_api(client):
    response = client.post(
        "/api/decision",
        json=NORMAL
    )

    assert response.status_code == 200
    assert response.json["decision"] == "APPROVE"
    assert "trace" in response.json


def test_decision_api_invalid(client):
    response = client.post(
        "/api/decision",
        json=dict(NORMAL, failed_logins=-5)
    )

    assert response.status_code == 400
