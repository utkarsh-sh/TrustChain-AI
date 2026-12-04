import pytest

from run import app
from engine.audit_engine import database


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


@pytest.mark.parametrize("header,value", [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer")
])
def test_security_headers(client, header, value):
    response = client.get("/")
    assert response.headers[header] == value


def test_content_security_policy(client):
    response = client.get("/")
    assert "script-src 'self'" in (
        response.headers["Content-Security-Policy"]
    )


def test_permissions_policy(client):
    response = client.get("/")
    assert "camera=()" in response.headers[
        "Permissions-Policy"
    ]


def test_api_no_cache(client):
    response = client.get("/api/health")
    assert response.headers["Cache-Control"] == "no-store"


def test_large_request(client):
    response = client.post(
        "/api/decision",
        json={"data": "a" * 70000}
    )
    assert response.status_code == 413


def test_invalid_json(client):
    response = client.post(
        "/api/decision",
        data="{invalid",
        content_type="application/json"
    )
    assert response.status_code == 400


def test_unknown_route(client):
    response = client.get("/nonexistent")
    assert response.status_code == 404


def test_wrong_method(client):
    response = client.get("/api/decision")
    assert response.status_code == 405


def test_decision_requires_json(client):
    response = client.post(
        "/api/decision",
        data="invalid"
    )
    assert response.status_code == 415


def test_decision_requires_object(client):
    response = client.post(
        "/api/decision",
        json=[1, 2, 3]
    )
    assert response.status_code == 400


def test_invalid_history_limit(client):
    response = client.get(
        "/api/audit/history?limit=abc"
    )
    assert response.status_code == 400


@pytest.mark.parametrize("suffix", [
    "",
    "/graph",
    "/export"
])
def test_unknown_audit_record(client, suffix):
    response = client.get(
        "/api/audit/nonexistent" + suffix
    )
    assert response.status_code == 404


def test_invalid_checkpoint(client):
    response = client.post(
        "/api/audit/verify",
        json={"sequence": "bad"}
    )
    assert response.status_code == 400


def test_checkpoint_requires_object(client):
    response = client.post(
        "/api/audit/verify",
        json=[1, 2]
    )
    assert response.status_code == 400


def test_unknown_feedback(client):
    response = client.get(
        "/api/feedback/nonexistent"
    )
    assert response.status_code == 404


def test_feedback_unknown_decision(client):
    response = client.post(
        "/api/feedback/nonexistent",
        json={"actual_outcome": "LEGITIMATE"}
    )
    assert response.status_code == 404


def test_feedback_requires_object(client):
    response = client.post(
        "/api/feedback/nonexistent",
        json=[1]
    )
    assert response.status_code == 400


def test_feedback_invalid_outcome(client):
    response = client.post(
        "/api/feedback/nonexistent",
        json={"actual_outcome": "INVALID"}
    )
    assert response.status_code == 400


def test_empty_feedback_history(client):
    response = client.get(
        "/api/feedback/history"
    )
    assert response.status_code == 200
    assert response.json["records"] == []


def test_audit_statistics_api(client):
    response = client.get(
        "/api/audit/statistics"
    )
    assert response.status_code == 200
    assert response.json["total_decisions"] == 0


def test_checkpoint_roundtrip(client):
    response = client.get("/api/audit/verify")
    checkpoint = response.json["checkpoint"]

    verified = client.post(
        "/api/audit/verify",
        json=checkpoint
    )

    assert verified.status_code == 200
    assert verified.json["valid"]
    assert verified.json["external_checkpoint_checked"] is True
