import pytest

from run import app
from engine.decision_engine import predict_risk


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

SUSPICIOUS = {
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


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_homepage(client):
    assert client.get("/").status_code == 200


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json["status"] == "online"


def test_normal_prediction():
    result = predict_risk(NORMAL)
    assert 0 <= result["risk_score"] <= 100


def test_suspicious_prediction():
    result = predict_risk(SUSPICIOUS)
    assert result["risk_score"] > 50


def test_risk_ordering():
    assert (
        predict_risk(SUSPICIOUS)["risk_score"]
        > predict_risk(NORMAL)["risk_score"]
    )


def test_prediction_api(client):
    response = client.post("/api/predict", json=NORMAL)
    assert response.status_code == 200
    assert "risk_score" in response.json


def test_missing_feature(client):
    payload = NORMAL.copy()
    del payload["network_risk"]

    response = client.post("/api/predict", json=payload)
    assert response.status_code == 400


def test_invalid_range(client):
    payload = NORMAL.copy()
    payload["network_risk"] = 5

    response = client.post("/api/predict", json=payload)
    assert response.status_code == 400


def test_invalid_type(client):
    payload = NORMAL.copy()
    payload["failed_logins"] = "abc"

    response = client.post("/api/predict", json=payload)
    assert response.status_code == 400


def test_invalid_binary_feature(client):
    payload = NORMAL.copy()
    payload["device_trusted"] = 0.5

    response = client.post("/api/predict", json=payload)
    assert response.status_code == 400


def test_explanations():
    result = predict_risk(NORMAL)
    assert len(result["feature_explanations"]) == 11


def test_probability_bounds():
    result = predict_risk(NORMAL)
    assert 0 <= result["malicious_probability"] <= 1
    assert 0.5 <= result["class_probability"] <= 1


def test_model_metrics(client):
    response = client.get("/api/model/metrics")

    assert response.status_code == 200
    assert response.json["dataset_records"] == 20000
    assert response.json["test_records"] == 4000
    assert "brier_score" in response.json["test_metrics"]


def test_repeatability():
    assert predict_risk(NORMAL) == predict_risk(NORMAL)


def test_json_required(client):
    response = client.post("/api/predict", data="invalid")
    assert response.status_code == 415
