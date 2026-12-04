import pytest

from run import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_dashboard_home(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"TrustChain AI" in response.data


@pytest.mark.parametrize("section", [
    "overview",
    "lab",
    "audit",
    "learning",
    "models",
    "integrity"
])
def test_dashboard_sections(client, section):
    response = client.get("/")
    assert f'id="{section}"'.encode() in response.data


def test_dashboard_css(client):
    response = client.get("/static/css/dashboard.css")
    assert response.status_code == 200
    assert b".metric-grid" in response.data


def test_dashboard_javascript(client):
    response = client.get("/static/js/dashboard.js")
    assert response.status_code == 200
    assert b"/api/decision" in response.data


def test_dashboard_favicon(client):
    response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"


def test_dashboard_decision_form(client):
    response = client.get("/")
    assert b'id="decision-form"' in response.data


def test_dashboard_feedback_form(client):
    response = client.get("/")
    assert b'id="feedback-form"' in response.data


def test_dashboard_graph_integration(client):
    response = client.get("/static/js/dashboard.js")
    assert b"renderGraph" in response.data


def test_dashboard_checkpoint_controls(client):
    response = client.get("/")
    assert b'id="checkpoint-file"' in response.data
    assert b'id="verify-checkpoint"' in response.data


def test_dashboard_health_preserved(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json["status"] == "online"
