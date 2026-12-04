import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from run import app

from engine.audit_engine import (
    initialize_database,
    record_decision,
    get_decision,
    list_decisions,
    verify_chain,
    get_statistics,
    calculate_hash,
    database,
    GENESIS_HASH
)

from engine.orchestrator import make_decision
from engine.evidence_graph import build_evidence_graph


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


def save(payload=None):
    result = make_decision(
        NORMAL if payload is None else payload
    )

    result["evidence_graph"] = build_evidence_graph(result)
    result["audit"] = record_decision(result)

    return result


def test_database_initialization():
    initialize_database()
    assert verify_chain()["valid"]


def test_empty_chain():
    result = verify_chain()
    assert result["total_records"] == 0
    assert result["head_hash"] == GENESIS_HASH


def test_record_creation():
    result = save()
    assert result["audit"]["sequence"] == 1


def test_hash_length():
    result = save()
    assert len(result["audit"]["record_hash"]) == 64


def test_record_retrieval():
    result = save()
    stored = get_decision(result["decision_id"])
    assert stored == result


def test_unknown_decision():
    assert get_decision("nonexistent") is None


def test_chain_linkage():
    first = save()
    second = save()

    assert (
        second["audit"]["previous_hash"]
        == first["audit"]["record_hash"]
    )


def test_valid_chain():
    save()
    save()
    result = verify_chain()
    assert result["valid"]
    assert result["checked_records"] == 2


def test_history_order():
    first = save()
    second = save()

    records = list_decisions()

    assert records[0]["decision_id"] == second["decision_id"]
    assert records[1]["decision_id"] == first["decision_id"]


def test_history_limit():
    save()
    save()
    assert len(list_decisions(1)) == 1


def test_payload_tampering():
    result = save()

    with database() as connection:
        row = connection.execute(
            "SELECT payload FROM audit_records WHERE sequence=1"
        ).fetchone()

        payload = json.loads(row["payload"])
        payload["decision"] = "DENY"

        connection.execute(
            "UPDATE audit_records SET payload=? WHERE sequence=1",
            (json.dumps(payload),)
        )

    verification = verify_chain()

    assert not verification["valid"]
    assert verification["broken_at"] == 1


def test_hash_tampering():
    save()

    with database() as connection:
        connection.execute(
            "UPDATE audit_records SET record_hash=? WHERE sequence=1",
            ("x" * 64,)
        )

    assert not verify_chain()["valid"]


def test_middle_record_deletion():
    save()
    save()
    save()

    with database() as connection:
        connection.execute(
            "DELETE FROM audit_records WHERE sequence=2"
        )

    assert not verify_chain()["valid"]


def test_checkpoint_validation():
    save()
    checkpoint = verify_chain()["checkpoint"]
    save()

    assert verify_chain(checkpoint)["valid"]


def test_tail_deletion_checkpoint():
    save()
    save()
    checkpoint = verify_chain()["checkpoint"]

    with database() as connection:
        connection.execute(
            "DELETE FROM audit_records WHERE sequence=2"
        )

    assert verify_chain()["valid"]
    assert not verify_chain(checkpoint)["valid"]


def test_concurrent_append():
    results = [
        make_decision(NORMAL)
        for _ in range(8)
    ]

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(record_decision, results))

    result = verify_chain()

    assert result["valid"]
    assert result["total_records"] == 8


def test_graph_structure():
    graph = build_evidence_graph(
        make_decision(NORMAL)
    )

    assert graph["node_count"] > 11
    assert graph["edge_count"] > 0

    ids = {
        node["id"] for node in graph["nodes"]
    }

    assert len(ids) == graph["node_count"]

    assert all(
        edge["source"] in ids
        and edge["target"] in ids
        for edge in graph["edges"]
    )


def test_graph_conflict():
    result = make_decision(
        dict(NORMAL, behavior_anomaly=0.95)
    )

    graph = build_evidence_graph(result)

    assert any(
        node["type"] == "conflict"
        for node in graph["nodes"]
    )


def test_graph_policy_override():
    result = make_decision(
        dict(NORMAL, identity_verified=0)
    )

    graph = build_evidence_graph(result)

    assert any(
        edge["relationship"] == "OVERRIDES"
        for edge in graph["edges"]
    )


def test_audit_statistics():
    save()
    save(dict(NORMAL, identity_verified=0))
    save(dict(NORMAL, network_risk=None))

    result = get_statistics()

    assert result["total_decisions"] == 3

    assert result["decision_counts"] == {
        "APPROVE": 1,
        "DENY": 1,
        "REVIEW": 1
    }


def test_decision_api_persistence(client):
    response = client.post(
        "/api/decision",
        json=NORMAL
    )

    assert response.status_code == 200

    result = response.json

    assert "audit" in result
    assert "evidence_graph" in result

    assert get_decision(
        result["decision_id"]
    ) is not None


def test_history_api(client):
    save()

    response = client.get("/api/audit/history")

    assert response.status_code == 200
    assert len(response.json["records"]) == 1


def test_verify_api(client):
    save()

    response = client.get("/api/audit/verify")

    assert response.status_code == 200
    assert response.json["valid"]


def test_graph_api(client):
    result = save()

    response = client.get(
        "/api/audit/"
        + result["decision_id"]
        + "/graph"
    )

    assert response.status_code == 200
    assert response.json["node_count"] > 0


def test_export_api(client):
    result = save()

    response = client.get(
        "/api/audit/"
        + result["decision_id"]
        + "/export"
    )

    assert response.status_code == 200

    assert "attachment" in response.headers[
        "Content-Disposition"
    ]

    exported = json.loads(response.data)

    assert exported["decision_id"] == result["decision_id"]
    assert exported["audit"] == result["audit"]
