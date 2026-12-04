import json
import tempfile

from pathlib import Path

from engine import audit_engine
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


def save_decision(payload, reports=None):
    result = make_decision(payload, reports)

    graph = build_evidence_graph(result)
    result["evidence_graph"] = graph

    result["audit"] = audit_engine.record_decision(
        result
    )

    return result


def main():
    print("=" * 65)
    print("TRUSTCHAIN AI - PERSISTENT AUDIT DEMONSTRATION")
    print("=" * 65)

    scenarios = [
        ("NORMAL ACCESS", NORMAL, None),

        (
            "MISSING EVIDENCE",
            dict(NORMAL, network_risk=None),
            None
        ),

        (
            "BEHAVIOR CONFLICT",
            dict(NORMAL, behavior_anomaly=0.95),
            None
        ),

        (
            "POLICY VIOLATION",
            dict(NORMAL, identity_verified=0),
            None
        ),

        (
            "SOURCE CONTRADICTION",
            NORMAL,
            [
                {
                    "source": "Endpoint A",
                    "feature": "device_trusted",
                    "value": 1
                },
                {
                    "source": "Endpoint B",
                    "feature": "device_trusted",
                    "value": 0
                }
            ]
        )
    ]

    for name, payload, reports in scenarios:
        result = save_decision(payload, reports)

        print("\n" + name)
        print("Decision:", result["decision"])
        print("Risk:", result["risk_score"])
        print("Audit sequence:", result["audit"]["sequence"])
        print("Record hash:", result["audit"]["record_hash"])

        print(
            "Graph nodes:",
            result["evidence_graph"]["node_count"]
        )

        print(
            "Graph edges:",
            result["evidence_graph"]["edge_count"]
        )

    print("\n" + "=" * 65)
    print("PERSISTENT DATABASE STATISTICS")
    print("=" * 65)

    print(json.dumps(
        audit_engine.get_statistics(),
        indent=2
    ))

    checkpoint = audit_engine.verify_chain()["checkpoint"]

    checkpoint_path = Path("docs") / "audit_checkpoint.json"

    checkpoint_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    checkpoint_path.write_text(
        json.dumps(checkpoint, indent=2),
        encoding="utf-8"
    )

    print("\nCheckpoint saved:", checkpoint_path)

    original_db = audit_engine.DB_PATH

    print("\n" + "=" * 65)
    print("ISOLATED TAMPER DETECTION EXPERIMENT")
    print("=" * 65)

    with tempfile.TemporaryDirectory() as folder:

        try:
            audit_engine.DB_PATH = (
                Path(folder) / "tamper_test.db"
            )

            save_decision(NORMAL)

            print(
                "Before tampering:",
                audit_engine.verify_chain()["valid"]
            )

            with audit_engine.database() as connection:

                row = connection.execute(
                    "SELECT payload FROM audit_records WHERE sequence=1"
                ).fetchone()

                payload = json.loads(row["payload"])
                payload["decision"] = "DENY"

                connection.execute(
                    "UPDATE audit_records SET payload=? WHERE sequence=1",
                    (json.dumps(payload),)
                )

            verification = audit_engine.verify_chain()

            print(
                "After tampering:",
                verification["valid"]
            )

            print(
                "Detection reason:",
                verification.get("reason")
            )

            assert not verification["valid"]

        finally:
            audit_engine.DB_PATH = original_db

    print("\nPersistent database integrity:")

    print(json.dumps(
        audit_engine.verify_chain(),
        indent=2
    ))

    print("\nAUDIT DEMONSTRATION COMPLETED")


if __name__ == "__main__":
    main()
