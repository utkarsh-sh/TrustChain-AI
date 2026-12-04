import hashlib
import json
import sqlite3

from pathlib import Path
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "instance" / "trustchain.db"

GENESIS_HASH = "0" * 64


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )


def calculate_hash(previous_hash, payload):
    content = previous_hash + ":" + payload

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


@contextmanager
def database():
    DB_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )

    connection = sqlite3.connect(
        str(DB_PATH),
        timeout=15
    )

    connection.row_factory = sqlite3.Row

    try:
        connection.execute(
            "PRAGMA busy_timeout = 15000"
        )
        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        yield connection

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_database():
    with database() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_records (
                sequence INTEGER PRIMARY KEY,
                decision_id TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            )
        """)


def record_decision(result):
    initialize_database()

    payload = canonical_json(result)

    with database() as connection:

        connection.execute("BEGIN IMMEDIATE")

        previous = connection.execute("""
            SELECT sequence, record_hash
            FROM audit_records
            ORDER BY sequence DESC
            LIMIT 1
        """).fetchone()

        sequence = (
            previous["sequence"] + 1
            if previous else 1
        )

        previous_hash = (
            previous["record_hash"]
            if previous else GENESIS_HASH
        )

        record_hash = calculate_hash(
            previous_hash,
            payload
        )

        connection.execute("""
            INSERT INTO audit_records (
                sequence,
                decision_id,
                payload,
                previous_hash,
                record_hash
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            sequence,
            result["decision_id"],
            payload,
            previous_hash,
            record_hash
        ))

    return {
        "sequence": sequence,
        "previous_hash": previous_hash,
        "record_hash": record_hash,
        "algorithm": "SHA-256"
    }


def deserialize_record(row):
    result = json.loads(row["payload"])

    result["audit"] = {
        "sequence": row["sequence"],
        "previous_hash": row["previous_hash"],
        "record_hash": row["record_hash"],
        "algorithm": "SHA-256"
    }

    return result


def get_decision(decision_id):
    initialize_database()

    with database() as connection:
        row = connection.execute("""
            SELECT *
            FROM audit_records
            WHERE decision_id = ?
        """, (decision_id,)).fetchone()

    if row is None:
        return None

    return deserialize_record(row)


def list_decisions(limit=50):
    initialize_database()

    limit = max(1, min(int(limit), 200))

    with database() as connection:
        rows = connection.execute("""
            SELECT *
            FROM audit_records
            ORDER BY sequence DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [
        deserialize_record(row)
        for row in rows
    ]


def all_records():
    initialize_database()

    with database() as connection:
        return connection.execute("""
            SELECT *
            FROM audit_records
            ORDER BY sequence ASC
        """).fetchall()


def verify_chain(checkpoint=None):
    rows = all_records()

    previous_hash = GENESIS_HASH

    def failure(sequence, reason):
        return {
            "valid": False,
            "total_records": len(rows),
            "broken_at": sequence,
            "reason": reason
        }

    for expected, row in enumerate(rows, 1):

        sequence = row["sequence"]

        if sequence != expected:
            return failure(
                sequence,
                "Sequence gap detected."
            )

        if row["previous_hash"] != previous_hash:
            return failure(
                sequence,
                "Previous hash mismatch."
            )

        expected_hash = calculate_hash(
            previous_hash,
            row["payload"]
        )

        if row["record_hash"] != expected_hash:
            return failure(
                sequence,
                "Record hash mismatch."
            )

        try:
            payload = json.loads(row["payload"])
        except (ValueError, TypeError):
            return failure(
                sequence,
                "Invalid JSON payload."
            )

        if not isinstance(payload, dict):
            return failure(
                sequence,
                "Invalid payload structure."
            )

        if payload.get("decision_id") != row["decision_id"]:
            return failure(
                sequence,
                "Decision identifier mismatch."
            )

        previous_hash = row["record_hash"]

    if checkpoint is not None:
        sequence = checkpoint.get("sequence")
        expected_hash = checkpoint.get("record_hash")

        if not isinstance(sequence, int):
            raise ValueError("Invalid checkpoint sequence.")

        if sequence < 0 or sequence > len(rows):
            return failure(
                sequence,
                "Checkpoint record missing."
            )

        actual_hash = (
            GENESIS_HASH if sequence == 0
            else rows[sequence - 1]["record_hash"]
        )

        if actual_hash != expected_hash:
            return failure(
                sequence,
                "External checkpoint mismatch."
            )

    return {
        "valid": True,
        "total_records": len(rows),
        "checked_records": len(rows),
        "head_hash": previous_hash,
        "checkpoint": {
            "sequence": len(rows),
            "record_hash": previous_hash
        },
        "external_checkpoint_checked": (
            checkpoint is not None
        ),
        "broken_at": None
    }


def get_statistics():
    rows = all_records()

    counts = {
        "APPROVE": 0,
        "DENY": 0,
        "REVIEW": 0
    }

    conflicts = 0
    overrides = 0
    missing = 0
    risk_total = 0.0
    confidence_total = 0.0

    for row in rows:
        result = json.loads(row["payload"])

        decision = result["decision"]

        counts[decision] = (
            counts.get(decision, 0) + 1
        )

        conflicts += int(
            result.get("conflict_count", 0) > 0
        )

        overrides += int(
            result.get("policy_override", False)
        )

        missing += int(
            bool(result.get("missing_features"))
        )

        risk_total += result["risk_score"]

        confidence_total += (
            result["decision_confidence"]
        )

    total = len(rows)

    return {
        "total_decisions": total,
        "decision_counts": counts,
        "decisions_with_conflicts": conflicts,
        "policy_overrides": overrides,
        "decisions_with_missing_evidence": missing,
        "average_risk": round(
            risk_total / total, 2
        ) if total else 0,
        "average_confidence": round(
            confidence_total / total, 6
        ) if total else 0,
        "integrity": verify_chain()
    }
