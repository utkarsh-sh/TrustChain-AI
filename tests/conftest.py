import pytest

from engine import audit_engine


@pytest.fixture(autouse=True)
def isolate_audit_database(tmp_path, monkeypatch):
    monkeypatch.setattr(
        audit_engine,
        "DB_PATH",
        tmp_path / "test_audit.db"
    )
