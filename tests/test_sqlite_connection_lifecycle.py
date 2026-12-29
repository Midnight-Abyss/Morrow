"""Stores must release their database handle after every operation."""
import sqlite3

import pytest

from reverse_forge.investigation_session_store import InvestigationSessionStore
from reverse_forge.local_learning import LocalLearningStore


@pytest.fixture(params=[LocalLearningStore, InvestigationSessionStore])
def store(request, tmp_path):
    return request.param(tmp_path / "store.sqlite3")


def _assert_closed(conn):
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        conn.execute("SELECT 1")


def test_connection_commits_then_closes(store):
    with store._connect() as conn:
        conn.execute("CREATE TABLE probe (value INTEGER)")
        conn.execute("INSERT INTO probe VALUES (7)")
    _assert_closed(conn)
    with store._connect() as conn:
        assert conn.execute("SELECT value FROM probe").fetchone()[0] == 7


def test_connection_rolls_back_and_closes_on_error(store):
    with store._connect() as conn:
        conn.execute("CREATE TABLE probe (value INTEGER)")
    with pytest.raises(RuntimeError, match="boom"):
        with store._connect() as conn:
            conn.execute("INSERT INTO probe VALUES (7)")
            raise RuntimeError("boom")
    _assert_closed(conn)
    with store._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM probe").fetchone()[0] == 0


def test_database_can_be_deleted_while_store_is_alive(store):
    store.path.unlink()
    assert not store.path.exists()
