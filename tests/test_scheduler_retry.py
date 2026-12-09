"""A feed fetch that meets a busy database (another writer past the 15 s timeout) is tried again instead of failing.
2026-12-09 live: four feeds logged "database is locked" while the startup syncs ran."""

import logging
import sqlite3
from unittest import mock

from app import scheduler as sched_mod


def run(side_effect):
    s = sched_mod.Scheduler()
    s._inflight.add(7)
    with mock.patch.object(sched_mod, "LOCKED_RETRY_PAUSES", (0, 0)), \
            mock.patch.object(sched_mod, "fetch_feed", side_effect=side_effect) as fetch:
        s._fetch_one(7)
    assert 7 not in s._inflight                                    # always released
    return fetch.call_count


def test_locked_database_is_retried_then_succeeds(caplog):
    locked = sqlite3.OperationalError("database is locked")
    with caplog.at_level(logging.INFO, logger="eos.scheduler"):
        assert run([locked, locked, {"ok": True}]) == 3
    assert "database busy, trying again" in caplog.text and "Unexpected error" not in caplog.text


def test_gives_up_quietly_after_the_last_try(caplog):
    with caplog.at_level(logging.INFO, logger="eos.scheduler"):
        assert run(sqlite3.OperationalError("database is locked")) == 3
    assert "still busy after 3 tries" in caplog.text and "Traceback" not in caplog.text


def test_other_errors_are_not_retried(caplog):
    with caplog.at_level(logging.INFO, logger="eos.scheduler"):
        assert run(sqlite3.OperationalError("no such table: feeds")) == 1
        assert run(ValueError("boom")) == 1
    assert caplog.text.count("Unexpected error fetching feed 7") == 2
