import sqlite3
from datetime import date

import pytest

from optic_mcp import tools
from optic_mcp.database import open_database


def test_actor_brief_resolves_alias_and_cites_report(database):
    with open_database(database) as connection:
        answer = tools.actor_brief(connection, "Example Bear", since=date(2026, 12, 1))
    for text in ("Birch Typhoon", "Example Bear", "China", "Demo Utility", "https://example.com/new"):
        assert text in answer


def test_who_uses_distinguishes_stored_relationship_from_comention(database):
    with open_database(database) as connection:
        answer = tools.who_uses(connection, "demo-utility.exe")
        recent = tools.who_uses(connection, "Demo Utility", since=date(2026, 12, 1))
    assert "Birch Typhoon" in answer
    assert "Other Bear" in answer
    assert answer.index("https://example.com/new") < answer.index("https://example.com/old")
    assert "https://example.com/old" not in recent


def test_whats_new_filters_vendor_and_excludes_previously_seen_names(database):
    with open_database(database) as connection:
        answer = tools.whats_new(connection, date(2026, 12, 1), vendor="microSOFT")
    assert "1 reports published" in answer
    assert "https://example.com/new" in answer
    assert "New Utility" in answer
    assert "Demo Utility" not in answer
    assert "Shadow Kit" not in answer
    assert "Unextracted" not in answer


def test_claim_evidence_checks_full_stored_quote_against_body(database):
    with open_database(database) as connection:
        answer = tools.claim_evidence(connection, "Birch Group", "Demo Utility")
    assert "1 reports from 1 vendors contain stored links" in answer
    assert "explicit" in answer
    assert "0.95" in answer
    assert "matched quote" in answer
    assert "Birch Typhoon used Demo Utility in the observed incident." in answer


def test_report_counts_deduplicates_and_counts_all_preferred_reports(database):
    with open_database(database) as connection:
        answer = tools.report_counts(connection, ["Birch Typhoon", "Demo Utility"], by="quarter")
    assert "2026-Q4: 2 reports, 1 linked, share 100.0% of 2" in answer
    assert "Per name (a report can mention several): Birch Typhoon 1, Demo Utility 2." in answer


def test_actor_lookup_treats_sql_syntax_as_literal_input(database):
    with open_database(database) as connection:
        answer = tools.actor_brief(connection, "Birch' OR 1=1 --")
    assert answer.startswith("No threat actor named")


def test_missing_tool_suggests_names_matching_an_individual_word(database):
    with open_database(database) as connection:
        answer = tools.who_uses(connection, "Missing Utility")
    assert "Close names: New Utility, Demo Utility." in answer


def test_close_names_sort_case_insensitively_when_lengths_match(database):
    with open_database(database) as connection:
        answer = tools.who_uses(connection, "Missing Tool")
    assert "Close names: aTool, ZTool." in answer


def test_database_rejects_writes(database):
    with open_database(database) as connection, pytest.raises(sqlite3.OperationalError, match="readonly"):
        connection.execute("DELETE FROM articles")


def test_missing_database_is_not_created(tmp_path):
    missing = tmp_path / "missing.sqlite"
    with pytest.raises(sqlite3.OperationalError), open_database(missing):
        pass
    assert not missing.exists()
