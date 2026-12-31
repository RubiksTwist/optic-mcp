import re
import sqlite3
from contextlib import closing
from datetime import date

import pytest

from optic_mcp import tools
from optic_mcp.actor_briefs import ActorBrief, SourceArticle, aggregate, render_markdown, states_other_name
from optic_mcp.database import open_database


def report(number, published, actor_count=1):
    return SourceArticle(f"a{number}", "Unit 42", published, f"Report {number}", f"https://example.com/{number}", actor_count)


def brief(articles, evidence, since=None, identity=()):
    sections = aggregate([("software", name, f"a{number}") for name, number in evidence], {a.article_id: a for a in articles}, since)
    return ActorBrief("Birch Typhoon", [("Birch Typhoon", None)], articles, {}, sections, list(identity), since)


def numbered_reports(text):
    return dict(re.findall(r"^- \[(\d+)\] .*<(\S+)>$", text, re.MULTILINE))


def add_report(database, article_id, body, published="2025-05-01"):
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("INSERT INTO articles VALUES (?, 'Sophos', ?, 'Title', ?, ?)",
                           (article_id, published, f"https://example.com/{article_id}", body))
        connection.execute("INSERT INTO article_extractions VALUES (?, ?)", (f"x-{article_id}", article_id))
        connection.commit()


def test_actor_brief_resolves_alias_and_cites_report(database):
    with open_database(database) as connection:
        answer = tools.actor_brief(connection, "Example Bear", since=date(2026, 12, 1))
    for text in ("Birch Typhoon", "Example Bear", "China", "Demo Utility", "https://example.com/new"):
        assert text in answer


def test_a_cut_list_says_how_many_items_are_left():
    articles = [report(1, date(2025, 1, 1))]
    many = brief(articles, [(f"Tool {n:02}", 1) for n in range(1, 15)], identity=[f"Group {n:02}: related per ESET" for n in range(1, 15)])
    cut, full = render_markdown(many), render_markdown(many, limit=14)
    assert "Tools and malware (14): Tool 01 (1, 1) [1], Tool 02 (1, 1) [1]" in cut
    assert "Tool 12 (1, 1) [1]; and 2 more (raise limit to list them)\n" in cut
    assert "Identity notes (14): Group 01" in cut
    assert "Group 12: related per ESET; and 2 more (raise limit to list them)\n" in cut
    assert "Tool 13" not in cut and "Group 13" not in cut
    assert "Tool 14 (1, 1) [1]\n" in full and "raise limit" not in full


def test_every_listed_item_points_to_its_newest_reports():
    articles = [report(0, None), *(report(n, date(2020 + n, 1, 1), actor_count=1 if n % 2 else 9) for n in range(1, 7))]
    text = render_markdown(brief(articles, [
        *(("Common Tool", n) for n in range(0, 7)), ("Old Tool", 2), ("Undated Tool", 0),
    ]))
    urls = numbered_reports(text)
    cited = {name: [urls[n] for n in numbers.split()] for name, numbers in re.findall(r"(\w+ Tool) \(\d+, 1\) \[([\d ]+)\]", text)}
    assert cited == {
        "Common Tool": ["https://example.com/6", "https://example.com/5", "https://example.com/4"],
        "Old Tool": ["https://example.com/2"],
        "Undated Tool": ["https://example.com/0"],
    }
    assert urls["1"] == "https://example.com/6" and urls[str(len(urls))] == "https://example.com/0"
    latest, others = text.split("Latest reports about this actor")[1].split("Other reports cited above:\n")
    assert list(numbered_reports(latest).values()) == [f"https://example.com/{n}" for n in (5, 3, 1, 0)]
    assert list(numbered_reports(others).values()) == [f"https://example.com/{n}" for n in (6, 4, 2)]


def test_a_brief_without_other_cited_reports_leaves_the_heading_out():
    assert "Other reports" not in render_markdown(brief([report(1, date(2025, 1, 1))], [("Tool", 1)]))


def test_since_separates_items_reported_in_the_window_from_older_ones():
    articles = [report(1, date(2020, 1, 1)), report(2, date(2025, 3, 1)), report(3, None)]
    split = brief(articles, [("Lasting Tool", 1), ("Lasting Tool", 2), ("New Tool", 2), ("Old Tool", 1), ("Undated Tool", 3)],
                  since=date(2025, 1, 1))
    text = render_markdown(split)
    assert "Tools and malware reported since 2025-01-01 (2): Lasting Tool (2, 1) [1 2], New Tool (1, 1) [1] NEW\n" in text
    assert "Tools and malware in earlier or undated reports only (2): Old Tool (1, 1) [2], Undated Tool (1, 1) [3]\n" in text
    cut = render_markdown(split, limit=1)
    assert "Lasting Tool (2, 1) [1 2]; and 1 more (raise limit to list them)\n" in cut
    assert "Old Tool (1, 1) [2]; and 1 more (raise limit to list them)\n" in cut
    assert "earlier or undated" not in render_markdown(brief(articles[1:2], [("New Tool", 2)], since=date(2025, 1, 1)))


def test_the_first_reported_line_says_how_many_names_are_left():
    text = render_markdown(brief([report(1, date(2025, 3, 1))], [("Tool A", 1), ("Tool B", 1), ("Tool C", 1)], since=date(2025, 1, 1)), limit=2)
    assert "first reported: Tool A, Tool B; and 1 more (raise limit to list them)\n" in text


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
    assert "2026-Q4: 2 reports, 2 extracted, 1 linked, share 100.0% of 2" in answer
    assert "Per name (a report can mention several): Birch Typhoon 1, Demo Utility 2." in answer


def test_report_counts_counts_a_report_whose_text_has_the_name_but_where_nothing_was_extracted(database):
    add_report(database, "text-only", "An operator ran DEMO utility by hand.")
    add_report(database, "unrelated", "Nothing to see.")
    with open_database(database) as connection:
        answer = tools.report_counts(connection, ["Demo Utility"])
    assert "- 2025: 1 reports, 0 extracted, 0 linked, share 50.0% of 2. Sophos 1\n" in answer
    assert "- 2026: 2 reports, 2 extracted, 1 linked, share 100.0% of 2. Cisco Talos 1, Microsoft Security 1\n" in answer


def test_report_counts_keeps_reports_that_only_use_another_name_of_the_actor_apart(database):
    add_report(database, "own-name", "Example Bear returned.")
    with open_database(database) as connection:
        answer = tools.report_counts(connection, ["Example Bear"])
        only_other = tools.report_counts(connection, ["Example Bear"], since=date(2026, 1, 1))
    assert "Example Bear: 1 reports from 1 vendors." in answer
    assert "- 2025: 1 reports, 0 extracted, 0 linked" in answer
    assert "- 2026" not in answer
    assert "Under other names of the same actor only: 2026 1.\n" in answer
    assert "0 reports from 0 vendors" in only_other
    assert "Under other names of the same actor only: 2026 1.\n" in only_other


@pytest.mark.parametrize("asked", ["Team TNT", "team-tnt", "TEAM_TNT"])
def test_report_counts_treats_spaces_hyphens_and_underscores_in_a_name_alike(database, asked):
    for number, written in enumerate(["Team TNT", "team-tnt", "team_tnt", "Team\u00a0TNT", "Team\u2011TNT", "Team\nTNT"]):
        add_report(database, f"r{number}", f"Seen: {written}.")
    with open_database(database) as connection:
        answer = tools.report_counts(connection, [asked])
    assert "- 2025: 6 reports, 0 extracted" in answer


def test_report_counts_does_not_match_a_name_inside_a_longer_word(database):
    add_report(database, "named", "The Hive gang's site.")
    for number, body in enumerate(["Archives and hives.", "beehive", "hive_mind", "Hive0065"]):
        add_report(database, f"longer-{number}", body)
    with open_database(database) as connection:
        answer = tools.report_counts(connection, ["Hive"])
    assert "- 2025: 1 reports, 0 extracted, 0 linked, share 20.0% of 5." in answer


def test_report_counts_reads_punctuation_in_a_name_literally(database):
    add_report(database, "literal", "They ran C++ (x) today.")
    with open_database(database) as connection:
        assert "- 2025: 1 reports" in tools.report_counts(connection, ["C++"])
        assert "No report mentions: .*" in tools.report_counts(connection, [".*"])
        assert "No report mentions: -" in tools.report_counts(connection, ["-"])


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


def test_who_uses_finds_reports_under_every_name_attack_gives_the_malware(database):
    with closing(sqlite3.connect(database)) as connection:
        tool = connection.execute("select entity_id, normalized_name from entities where canonical_name = 'Demo Utility'").fetchone()
        connection.execute("INSERT INTO entities VALUES ('family', 'malware', 'Birchware', 'birchware')")
        connection.executemany("INSERT INTO entity_aliases VALUES ('family', ?, ?, 'attack_alias')",
                               [(tool[1], tool[1]), ("S1234", "s1234"), ("Aurora", "aurora")])
        connection.commit()
    with open_database(database) as connection:
        assert tools.software_names(connection, "Birchware") == (["birchware", tool[1]], [tool[1]])
        answer = tools.who_uses(connection, "Birchware")
    assert "- Birch Typhoon: 1 reports" in answer
    assert answer.endswith(f"Reports under ATT&CK's other names for it are included: {tool[1]}.\n")


def add_alias(connection, article_id, entity_id, name, quote):
    connection.execute("INSERT INTO article_entity_mentions VALUES (?, ?, ?, 'threat_actor', 'alias', ?, ?, ?, '{}')",
                       (article_id, f"x-{article_id}", entity_id, name, name.lower(), quote))


def test_a_brief_lists_the_other_names_reports_and_vendor_lists_give(database):
    with closing(sqlite3.connect(database)) as connection:
        add_alias(connection, "new", "actor", "Paper Birch", "Birch Typhoon (aka Paper Birch)")
        add_alias(connection, "new", "actor", "Other Bear", "Birch Typhoon (aka Other Bear)")  # has its own group
        add_alias(connection, "new", "actor", "Birchdoor", "They deployed Birchdoor.")  # malware, not a name
        connection.executemany("INSERT INTO actor_name_lists VALUES (?, ?, ?)", [
            ("Microsoft Security", "Birch Typhoon", name) for name in ("Birch Typhoon", "Red Birch", "Paper Birch", "Other Bear")
        ] + [("CrowdStrike", "PAPER PANDA", name) for name in ("PAPER PANDA", "Origami")] + [("MISP", "Birch Typhoon", "Loose Birch")])
        connection.execute("INSERT INTO entity_aliases VALUES ('actor', 'PAPER PANDA', 'paper panda', 'alias')")  # a report gave it first
        connection.commit()
    with open_database(database) as connection:
        answer = tools.actor_brief(connection, "Birch Typhoon")
    assert "Other names (1): Paper Birch (1, 1) [1]\n" in answer
    assert "Microsoft Security name list <https://learn.microsoft.com/en-us/unified-secops/microsoft-threat-actor-naming>: Birch Typhoon, Paper Birch, Red Birch\n" in answer
    assert "CrowdStrike name list <https://www.crowdstrike.com/en-us/adversaries/paper-panda/>: Origami, PAPER PANDA\n" in answer
    assert "Loose Birch" not in answer


def test_a_brief_works_on_a_release_without_name_lists(database):
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("DROP TABLE actor_name_lists")
    with open_database(database) as connection:
        assert "name list" not in tools.actor_brief(connection, "Birch Typhoon")


@pytest.mark.parametrize("name, quote, stated", [
    ("Camouflage Tempest", "FrameworkPoS, Trinity, FIN6, ITG08, GOLD FRANKLIN, Camouflage Tempest", True),
    ("PinkPanther", "PinkPanther, Black Vine, APT19", True),
    ("JOY RAT", "tracked in public reports as JOY RAT and FIN-6", True),
    ("Barista", "Also known as: Barista", True),
    ("Void Rabisu", "FIN6 overlaps with activity tracked as Void Rabisu", False),
    ("Barista", "The group deployed Barista.", False),
    ("Baris", "Also known as: Barista", False),
    ("FIN-6", "FIN6 (also written FIN-6)", False),
    ("Operation Harvest", "FIN6 ran Operation Harvest", False),
    ("FIN6 operators", "FIN6 (aka FIN6 operators)", False),
])
def test_a_quote_states_another_name_only_when_it_ties_the_name_to_the_actor(name, quote, stated):
    assert states_other_name(name, quote, ["fin6"]) is stated
