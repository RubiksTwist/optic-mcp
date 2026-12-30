import sqlite3
from contextlib import closing

import pytest

SCHEMA = """
CREATE TABLE articles (
    article_id TEXT PRIMARY KEY, vendor TEXT, publication_date TEXT,
    title TEXT, source_url TEXT, body_text TEXT
) STRICT;
CREATE TABLE article_extractions (extraction_id TEXT PRIMARY KEY, article_id TEXT) STRICT;
CREATE VIEW preferred_article_extractions AS SELECT * FROM article_extractions;
CREATE TABLE entities (entity_id TEXT PRIMARY KEY, entity_type TEXT, canonical_name TEXT, normalized_name TEXT) STRICT;
CREATE TABLE entity_aliases (entity_id TEXT, alias_name TEXT, normalized_alias_name TEXT, alias_type TEXT) STRICT;
CREATE TABLE actor_name_lists (source TEXT, list_name TEXT, name TEXT) STRICT;
CREATE TABLE actor_clusters (entity_id TEXT PRIMARY KEY, cluster_entity_id TEXT, cluster_name TEXT) STRICT;
CREATE TABLE actor_identity_claims (left_entity_id TEXT, right_entity_id TEXT, claim_type TEXT, decision TEXT, source TEXT) STRICT;
CREATE TABLE article_entity_mentions (
    article_id TEXT, extraction_id TEXT, entity_id TEXT, entity_type TEXT, mention_role TEXT,
    raw_name TEXT, normalized_name TEXT, source_quote TEXT, attributes_json TEXT
) STRICT;
CREATE TABLE article_relationships (
    relationship_id TEXT PRIMARY KEY, article_id TEXT, extraction_id TEXT, subject_entity_id TEXT,
    subject_type TEXT, subject_name TEXT, subject_normalized_name TEXT, predicate TEXT,
    object_entity_id TEXT, object_type TEXT, object_name TEXT, object_normalized_name TEXT,
    provenance TEXT, confidence TEXT, source_quote TEXT
) STRICT;
"""

QUOTE = "Birch Typhoon used Demo Utility in the observed incident."


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "snapshot #1.sqlite"
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(SCHEMA)
        connection.executemany("INSERT INTO articles VALUES (?, ?, ?, ?, ?, ?)", [
            ("old", "Cisco Talos", "2026-11-01", "Earlier report", "https://example.com/old", "Demo Utility was present."),
            ("new", "Microsoft Security", "2026-12-02", "Recent report", "https://example.com/new", QUOTE),
            ("undated", "Cisco Talos", None, "Undated report", "https://example.com/undated", None),
            ("unextracted", "Cisco Talos", "2026-12-03", "Unextracted", "https://example.com/unextracted", None),
        ])
        connection.executemany("INSERT INTO article_extractions VALUES (?, ?)", [
            ("x-old", "old"), ("x-new", "new"), ("x-undated", "undated"),
        ])
        connection.executemany("INSERT INTO entities VALUES (?, ?, ?, ?)", [
            ("actor", "threat_actor", "Birch Typhoon", "birch typhoon"),
            ("alias", "threat_actor", "Example Bear", "example bear"),
            ("other", "threat_actor", "Other Bear", "other bear"),
            ("tool", "tool", "Demo Utility", "demo utility"),
            ("new-tool", "tool", "New Utility", "new utility"),
            ("a-tool", "tool", "aTool", "atool"),
            ("z-tool", "tool", "ZTool", "ztool"),
            ("shadow", "malware", "Shadow Kit", "shadow kit"),
        ])
        connection.execute(
            "INSERT INTO entity_aliases VALUES (?, ?, ?, ?)",
            ("actor", "Birch Group", "birch group", "alias"),
        )
        connection.executemany("INSERT INTO actor_clusters VALUES (?, ?, ?)", [
            ("actor", "actor", "Birch Typhoon"), ("alias", "actor", "Birch Typhoon"),
            ("other", "other", "Other Bear"),
        ])
        attribution = '{"nation_state": {"value": "China", "source_quote": "Birch Typhoon is based in China."}}'
        connection.executemany("INSERT INTO article_entity_mentions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [
            ("old", "x-old", "other", "threat_actor", "primary", "Other Bear", "other bear", "Other Bear was named.", "{}"),
            ("old", "x-old", "tool", "tool", "software", "Demo Utility", "demo utility", "Demo Utility was present.", "{}"),
            ("new", "x-new", "actor", "threat_actor", "primary", "Birch Typhoon", "birch typhoon", QUOTE, attribution),
            ("new", "x-new", "tool", "tool", "software", "Demo Utility", "demo utility", QUOTE, "{}"),
            ("new", "x-new", "new-tool", "tool", "software", "New Utility", "new utility", "New Utility was present.", "{}"),
            ("new", "x-new", "shadow", "malware", "software", "Shadow Kit", "shadow kit", "Shadow Kit was present.", "{}"),
            ("undated", "x-undated", "shadow", "malware", "software", "Shadow Kit", "shadow kit", "", "{}"),
        ])
        connection.execute("INSERT INTO article_relationships VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            "rel", "new", "x-new", "actor", "threat_actor", "Birch Typhoon", "birch typhoon", "uses",
            "tool", "tool", "Demo Utility", "demo utility", "explicit", "0.95", QUOTE,
        ))
        connection.commit()
    return path
