# OPTIC MCP

OPTIC collects threat intelligence reports from more than twenty security vendors, including Google/Mandiant, Unit 42, Microsoft, Cisco Talos, Sophos, CrowdStrike, and Kaspersky. The server tells its client every vendor in the snapshot and the date of its newest report. OPTIC extracts threat actors, software, CVEs, and relationships from one preferred extraction per report. Report-backed findings cite the vendor, publication date, and source URL. The MCP server runs locally against a public SQLite snapshot.

OPTIC has two public parts:

- **Corpus:** the SQLite database, published as releases of [RubiksTwist/opticLab](https://github.com/RubiksTwist/opticLab). A new release comes out whenever the corpus changes. That repo's README describes the data.
- **MCP server:** this repo. `optic-mcp download` fetches the latest corpus release for you.

## Install and download

Use Python 3.11 or later. Install the server and download the latest snapshot.

```sh
python -m pip install git+https://github.com/RubiksTwist/optic-mcp
optic-mcp download --dir ./data
```

From a clone of this repository, `python -m pip install .` works too.

The download command checks the archive against the release's `SHA256SUMS` and writes `data/optic-current.sqlite`. It replaces an existing snapshot after verification and decompression finish. You can also download and verify an archive from the release page yourself. [OPTIC public releases](https://github.com/RubiksTwist/opticLab/releases/latest)

## Connect a client

Replace the example database path with the absolute path to your file. If your client starts with a different `PATH` than your shell, use the absolute path to the installed `optic-mcp` executable. The server reads the database in read-only mode and communicates over stdio.

### Claude Code

```sh
claude mcp add --transport stdio optic -- optic-mcp serve --db /path/to/optic-current.sqlite
```

### Claude Desktop

Add the server to `claude_desktop_config.json`.

```json
{
  "mcpServers": {
    "optic": {
      "command": "optic-mcp",
      "args": ["serve", "--db", "/path/to/optic-current.sqlite"]
    }
  }
}
```

### Codex

Add the server to `config.toml`.

```toml
[mcp_servers.optic]
command = "optic-mcp"
args = ["serve", "--db", "/path/to/optic-current.sqlite"]
```

## Tools

| Tool | What it returns |
| --- | --- |
| `actor_brief(actor, since=None, limit=12)` | Actor aliases, other names with the reports that give them, attribution, tools, exploited CVEs, targets, and reports. Each item points to its newest reports. Each list gives its total and shows at most `limit` items. `since` lists items reported in the window apart from older ones. |
| `who_uses(name, since=None, limit=20)` | Actors linked to a named item, with quotes and URLs. Lists co-mentions separately. |
| `whats_new(since, vendor=None, limit=40)` | Recent reports and items first seen in the corpus during the window. |
| `claim_evidence(subject, object)` | Stored links between two entities, including provenance, quote match status, and report context. |
| `report_counts(names, by="year", since=None)` | Counts reports whose title or text has one of the comma-separated names, by year or quarter, with vendor counts and corpus share. Also says how many have it extracted as an entity or in a relationship, and how many use only another name of the same actor. |

Dates use `YYYY-MM-DD`. The snapshot includes preferred extractions and their evidence. Historical extraction rows stay in PostgreSQL. Name suggestions can differ when a spelling appears there only in historical evidence. When several stored quotes share the newest date, `who_uses` can select a different quote from PostgreSQL.

## Optional SQLite indexes

If `who_uses` or `whats_new` takes more than a second, copy the snapshot to `optic-current-indexed.sqlite`. Open the copy in the SQLite CLI and run these statements. Point `serve --db` at the indexed copy.

```sql
CREATE INDEX IF NOT EXISTS optic_mcp_relationship_object_name
ON article_relationships(object_normalized_name);

CREATE INDEX IF NOT EXISTS optic_mcp_mention_debut
ON article_entity_mentions(entity_type, entity_id, extraction_id, article_id);
```

## Tests

The fixture tests need no database download or PostgreSQL connection.

```sh
python -m pip install ".[test]"
python -m pytest -q
```

The optional parity script compares exact tool text against PostgreSQL. Run it with the matching SQLite snapshot and access to the upstream application and database.

```sh
python tools/parity.py --app-root /path/to/app-checkout --db /path/to/optic-current.sqlite
```

## License

The server code is MIT licensed. OPTIC's database and derived data are licensed under CC BY-NC 4.0. Third-party report text remains the property of its publishers. [Code license](LICENSE) · [Data license](https://github.com/RubiksTwist/opticLab/blob/main/LICENSE-DATA.md)
