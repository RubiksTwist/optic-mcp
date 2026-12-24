"""Stdio MCP server exposing read-only OPTIC corpus queries."""

from __future__ import annotations

from asyncio import to_thread
from datetime import date
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import tools
from .database import open_database, query

INSTRUCTIONS = """\
OPTIC is a corpus of threat-intelligence reports, with actors, malware, tools, CVEs, and quoted relationships extracted \
from each report. Every answer comes from one preferred extraction per report and cites vendor, date, and URL. Dates are \
ISO (YYYY-MM-DD).
OPTIC holds reports from {count} vendors, each listed here with the date of its newest report: {vendors}.
- actor_brief: a cross-vendor profile of one threat actor (names, attribution, tools, CVEs, targets).
- who_uses: which threat actors use a given malware, tool, service, or CVE.
- whats_new: reports published since a date, and what the corpus saw for the first time in that window.
- claim_evidence: stored links between two named things, extracted provenance, exact quote status and source context.
- report_counts: how many reports name one or more items per year or quarter, against all reports OPTIC holds.
"""

def _parse_date(value: Optional[str]) -> Optional[date]:
    if value is None or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        raise ValueError(f"since must be an ISO date like 2026-11-01, got {value!r}") from None


def create_server(database: Path) -> FastMCP:
    with open_database(database) as connection:
        vendors = query(
            connection,
            """
            select a.vendor, max(a.publication_date) newest from articles a
            join preferred_article_extractions p on p.article_id = a.article_id
            group by a.vendor order by count(*) desc, a.vendor
            """,
        ).fetchall()
    mcp = FastMCP("optic", instructions=INSTRUCTIONS.format(
        count=len(vendors), vendors=", ".join(f"{v['vendor']} ({v['newest'] or 'undated'})" for v in vendors)))

    async def _query(tool, *args) -> str:
        def run() -> str:
            with open_database(database) as connection:
                return tool(connection, *args)

        return await to_thread(run)

    @mcp.tool()
    async def actor_brief(actor: str, since: Optional[str] = None, limit: int = tools.LIST_LIMIT) -> str:
        (
            "Cross-vendor brief on a threat actor or any of its aliases: names per vendor, attribution and disagreements,\n"
            "    tools, exploited CVEs, targets, and latest reports. Each item points to its newest reports, listed with their\n"
            "    URLs. Each list gives its total and shows at most limit items; raise limit to get every item. With since\n"
            "    (YYYY-MM-DD), lists items reported since then apart from older ones and flags what is new."
        )
        return await _query(tools.actor_brief, actor, _parse_date(since), limit)

    @mcp.tool()
    async def who_uses(name: str, since: Optional[str] = None, limit: int = 20) -> str:
        (
            "Which threat actors use, deploy, exploit, or abuse a malware, tool, service, or CVE, ranked by how many vendors\n"
            "    report it, each with a quote and URL, then a weaker list of actors only named in the same report as it. since\n"
            "    (YYYY-MM-DD) keeps only reports published on or after that date."
        )
        return await _query(tools.who_uses, name, _parse_date(since), limit)

    @mcp.tool()
    async def whats_new(since: str, vendor: Optional[str] = None, limit: int = 40) -> str:
        (
            "Reports published on or after since (YYYY-MM-DD), newest first with their actors, plus the actors, malware,\n"
            "    tools, and CVEs that OPTIC never saw before that date. vendor filters by a vendor name fragment such as \"Talos\"."
        )
        parsed = _parse_date(since)
        if parsed is None:
            raise ValueError("since is required, as an ISO date like 2026-11-01")
        return await _query(tools.whats_new, parsed, vendor, limit)

    @mcp.tool()
    async def claim_evidence(subject: str, object: str) -> str:
        (
            "Stored relationships in which subject (an actor with its aliases, or any named entity) acts on object,\n"
            "    grouped by report with vendor, date, URL, extracted provenance and confidence. Check the full stored quote\n"
            "    against the current report body and show bounded verbatim context, with a separate actor-name passage when\n"
            "    needed. Counts and text matches do not verify the relationship's meaning. Co-mentions remain separate and weak."
        )
        return await _query(tools.claim_evidence, subject, object)

    @mcp.tool()
    async def report_counts(names: str, by: str = "year", since: Optional[str] = None) -> str:
        (
            "How many reports name any of names (comma-separated actors, malware, tools, services, or CVEs) in their title or\n"
            "    text per year or quarter (by), with the vendor split, how many of them have it extracted as an entity or in a\n"
            "    relationship, and the share of all reports OPTIC holds for that period. Reports that only use another name of the\n"
            "    same actor are counted apart. Use it for trends and censuses that page-by-page search cannot count."
        )
        parsed = [n.strip() for n in names.split(",") if n.strip()]
        if not parsed:
            raise ValueError("names must list at least one name, comma-separated")
        return await _query(tools.report_counts, parsed, by, _parse_date(since))

    return mcp
