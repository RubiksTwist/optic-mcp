"""Compact cross-vendor briefs for threat-actor clusters, built from the preferred extractions.

A brief replaces reading every report about an actor (often 100k+ tokens) with a few thousand tokens at most:
names per vendor, attribution and where vendors disagree, tools, exploited CVEs,
targets, identity disputes, what is new since a date, and the latest sources.
"""

from __future__ import annotations

import sqlite3
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from typing import Iterable, Optional

from .database import query
from .names import DESCRIPTIVE_ACTOR_NAME, NameList, list_page, name_owner, names_on_lists, normalize_name

# An article naming more actors than this is an overview (a group catalog, a quarterly roundup):
# it still counts as coverage, but its targets are not credited to each actor.
FOCUS_MAX_ACTORS = 3
LIST_LIMIT = 12
ITEM_REPORTS = 3  # newest reports cited per item
LATEST_REPORTS = 5
ATTRIBUTION_QUOTE_CHARS = 160

_ALIAS_WORDING = re.compile(r"\b(a\.?k\.?a\b|alias(es)?\b|(also|publicly|previously|formerly) (known|tracked|referred to|called)\b|known by\b)", re.IGNORECASE)
# A quote with this wording ties two names together without saying they are one actor.
_NOT_ONE_ACTOR = re.compile(
    r"\b(overlap\w*|coincid\w*|similar\w*|related to|linked to|associated with|rebrand\w*|successor|sub-?group|distinct|separate)\b",
    re.IGNORECASE,
)

SECTOR_KEYWORDS = [
    ("diplomatic", ("diplomat", "embass", "foreign affairs", "foreign ministr")),
    ("government", ("government", "ministr", "public sector", "public administration", "municipal", "federal")),
    ("defense", ("defense", "defence", "military", "armed forces")),
    ("telecommunications", ("telecom", "telco", "mobile operator", "isp")),
    ("financial services", ("financ", "bank", "fintech", "payment")),
    ("insurance", ("insurance",)),
    ("cryptocurrency", ("crypto", "blockchain", "defi", "web3")),
    ("healthcare", ("health", "hospital", "medical", "pharma")),
    ("education", ("education", "universit", "academ", "school", "research institut")),
    ("technology", ("technology", "tech ", "software", "it service", "managed service", "msp", "saas", "cloud provider")),
    ("energy", ("energy", "oil", "gas", "utilit", "power", "electric", "nuclear")),
    ("manufacturing", ("manufactur", "industrial", "automotive", "semiconductor")),
    ("retail", ("retail", "e-commerce", "ecommerce", "consumer")),
    ("hospitality", ("hospitality", "hotel", "travel")),
    ("transportation", ("transport", "logistic", "aviation", "airline", "shipping", "maritime")),
    ("media", ("media", "journalis", "news", "entertainment", "gaming")),
    ("legal", ("legal", "law firm")),
    ("ngo and think tanks", ("ngo", "non-governmental", "think tank", "nonprofit", "non-profit", "civil society")),
    ("business process outsourcing", ("bpo", "business process outsourcing", "outsourc")),
    ("critical infrastructure", ("critical infrastructure",)),
]
COUNTRY_ALIASES = {
    "us": "United States", "usa": "United States",
    "united states of america": "United States", "uk": "United Kingdom",
    "great britain": "United Kingdom", "south korea": "South Korea", "republic of korea": "South Korea",
    "uae": "United Arab Emirates", "prc": "China", "people's republic of china": "China",
}


def normalize_sectors(value: str) -> list[str]:
    """Map a free-text sector ("government/diplomatic", "Telco") to canonical sector names."""
    text = f" {str(value or '').lower()} "
    found = [name for name, keys in SECTOR_KEYWORDS if any(key in text for key in keys)]
    if found:
        return found
    cleaned = " ".join(str(value or "").split()).strip(" .,;").lower()
    return [cleaned] if cleaned else []


def normalize_country(value: str) -> str:
    cleaned = " ".join(str(value or "").split()).strip(" ,;")
    return COUNTRY_ALIASES.get(cleaned.lower().replace(".", ""), cleaned.rstrip("."))


def _holds(text: str, name: str) -> bool:
    """Whether the text has the name as whole words, however it is spaced or hyphenated ("APT-12" for "APT12")."""
    parts = [re.escape(part) for part in re.findall(r"\d+|[^\W\d_]+", name)]
    return bool(parts) and re.search(rf"(?<![^\W_]){r'[\W_]*'.join(parts)}(?![^\W_])", text, re.IGNORECASE) is not None


def _is_name_list(quote: str) -> bool:
    """A bare list of names, as an actor's profile page gives them: "PinkPanther, Black Vine, APT19"."""
    items = [item.split() for item in quote.split(",")]
    return len(items) > 1 and all(1 <= len(words) <= 3 for words in items) and not re.search(r"[.!?:](\s|$)", quote)


def states_other_name(name: str, quote: str, group_names: Iterable[str]) -> bool:
    """Whether a report's quote gives `name` as another name of the actor whose group has `group_names`."""
    if len(name) < 3 or "(" in name or DESCRIPTIVE_ACTOR_NAME.search(name) or name.lower().startswith("operation "):
        return False
    if not _holds(quote, name) or _NOT_ONE_ACTOR.search(quote):
        return False
    if any(_holds(n, name) and _holds(name, n) for n in group_names):  # "APT 29" is APT29
        return False
    return bool(_ALIAS_WORDING.search(quote)) or _is_name_list(quote) or any(_holds(quote, n) for n in group_names)


@dataclass(frozen=True)
class SourceArticle:
    article_id: str
    vendor: str
    published: Optional[date]
    title: str
    url: str
    actor_count: int

    @property
    def focused(self) -> bool:
        return self.actor_count <= FOCUS_MAX_ACTORS


@dataclass(frozen=True)
class BriefItem:
    name: str
    reports: int
    vendors: int
    first_seen: Optional[date]
    last_seen: Optional[date]
    new: bool = False
    sources: tuple[str, ...] = ()  # article ids that support the item, newest report first


@dataclass
class ActorBrief:
    cluster_name: str
    names: list[tuple[str, Optional[str]]]
    articles: list[SourceArticle]
    attribution: dict[str, list[str]]  # country -> vendors
    sections: dict[str, list[BriefItem]]
    identity: list[str]
    since: Optional[date] = None
    generated: date = field(default_factory=date.today)
    # (country, vendor) -> (newest report URL, the extracted attribution quote)
    attribution_sources: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    name_lists: list[NameList] = field(default_factory=list)  # published lists about this actor


def _newest_first(articles: Iterable[SourceArticle]) -> list[SourceArticle]:
    """Undated reports last. The URL settles ties, so the order never depends on the database."""
    return sorted(articles, key=lambda a: (a.published or date.min, a.url), reverse=True)


def aggregate(
    evidence: Iterable[tuple[str, str, str]],
    articles: dict[str, SourceArticle],
    since: Optional[date] = None,
) -> dict[str, list[BriefItem]]:
    """Turn (section, name, article_id) evidence into ranked items per section.

    Ranked by number of vendors, then reports. first_seen is the earliest publication date among the
    supporting reports, so an item is new when nothing reported it before `since`.
    """
    support: dict[tuple[str, str], set[str]] = defaultdict(set)
    display: dict[tuple[str, str], str] = {}
    for section, name, article_id in evidence:
        if article_id not in articles or not str(name or "").strip():
            continue
        key = (section, normalize_name(name) or name.lower())
        support[key].add(article_id)
        display.setdefault(key, name.strip())
    sections: dict[str, list[BriefItem]] = defaultdict(list)
    for (section, key), ids in support.items():
        dates = [articles[i].published for i in ids if articles[i].published]
        first_seen = min(dates, default=None)
        sections[section].append(
            BriefItem(
                name=display[(section, key)],
                reports=len(ids),
                vendors=len({articles[i].vendor for i in ids}),
                first_seen=first_seen,
                last_seen=max(dates, default=None),
                new=bool(since and first_seen and first_seen >= since),
                sources=tuple(a.article_id for a in _newest_first(articles[i] for i in ids)),
            )
        )
    return {
        section: sorted(items, key=lambda i: (-i.vendors, -i.reports, i.name.lower()))
        for section, items in sections.items()
    }


OTHER_NAMES = "Other names"
SECTION_TITLES = [
    ("name", OTHER_NAMES),
    ("software", "Tools and malware"),
    ("service", "Abused services and built-in tools"),
    ("cve", "Exploited CVEs"),
    ("sector", "Targeted sectors"),
    ("country", "Targeted countries"),
]


def _when(value: Optional[date]) -> str:
    return value.isoformat() if value else "undated"


def _attribution_source(brief: ActorBrief, country: str, vendor: str) -> str:
    url, quote = brief.attribution_sources.get((country, vendor), ("", ""))
    quote = " ".join(quote.split())
    if len(quote) > ATTRIBUTION_QUOTE_CHARS:
        quote = quote[: ATTRIBUTION_QUOTE_CHARS - 3].rstrip() + "..."
    return vendor + (f" <{url}>" if url else "") + (f' "{quote}"' if quote else "")


def _more(entries: list, limit: int) -> str:
    left = len(entries[limit:])
    return f"; and {left} more (raise limit to list them)" if left else ""


def _item_lists(brief: ActorBrief) -> list[tuple[str, list[BriefItem]]]:
    """(title, items) per section, split with `since` by whether any report of the item falls in the window."""
    lists = [(title, brief.sections.get(key) or []) for key, title in SECTION_TITLES]
    if brief.since:
        lists = [
            (f"{title} {label}", [i for i in items if bool(i.last_seen and i.last_seen >= brief.since) == in_window])
            for title, items in lists
            for label, in_window in (
                (f"reported since {brief.since.isoformat()}", True), ("in earlier or undated reports only", False),
            )
        ]
    return [(title, items) for title, items in lists if items]


def render_markdown(brief: ActorBrief, limit: int = LIST_LIMIT) -> str:
    """The brief as text, with at most `limit` items per list, except names, which are never cut.

    Reports are numbered from the newest one cited.
    """
    newest_first = _newest_first(brief.articles)
    latest = [a for a in newest_first if a.focused][:LATEST_REPORTS]
    lists = [(title, items, len(items) if title.startswith(OTHER_NAMES) else limit) for title, items in _item_lists(brief)]
    cited = {i for _, items, shown in lists for item in items[:shown] for i in item.sources[:ITEM_REPORTS]} | {a.article_id for a in latest}
    numbers = {a.article_id: n for n, a in enumerate((a for a in newest_first if a.article_id in cited), 1)}
    dated = [a.published for a in brief.articles if a.published]
    vendors = sorted({a.vendor for a in brief.articles})
    span = f", {min(dated).isoformat()} to {max(dated).isoformat()}" if dated else ""
    lines = [
        f"# {brief.cluster_name}",
        f"OPTIC brief generated {brief.generated.isoformat()} from {len(brief.articles)} reports by {len(vendors)} vendors{span}. "
        "Counts are (reports, vendors). Numbers in [brackets] are an item's newest reports, listed at the end.",
        "",
        "Names: " + "; ".join(f"{n} ({owner})" if owner else n for n, owner in brief.names),
    ]
    for item in brief.name_lists:
        if len(item.names) > 1:
            lines.append(f"{item.source} name list <{list_page(item.source, item.name)}>: {', '.join(sorted(item.names, key=str.lower))}")
    coverage = defaultdict(list)
    for article in brief.articles:
        coverage[article.vendor].append(article)
    lines.append("Coverage: " + "; ".join(f"{v} {len(arts)}" for v, arts in sorted(coverage.items(), key=lambda kv: -len(kv[1]))))
    if brief.attribution:
        parts = [
            f"{country} ({', '.join(_attribution_source(brief, country, v) for v in sorted(vs))})"
            for country, vs in sorted(brief.attribution.items(), key=lambda kv: -len(kv[1]))
        ]
        prefix = "Attribution, vendors disagree: " if len(brief.attribution) > 1 else "Attribution: "
        lines.append(prefix + "; ".join(parts))
    if brief.since:
        new_reports = [a for a in brief.articles if a.published and a.published >= brief.since]
        new_items = [i.name for title, items, _ in lists for i in items if i.new and not title.startswith(OTHER_NAMES)]
        lines.append(
            f"Since {brief.since.isoformat()}: {len(new_reports)} new reports"
            + (f"; first reported: {', '.join(new_items[:limit])}{_more(new_items, limit)}" if new_items else "; nothing first reported in this window")
        )
    lines.append("")
    for title, items, shown in lists:
        lines.append(f"{title} ({len(items)}): " + ", ".join(
            f"{i.name} ({i.reports}, {i.vendors}) [{' '.join(str(numbers[s]) for s in i.sources[:ITEM_REPORTS])}]{' NEW' if i.new else ''}"
            for i in items[:shown]
        ) + _more(items, shown))
    if brief.identity:
        lines.append(f"Identity notes ({len(brief.identity)}): " + "; ".join(brief.identity[:limit]) + _more(brief.identity, limit))
    lines.append("")
    overviews = sum(not a.focused for a in newest_first)
    lines.append("Latest reports about this actor" + (f" (plus {overviews} overview reports naming many actors):" if overviews else ":"))
    report_lines = {a: f"- [{numbers[a.article_id]}] {_when(a.published)} {a.vendor}: {a.title} <{a.url}>"
                    for a in newest_first if a.article_id in numbers}
    lines.extend(report_lines.pop(a) for a in latest)
    if report_lines:
        lines += ["Other reports cited above:", *report_lines.values()]
    return "\n".join(lines) + "\n"


def find_cluster(connection: sqlite3.Connection, actor_name: str) -> str:
    """The cluster id for an actor name; an entity's own name wins over an alias another entity lists."""
    normalized = normalize_name(actor_name)
    row = query(
        connection,
        """
        select c.cluster_entity_id
        from actor_clusters c
        join entities e on e.entity_id = c.entity_id
        where e.entity_type = 'threat_actor'
          and (e.normalized_name = ?1 or e.entity_id in (
              select a.entity_id from entity_aliases a where a.normalized_alias_name = ?1))
        order by (e.normalized_name = ?1) desc,
                 (select count(*) from actor_clusters m where m.cluster_entity_id = c.cluster_entity_id) desc
        limit 1
        """,
        normalized,
    ).fetchone()
    if row is None:
        raise LookupError(f"No threat actor named {actor_name!r} in the preferred extractions")
    return row[0]


def _members(connection: sqlite3.Connection, cluster_id: str) -> tuple[str, list[tuple[str, str, str]]]:
    members = query(
        connection,
        """
        select e.entity_id, e.canonical_name, e.normalized_name, c.cluster_name
        from actor_clusters c join entities e on e.entity_id = c.entity_id
        where c.cluster_entity_id = ?1 order by e.canonical_name
        """,
        cluster_id,
    ).fetchall()
    return members[0]["cluster_name"], [(m[0], m[1], m[2]) for m in members]


def group_name_lists(connection: sqlite3.Connection, group_id: str, members: set[str]) -> list[NameList]:
    """The published name lists about a group. An alias leads to the group unless another group has the name."""
    if not query(connection, "select 1 from sqlite_master where name = 'actor_name_lists'").fetchone():
        return []  # a release from before the lists were published
    aliases = {r[0] for r in query(
        connection,
        """
        select distinct a.normalized_alias_name from entity_aliases a
        join actor_clusters c using (entity_id) where c.cluster_entity_id = ?1
        """,
        group_id,
    )}
    names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in query(connection, "select source, list_name, name from actor_name_lists order by source, list_name"):
        names[r["source"], r["list_name"]].add(r["name"])
    lists = [NameList(source, name, frozenset(listed)) for (source, name), listed in names.items()]
    elsewhere = {r[0] for r in query(
        connection,
        """
        select e.normalized_name from entities e join actor_clusters c using (entity_id)
        where c.cluster_entity_id <> ?1 and e.normalized_name in (select value from json_each(?2))
        union
        select a.normalized_alias_name from entity_aliases a join actor_clusters c using (entity_id)
        where c.cluster_entity_id <> ?1 and a.normalized_alias_name in (select value from json_each(?3))
        """,
        group_id,
        [normalize_name(name) for item in lists for name in item.names],
        [normalize_name(item.name) for item in lists],
    )}
    return names_on_lists(lists, members | aliases, elsewhere - members)


def build_actor_brief(
    connection: sqlite3.Connection, actor_name: str, since: Optional[date] = None, *, cluster_id: Optional[str] = None
) -> ActorBrief:
    group_id = cluster_id or find_cluster(connection, actor_name)
    cluster_name, members = _members(connection, group_id)
    member_ids = [m[0] for m in members]
    article_rows = query(
        connection,
        """
        with arts as (
            select distinct m.article_id
            from article_entity_mentions m
            join preferred_article_extractions p on p.extraction_id = m.extraction_id and p.article_id = m.article_id
            where m.entity_id in (select value from json_each(?1)) and m.mention_role = 'primary'
        )
        select a.article_id, a.vendor, a.publication_date, coalesce(a.title, '') title, a.source_url,
               (select count(distinct coalesce(c.cluster_entity_id, m2.entity_id))
                from article_entity_mentions m2
                join preferred_article_extractions p2 on p2.extraction_id = m2.extraction_id and p2.article_id = m2.article_id
                left join actor_clusters c on c.entity_id = m2.entity_id
                where m2.article_id = a.article_id and m2.entity_type = 'threat_actor'
                  and m2.mention_role = 'primary') actor_count
        from articles a where a.article_id in (select article_id from arts)
        """,
        member_ids,
    )
    articles = {
        r["article_id"]: SourceArticle(r["article_id"], r["vendor"], r["publication_date"], r["title"], r["source_url"], r["actor_count"])
        for r in article_rows
    }
    focused = [i for i, a in articles.items() if a.focused]
    # Victim facts belong to the whole article, so they count only when the report names this actor alone.
    solo = [i for i, a in articles.items() if a.actor_count <= 1]

    relationship_rows = query(
        connection,
        """
        with campaigns as (
            select r.article_id, r.subject_entity_id
            from article_relationships r
            join preferred_article_extractions p on p.extraction_id = r.extraction_id
            where r.predicate = 'attributed_to' and r.subject_type = 'campaign' and r.object_entity_id in (select value from json_each(?1))
        )
        select r.article_id, r.predicate, r.object_type, coalesce(o.canonical_name, r.object_name) object_name
        from article_relationships r
        join preferred_article_extractions p on p.extraction_id = r.extraction_id
        left join entities o on o.entity_id = r.object_entity_id
        where r.subject_entity_id in (select value from json_each(?1))
           or (r.article_id, r.subject_entity_id) in (select article_id, subject_entity_id from campaigns)
        """,
        member_ids,
    )
    evidence: list[tuple[str, str, str]] = []
    for r in relationship_rows:
        predicate, kind, name, article_id = r["predicate"], r["object_type"], r["object_name"], r["article_id"]
        if predicate in ("uses", "deploys") and kind in ("malware", "tool"):
            evidence.append(("software", name, article_id))
        elif predicate == "abuses_service" or (predicate == "uses" and kind == "service"):
            evidence.append(("service", name, article_id))
        elif predicate == "exploits" and kind == "cve":
            evidence.append(("cve", name.upper(), article_id))
        elif predicate == "targets_sector" and article_id in focused:
            evidence.extend(("sector", s, article_id) for s in normalize_sectors(name))
        elif predicate == "targets_country" and article_id in focused:
            evidence.append(("country", normalize_country(name), article_id))

    for r in query(
        connection,
        """
        select m.article_id, m.entity_type, e.canonical_name
        from article_entity_mentions m
        join preferred_article_extractions p on p.extraction_id = m.extraction_id
        join entities e on e.entity_id = m.entity_id
        where m.article_id in (select value from json_each(?1))
          and m.mention_role in ('victim_sector', 'campaign_target_sector', 'victim_country', 'campaign_target_country')
        """,
        solo,
    ):
        if r["entity_type"] == "victim_sector":
            evidence.extend(("sector", s, r["article_id"]) for s in normalize_sectors(r["canonical_name"]))
        else:
            evidence.append(("country", normalize_country(r["canonical_name"]), r["article_id"]))

    attribution: dict[str, set[str]] = defaultdict(set)
    attribution_sources: dict[tuple[str, str], tuple[str, str]] = {}
    best_rank: dict[tuple[str, str], tuple[bool, bool, date]] = {}
    for r in query(
        connection,
        """
        select a.vendor, a.source_url, a.publication_date, json_extract(m.attributes_json, '$.nation_state.value') nation_state,
               coalesce(json_extract(m.attributes_json, '$.nation_state.source_quote'), '') quote
        from article_entity_mentions m
        join preferred_article_extractions p on p.extraction_id = m.extraction_id and p.article_id = m.article_id
        join articles a on a.article_id = m.article_id
        where m.entity_id in (select value from json_each(?1)) and m.mention_role = 'primary' and json_type(m.attributes_json, '$.nation_state') is not null
        """,
        member_ids,
    ):
        country = normalize_country(r["nation_state"] or "")
        if country and country.lower() not in ("unknown", "none", "n/a"):
            attribution[country].add(r["vendor"])
            # Cite the quote that names this actor, then any quote, then the newest report.
            rank = (any(n in normalize_name(r["quote"]) for _, _, n in members), bool(r["quote"]), r["publication_date"] or date.min)
            if rank > best_rank.get((country, r["vendor"]), (False, False, date.min)):
                best_rank[(country, r["vendor"])] = rank
                attribution_sources[(country, r["vendor"])] = (r["source_url"], r["quote"])

    member_set = set(member_ids)
    identity = []
    for r in query(
        connection,
        """
        select distinct l.entity_id left_id, r.entity_id right_id, l.canonical_name left_name,
               r.canonical_name right_name, ic.claim_type, ic.decision, ic.source
        from actor_identity_claims ic
        join entities l on l.entity_id = ic.left_entity_id
        join entities r on r.entity_id = ic.right_entity_id
        where (ic.left_entity_id in (select value from json_each(?1)) or ic.right_entity_id in (select value from json_each(?1)))
          and (ic.claim_type = 'distinct_from' or ic.decision in ('needs_corroboration', 'blocked_by_distinct'))
        order by 3, 4
        """,
        member_ids,
    ):
        if r["left_id"] in member_set and r["right_id"] in member_set:
            continue  # both names are already in this cluster
        if r["claim_type"] == "distinct_from":
            identity.append(f"{r['left_name']} is distinct from {r['right_name']} ({r['source']})")
        else:
            identity.append(f"{r['left_name']} may be {r['right_name']} ({r['source']}, unconfirmed)")

    names = [(name, name_owner(normalized)) for _, name, normalized in members]
    known = {normalized for _, _, normalized in members}
    lists = group_name_lists(connection, group_id, known)
    for item in lists:
        if normalize_name(item.name) not in known:
            known.add(normalize_name(item.name))
            names.append((item.name, f"{item.source} name list <{list_page(item.source, item.name)}>"))

    for r in query(
        connection,
        """
        select m.article_id, m.raw_name, m.normalized_name, m.source_quote
        from article_entity_mentions m
        join preferred_article_extractions p on p.extraction_id = m.extraction_id and p.article_id = m.article_id
        where m.entity_id in (select value from json_each(?1)) and m.mention_role = 'alias'
          and not exists (select 1 from entities o join actor_clusters c on c.entity_id = o.entity_id
                          where o.entity_type = 'threat_actor' and o.normalized_name = m.normalized_name)
        order by m.article_id, m.raw_name
        """,
        member_ids,
    ):
        if r["normalized_name"] not in known and states_other_name(r["raw_name"], r["source_quote"], known):
            evidence.append(("name", r["raw_name"], r["article_id"]))

    return ActorBrief(
        cluster_name=cluster_name,
        names=names,
        articles=_newest_first(articles.values()),
        attribution={country: sorted(vendors) for country, vendors in attribution.items()},
        attribution_sources=attribution_sources,
        name_lists=lists,
        sections=aggregate(evidence, articles, since),
        identity=identity,
        since=since,
    )
