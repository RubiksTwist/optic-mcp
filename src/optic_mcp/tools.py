"""Read-only queries over the preferred extractions, rendered as compact text for a model to read.

SQL fetchers return plain records; the render_* functions are pure so they can be tested without a database.
"""

from __future__ import annotations

import json
import sqlite3
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import date
from hashlib import sha256
from typing import Iterable, Literal, Optional

from .actor_briefs import LIST_LIMIT, _members, build_actor_brief, find_cluster, render_markdown
from .database import query
from .names import DESCRIPTIVE_ACTOR_NAME, normalize_name

QUOTE_CHARS = 300
CONTEXT_CHARS = 600
USE_PREDICATES = ("uses", "deploys", "exploits", "abuses_service")
SAME_REPORT_MAX_ACTORS = 3
# Quarterly incident-response roundups (Cisco Talos "IR Trends") list the tools and the ransomware seen across a
# quarter's engagements without tying one to the other, so naming both in one is no evidence of use.
# "Qilin operators" and "DeadLock threat actors" name a group by its ransomware or malware; the extractor keeps such
# names whole, and the descriptive-name rule would otherwise list them as unnamed actors.
GROUP_SUFFIX = re.compile(r"\s+(?:ransomware\s+)?(?:threat\s+)?(?:operators?|affiliates?|actors?|attackers?|group|gang)$", re.IGNORECASE)
GENERIC_GROUP_BASES = frozenset({"ransomware", "malware", "threat", "apt", "ecrime", "cybercriminal", "nation state"})
ROUNDUP_TITLE = re.compile(r"\b(ir|incident response) trends\b", re.IGNORECASE)
DEBUT_TITLES = (("actor", "Threat actors"), ("software", "Malware and tools"), ("cve", "CVEs"))


@dataclass(frozen=True)
class Evidence:
    """One quoted relationship from one report."""

    actor: str
    predicate: str
    vendor: str
    published: Optional[date]
    title: str
    url: str
    quote: str
    provenance: Optional[str] = None
    confidence: Optional[float] = None
    article_id: Optional[str] = None
    extraction_id: Optional[str] = None
    relationship_id: Optional[str] = None

    @property
    def named(self) -> bool:
        return not DESCRIPTIVE_ACTOR_NAME.search(self.actor)


@dataclass(frozen=True)
class ReportSource:
    """The current stored report body, separate from relationship evidence."""

    article_id: str
    body: Optional[str]

    @property
    def body_sha256(self) -> Optional[str]:
        return sha256(self.body.encode("utf-8")).hexdigest() if self.body is not None else None


@dataclass(frozen=True)
class QuoteReceipt:
    status: Literal["exact", "not_found", "empty", "unavailable"]
    span: Optional[tuple[int, int]] = None


@dataclass(frozen=True)
class SourceContext:
    text: str
    span: tuple[int, int]
    anchor: str
    omitted_before: bool
    omitted_after: bool


def quote_receipt(quote: str, source: Optional[ReportSource]) -> QuoteReceipt:
    """Check the complete stored quote without normalizing punctuation, whitespace, or case."""
    if not quote.strip():
        return QuoteReceipt("empty")
    if source is None or not source.body:
        return QuoteReceipt("unavailable")
    start = source.body.find(quote)
    return QuoteReceipt("exact", (start, start + len(quote))) if start >= 0 else QuoteReceipt("not_found")


def report_context(
    rows: list[Evidence], source: Optional[ReportSource], object_: str, subject: str,
) -> tuple[SourceContext, ...]:
    """At most two separately quoted body spans sharing a 600-character source-text budget."""
    if source is None or not source.body:
        return ()
    body = source.body
    anchor = next((r.span for e in rows if (r := quote_receipt(e.quote, source)).span), None)
    label = "matched quote"
    if anchor is None:
        start = body.find(object_) if object_ else -1
        if start >= 0:
            anchor, label = (start, start + len(object_)), "context only; literal item mention"
    actor_span = next(((pos, pos + len(name)) for name in dict.fromkeys([*(e.actor for e in rows), subject])
                       if name and (pos := body.find(name)) >= 0), None)
    if anchor is None:
        anchor, label = actor_span, "context only; literal actor-name mention"
    if anchor is None:
        return ()

    def window(span: tuple[int, int], budget: int, name: str) -> SourceContext:
        start = max(0, span[0] - max(0, budget - (span[1] - span[0])) // 2)
        end = min(len(body), start + budget)
        start = max(0, end - budget)
        return SourceContext(body[start:end], (start, end), name, start > 0, end < len(body))

    first = window(anchor, CONTEXT_CHARS, label)
    if actor_span and not (first.span[0] <= actor_span[0] and actor_span[1] <= first.span[1]):
        first = window(anchor, 400, label)
        actor = window(actor_span, CONTEXT_CHARS - len(first.text), "actor-name context, not attribution verification")
        if max(first.span[0], actor.span[0]) <= min(first.span[1], actor.span[1]):
            start, end = min(first.span[0], actor.span[0]), max(first.span[1], actor.span[1])
            return (SourceContext(body[start:end], (start, end), label + "; actor-name context, not attribution verification",
                                  start > 0, end < len(body)),)
        return first, actor
    return (first,)


@dataclass(frozen=True)
class Report:
    published: Optional[date]
    vendor: str
    title: str
    url: str
    actors: tuple[str, ...]
    ransomware: tuple[str, ...] = ()


@dataclass(frozen=True)
class Debut:
    """The first report in the whole corpus to mention an actor, a piece of software, or a CVE."""

    kind: str  # one of the DEBUT_TITLES keys
    name: str
    published: date
    vendor: str
    url: str


EXECUTABLE_EXTENSIONS = ("exe", "dll", "sys", "bat", "ps1", "msi", "scr")
EXECUTABLE_SUFFIX = re.compile(rf"\.(?:{'|'.join(EXECUTABLE_EXTENSIONS)})$")
ATTACK_ID = re.compile(r"[gs]\d{4}")  # ATT&CK lists an item's own number among its names
# Names that ATT&CK gives one malware and reports also use for another: Aurora Stealer, LV ransomware, Tick's Snake,
# Mint Sandstorm's Soldier, Viper C2.
SHARED_SOFTWARE_NAMES = {"aurora", "lv", "snake", "soldier", "viper"}
# Words reports append to a family name ("PupyRAT", "MultiLayer Wiper", "Mythic C2"), compared without spaces.
FAMILY_TYPE_WORDS = "ransomware|framework|backdoor|webshell|stealer|loader|malware|trojan|implant|wiper|rat|c2"
# "3", "v2", "2.0"; not "0065", which is an actor number ("Hive0065").
FAMILY_VERSION = r"v?[1-9]\d?(?:\.\d+)*"


def _family_base(name: str) -> Optional[str]:
    """The compact name without a trailing type word written as its own word ("multilayer wiper", not "photoloader").

    None for a CVE or a base too short to stand alone.
    """
    base = re.sub(r"[ -]", "", re.sub(rf"[ -](?:{FAMILY_TYPE_WORDS})$", "", name))
    return None if name.startswith("cve") or len(base) < 4 else base


def _same_family(base: str, compact: str) -> bool:
    """The base name with a type word, a version, or both. A base that already ends in a digit keeps its version."""
    version = "" if base[-1].isdigit() else f"(?:{FAMILY_VERSION})?"
    return re.fullmatch(rf"{re.escape(base)}(?:{FAMILY_TYPE_WORDS})?{version}(?:{FAMILY_TYPE_WORDS})?", compact) is not None


def _when(value: Optional[date]) -> str:
    return value.isoformat() if value else "undated"


def _clip(text: str, limit: int = QUOTE_CHARS, around: str = "") -> str:
    """Quote at most `limit` characters, starting a little before `around` when it would otherwise be cut off."""
    text = " ".join(str(text or "").split())
    if not text:
        return "(no quote)"
    if len(text) <= limit:
        return f'"{text}"'
    found = text.lower().find(around.lower()) if around else -1
    if found + len(around) > limit - 3:
        start = max(0, found - limit // 3)
        return f'"...{text[start : start + limit - 6].strip()}..."'
    return f'"{text[: limit - 3].rstrip()}..."'


def _since(since: Optional[date]) -> str:
    return f" since {since.isoformat()}" if since else ""


def group_base(actor: str) -> Optional[str]:
    """The name in front of a group word ("Qilin" in "Qilin operators"), or None when nothing specific is left."""
    match = GROUP_SUFFIX.search(actor)
    base = actor[: match.start()].strip() if match else ""
    if not base or DESCRIPTIVE_ACTOR_NAME.search(base) or normalize_name(base) in GENERIC_GROUP_BASES:
        return None
    return base


def name_groups(connection: sqlite3.Connection, evidence: list[Evidence]) -> list[Evidence]:
    """Rename "<name> operators"-style actors to the actor cluster or malware family OPTIC knows by that name."""
    bases = {e.actor: group_base(e.actor) for e in evidence if not e.named}
    wanted = sorted({normalize_name(b) for b in bases.values() if b})
    if not wanted:
        return evidence
    rows = query(
        connection,
        """
        select u.n, coalesce(
            (select c.cluster_name from entities e join actor_clusters c on c.entity_id = e.entity_id
             where e.entity_type = 'threat_actor' and e.normalized_name = u.n limit 1),
            (select c.cluster_name from entity_aliases a join actor_clusters c on c.entity_id = a.entity_id
             where a.normalized_alias_name = u.n limit 1),
            (select e.canonical_name from entities e where e.entity_type = 'malware' and e.normalized_name = u.n limit 1)) known
        from (select value n from json_each(?1)) u
        """,
        wanted,
    )
    known = {r["n"]: r["known"] for r in rows if r["known"]}
    renamed = []
    for e in evidence:
        base = bases.get(e.actor)
        name = known.get(normalize_name(base)) if base else None
        renamed.append(replace(e, actor=name) if name else e)
    return renamed


def _evidence(rows: Iterable[sqlite3.Row]) -> list[Evidence]:
    evidence = []
    for record in rows:
        row = dict(record)
        confidence = row.get("confidence")
        evidence.append(Evidence(
            actor=row["actor"],
            predicate=row["predicate"],
            vendor=row["vendor"],
            published=row["publication_date"],
            title=row["title"] or "",
            url=row["source_url"],
            quote=row["source_quote"] or "",
            provenance=row.get("provenance"),
            confidence=float(confidence) if confidence is not None else None,
            article_id=row.get("article_id"),
            extraction_id=row.get("extraction_id"),
            relationship_id=row.get("relationship_id"),
        ))
    return evidence


def close_names(connection: sqlite3.Connection, name: str, entity_types: Iterable[str]) -> list[str]:
    """Up to five entity names containing the whole query or one of its words, ignoring spaces; whole matches first."""
    normalized = normalize_name(name)
    rows = query(
        connection,
        """
        with names as (
            select e.canonical_name, replace(e.normalized_name, ' ', '') key from entities e
            where e.entity_type in (select value from json_each(?3))
            union all
            select e.canonical_name, replace(a.normalized_alias_name, ' ', '') from entity_aliases a
            join entities e on e.entity_id = a.entity_id
            where e.entity_type in (select value from json_each(?3)) and a.alias_type <> 'binary_name')
        select canonical_name from names
        where instr(key, ?1) > 0 or exists (select 1 from json_each(?2) w where instr(names.key, w.value) > 0)
        group by canonical_name
        order by max(instr(key, ?1) > 0) desc, min(length(key)), canonical_name collate nocase, canonical_name
        limit 5
        """,
        normalized.replace(" ", ""),
        [w for w in normalized.split() if len(w) >= 4],
        list(entity_types),
    )
    return [r[0] for r in rows]


def _compact(name: str) -> str:
    return re.sub(r"[ -]", "", normalize_name(name))


def spellings(connection: sqlite3.Connection, name: str, others: Iterable[str] = ()) -> list[str]:
    """The normalized name and every stored name that equals it or one of `others` once spaces and hyphens are removed.

    A tool and its executable share spellings: "adfind" and "adfind.exe" each match the names stored for the other.
    A family matches its names with a type word or a version: "pupy" finds "pupyrat", "lockbit" finds "lockbit 3.0".
    `others` match as they are, because "photo" for Derusbi would find "photoloader".
    """
    normalized = normalize_name(name)
    compact = _compact(name)
    stem = EXECUTABLE_SUFFIX.sub("", compact)
    exact = [compact, stem, *(f"{stem}.{extension}" for extension in EXECUTABLE_EXTENSIONS), *map(_compact, others)]
    base = _family_base(EXECUTABLE_SUFFIX.sub("", normalized))
    rows = query(
        connection,
        """
        select n from (
            select normalized_name n from entities
            union select normalized_alias_name from entity_aliases where alias_type <> 'binary_name'
            union select object_normalized_name from article_relationships
            union select normalized_name from article_entity_mentions) stored
        where replace(replace(n, ' ', ''), '-', '') in (select value from json_each(?1))
           or (?2 is not null and substr(replace(replace(n, ' ', ''), '-', ''), 1, length(?2)) = ?2)
        """,
        exact,
        base,
    )
    stored = {r[0]: re.sub(r"[ -]", "", r[0]) for r in rows}
    found = {n for n, c in stored.items() if c in exact or (base and _same_family(base, c))}
    return sorted({normalized, *found})


def attack_software_names(connection: sqlite3.Connection, name: str) -> list[str]:
    """The other names that ATT&CK gives the malware or tool called `name`: "blackcat" gives "alphv" and "noberus".

    A name that ATT&CK gives to several malware families or tools stands for none of them, and neither does a name that
    unrelated malware also has.
    """
    stem = EXECUTABLE_SUFFIX.sub("", _compact(name))
    rows = query(
        connection,
        """
        with software as (
            select e.entity_id, e.normalized_name, a.normalized_alias_name from entities e
            join entity_aliases a on a.entity_id = e.entity_id and a.alias_type = 'attack_alias'
            where e.entity_type in ('malware', 'tool')),
        names as (
            select entity_id, normalized_name n from software
            union select entity_id, normalized_alias_name from software),
        single as (select n from names group by n having count(*) = 1)
        select distinct other.n from names asked join names other on other.entity_id = asked.entity_id
        where replace(replace(asked.n, ' ', ''), '-', '') in (select value from json_each(?1))
          and asked.n in (select n from single) and other.n in (select n from single)
        """,
        sorted({_compact(name), stem, f"{stem}.exe", _family_base(normalize_name(name)) or stem}),
    )
    return sorted(n for (n,) in rows if _compact(n) != _compact(name) and not ATTACK_ID.fullmatch(n) and n not in SHARED_SOFTWARE_NAMES)


def software_names(connection: sqlite3.Connection, name: str) -> tuple[list[str], list[str]]:
    """(every stored name to search for `name`, the other names among them that only ATT&CK ties to it)."""
    others = attack_software_names(connection, name)
    return spellings(connection, name, others), others


def _suggest(names: list[str]) -> str:
    return f" Close names: {', '.join(names)}." if names else ""


def actor_brief(connection: sqlite3.Connection, actor: str, since: Optional[date] = None, limit: int = LIST_LIMIT) -> str:
    try:
        return render_markdown(build_actor_brief(connection, actor, since), limit)
    except LookupError:
        return f"No threat actor named {actor!r} in OPTIC.{_suggest(close_names(connection, actor, ['threat_actor']))}\n"


def fetch_users(connection: sqlite3.Connection, names: list[str], since: Optional[date] = None) -> list[Evidence]:
    rows = query(
        connection,
        """
        with target as (
            select e.entity_id from entities e where e.normalized_name in (select value from json_each(?1))
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name in (select value from json_each(?1)) and a.alias_type <> 'binary_name')
        select coalesce(c.cluster_name, s.canonical_name, r.subject_name) actor, r.predicate,
               a.vendor, a.publication_date, a.title, a.source_url, r.source_quote
        from article_relationships r
        join preferred_article_extractions p on p.extraction_id = r.extraction_id
        join articles a on a.article_id = r.article_id
        left join entities s on s.entity_id = r.subject_entity_id
        left join actor_clusters c on c.entity_id = r.subject_entity_id
        where r.subject_type = 'threat_actor' and r.predicate in (select value from json_each(?3))
          and (r.object_entity_id in (select entity_id from target) or r.object_normalized_name in (select value from json_each(?1)))
          and (?2 is null or a.publication_date >= ?2)
        order by a.publication_date desc nulls last
        """,
        names,
        since,
        list(USE_PREDICATES),
    )
    return name_groups(connection, _evidence(rows))


def fetch_ransomware_users(connection: sqlite3.Connection, names: list[str], since: Optional[date] = None) -> list[Evidence]:
    """Links whose subject is ransomware the same report types as ransomware ("Cerber exploits CVE-2021-22205"). The
    report may also name groups elsewhere; this only says the ransomware is the link's subject."""
    rows = query(
        connection,
        """
        with target as (
            select e.entity_id from entities e where e.normalized_name in (select value from json_each(?1))
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name in (select value from json_each(?1)) and a.alias_type <> 'binary_name')
        select coalesce(s.canonical_name, r.subject_name) actor, r.predicate,
               a.vendor, a.publication_date, a.title, a.source_url, r.source_quote
        from article_relationships r
        join preferred_article_extractions p on p.extraction_id = r.extraction_id
        join articles a on a.article_id = r.article_id
        left join entities s on s.entity_id = r.subject_entity_id
        where r.subject_type = 'malware' and r.predicate in (select value from json_each(?3))
          and (r.object_entity_id in (select entity_id from target) or r.object_normalized_name in (select value from json_each(?1)))
          and (?2 is null or a.publication_date >= ?2)
          and exists (select 1 from article_entity_mentions m
                      where m.extraction_id = r.extraction_id and m.entity_type = 'malware'
                        and m.normalized_name = r.subject_normalized_name
                        and json_extract(m.attributes_json, '$.malware_type.value') = 'ransomware')
        order by a.publication_date desc nulls last
        """,
        names,
        since,
        list(USE_PREDICATES),
    )
    return _evidence(rows)


def fetch_comentions(
    connection: sqlite3.Connection, names: list[str], since: Optional[date] = None, actor_ids: Optional[list[str]] = None
) -> list[Evidence]:
    """Named primary actors of reports that mention one of `names`, one row per actor and report, quoting a sentence
    that names it. `actor_ids` keeps only those actor entities. Incident-response roundups are skipped.

    Weaker than a relationship: the report names both, but no link between them was extracted.
    """
    rows = query(
        connection,
        """
        with target as (
            select e.entity_id from entities e where e.normalized_name in (select value from json_each(?1))
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name in (select value from json_each(?1)) and a.alias_type <> 'binary_name'),
        mentioned as (
            select m.article_id, m.extraction_id, m.source_quote,
                   row_number() over (
                       partition by m.article_id
                       order by instr(lower(m.source_quote), lower(m.raw_name)) > 0 desc nulls first,
                                length(m.source_quote) desc nulls first
                   ) as rank
            from article_entity_mentions m
            join preferred_article_extractions p on p.extraction_id = m.extraction_id and p.article_id = m.article_id
            where m.entity_type <> 'threat_actor' and (m.entity_id in (select entity_id from target) or m.normalized_name in (select value from json_each(?1))))
        select distinct coalesce(c.cluster_name, e.canonical_name) actor, 'named in the same report' predicate,
               a.vendor, a.publication_date, a.title, a.source_url, t.source_quote
        from mentioned t
        join article_entity_mentions am
          on am.extraction_id = t.extraction_id and am.article_id = t.article_id
         and am.entity_type = 'threat_actor' and am.mention_role = 'primary'
        join entities e on e.entity_id = am.entity_id
        left join actor_clusters c on c.entity_id = am.entity_id
        join articles a on a.article_id = t.article_id
        where t.rank = 1 and (?2 is null or a.publication_date >= ?2)
          and (?3 is null or am.entity_id in (select value from json_each(?3)))
        order by a.publication_date desc nulls last
        """,
        names,
        since,
        actor_ids,
    )
    return [e for e in name_groups(connection, _evidence(rows)) if e.named and not ROUNDUP_TITLE.search(e.title)]


def fetch_mentioning_reports(connection: sqlite3.Connection, names: list[str], since: Optional[date] = None) -> list[Report]:
    """Every report that mentions one of `names`, with the named primary actors and the ransomware of each."""
    rows = query(
        connection,
        """
        with target as (
            select e.entity_id from entities e where e.normalized_name in (select value from json_each(?1))
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name in (select value from json_each(?1)) and a.alias_type <> 'binary_name'),
        mentioned as (
            select distinct m.article_id, m.extraction_id
            from article_entity_mentions m
            join preferred_article_extractions p on p.extraction_id = m.extraction_id and p.article_id = m.article_id
            where m.entity_type <> 'threat_actor' and (m.entity_id in (select entity_id from target) or m.normalized_name in (select value from json_each(?1))))
        select a.publication_date, a.vendor, a.title, a.source_url,
               json_group_array(distinct coalesce(c.cluster_name, e.canonical_name))
                   filter (where coalesce(c.cluster_name, e.canonical_name) is not null) actors,
               json_group_array(distinct rm.raw_name) filter (where rm.raw_name is not null) ransomware
        from mentioned t
        join articles a on a.article_id = t.article_id
        left join article_entity_mentions am
               on am.extraction_id = t.extraction_id and am.article_id = t.article_id
              and am.entity_type = 'threat_actor' and am.mention_role = 'primary'
        left join entities e on e.entity_id = am.entity_id
        left join actor_clusters c on c.entity_id = am.entity_id
        left join article_entity_mentions rm
               on rm.extraction_id = t.extraction_id and rm.article_id = t.article_id
              and rm.entity_type = 'malware' and json_extract(rm.attributes_json, '$.malware_type.value') = 'ransomware'
        where ?2 is null or a.publication_date >= ?2
        group by a.article_id
        """,
        names,
        since,
    )
    return [
        Report(r["publication_date"], r["vendor"], r["title"] or "", r["source_url"],
               tuple(sorted((n for n in json.loads(r["actors"]) if not DESCRIPTIVE_ACTOR_NAME.search(n)), key=str.lower)),
               tuple(sorted(json.loads(r["ransomware"]), key=str.lower)))
        for r in rows
    ]


def fetch_longer_names(connection: sqlite3.Connection, name: str, spelled: list[str]) -> list[str]:
    """Stored software names that extend `name` by a few letters ("pdq deployer" for "pdq deploy"), not counted as it.

    "play" would catch "player", so these are pointed to, never merged.
    """
    compact = _compact(name)
    if len(compact) < 5 or compact.startswith("cve"):
        return []
    rows = query(
        connection,
        """
        select distinct object_normalized_name n from article_relationships
        where object_type in ('malware', 'tool', 'service', 'product')
          and substr(replace(replace(object_normalized_name, ' ', ''), '-', ''), 1, length(?1)) = ?1
          and length(replace(replace(object_normalized_name, ' ', ''), '-', '')) between length(?1) + 1 and length(?1) + 4
        """,
        compact,
    )
    return sorted({r[0] for r in rows} - set(spelled))


def _coverage_lines(name: str, cited: set[str], mentioning: list[Report], shown: int = 5) -> list[str]:
    """How the reports that mention the item divide: cited above, naming actors none of which is tied to it, naming
    no actor but naming ransomware, naming neither."""
    others = sorted((r for r in mentioning if r.url not in cited), key=lambda r: r.published or date.min, reverse=True)
    with_actors = [r for r in others if r.actors]
    ransomware_only = [r for r in others if not r.actors and r.ransomware]
    total = len(cited | {r.url for r in mentioning})
    lines = ["", f"Coverage: {total} reports in OPTIC mention {name}; the lists above cite {len(cited)}."]
    for reports, label, heading in (
        (with_actors, "actors", f"name threat actors, but OPTIC's extraction ties none of them to {name}"),
        (ransomware_only, "ransomware", "name no threat actor but name ransomware"),
    ):
        if not reports:
            continue
        lines.append(f"{len(reports)} more {heading}. Newest first:")
        for r in reports[:shown]:
            names = getattr(r, label)
            more = f" and {len(names) - 6} more" if len(names) > 6 else ""
            extra = f" | ransomware: {', '.join(r.ransomware[:6])}" if label == "actors" and r.ransomware else ""
            lines.append(f"- {_when(r.published)} {r.vendor}: {r.title} <{r.url}> | {label}: {', '.join(names[:6])}{more}{extra}")
        if len(reports) > shown:
            lines.append(f"- and {len(reports) - shown} older reports like these.")
    neither = len(others) - len(with_actors) - len(ransomware_only)
    if neither:
        lines.append(f"{neither} more name neither.")
    lines.append(f"Checking other actor names against {name} searches only these {total} reports.")
    return lines


def weak_links(evidence: list[Evidence], comentions: list[Evidence], max_actors: int = SAME_REPORT_MAX_ACTORS) -> list[Evidence]:
    """Same-report pairs with no extracted link, from reports naming at most `max_actors` actors.

    A report that names many actors (a group roster, a yearly review) says little about which of them used the item.
    """
    linked = {(e.actor, e.url) for e in evidence}
    actors_per_report: dict[str, set[str]] = defaultdict(set)
    for e in comentions:
        actors_per_report[e.url].add(e.actor)
    return [e for e in comentions if (e.actor, e.url) not in linked and len(actors_per_report[e.url]) <= max_actors]


def _ranked_actor_lines(evidence: list[Evidence], limit: int, around: str = "") -> list[str]:
    """One line per named actor, ranked by vendors, then reports, then newest report."""
    by_actor: dict[str, list[Evidence]] = defaultdict(list)
    for e in evidence:
        if e.named:
            by_actor[e.actor].append(e)
    ranked = []
    for actor, rows in by_actor.items():
        dates = [e.published for e in rows if e.published]
        newest = max(rows, key=lambda e: e.published or date.min)
        ranked.append((actor, sorted({e.vendor for e in rows}), len({e.url for e in rows}), dates, newest))
    ranked.sort(key=lambda a: (-len(a[1]), -a[2], -(max(a[3]) if a[3] else date.min).toordinal(), a[0].lower()))
    lines = []
    for actor, actor_vendors, reports, dates, newest in ranked[:limit]:
        span = f"{min(dates).isoformat()} to {max(dates).isoformat()}" if dates else "undated"
        lines.append(
            f"- {actor}: {reports} reports, {len(actor_vendors)} vendors ({', '.join(actor_vendors)}), {span}. "
            f"Newest, {newest.vendor} {_when(newest.published)}: {_clip(newest.quote, around=around)} <{newest.url}>"
        )
    if len(ranked) > limit:
        lines.append(f"- and {len(ranked) - limit} more named actors with fewer vendors or reports (raise limit to list them).")
    return lines


def render_who_uses(
    name: str, evidence: list[Evidence], since: Optional[date] = None, limit: int = 20, weak: list[Evidence] = (),
    mentioning: Optional[list[Report]] = None, longer: list[str] = (), ransomware: list[Evidence] = (),
) -> str:
    vendors = {e.vendor for e in evidence}
    lines = [
        f"{name}: {len({e.actor for e in evidence})} threat actors in {len({e.url for e in evidence})} reports from "
        f"{len(vendors)} vendors use, deploy, exploit, or abuse it{_since(since)}. Named actors ranked by vendors, then reports."
    ]
    lines += _ranked_actor_lines(evidence, limit)

    unnamed = [e for e in evidence if not e.named]
    if unnamed:
        descriptions = sorted({e.actor for e in unnamed}, key=str.lower)
        examples = ", ".join(f'"{d}"' for d in descriptions[:3])
        lines.append(
            f"- Unnamed actors ({len(descriptions)} descriptions such as {examples}): "
            f"{len({e.url for e in unnamed})} reports from {len({e.vendor for e in unnamed})} vendors."
        )

    linked = {e.actor for e in evidence}
    ransomware = [e for e in ransomware if normalize_name(e.actor) not in {normalize_name(a) for a in linked}]
    if ransomware:
        lines += [
            "",
            f"Ransomware named as the one acting: {len({e.actor for e in ransomware})} ransomware families the reports name "
            f"as the subject that used or exploited {name}.",
        ]
        lines += _ranked_actor_lines(ransomware, limit)
    weak = [e for e in weak if e.actor not in linked]
    if weak:
        lines += [
            "",
            f"Weaker: {len({e.actor for e in weak})} more named actors appear in the same report as {name} "
            f"({len({e.url for e in weak})} reports naming at most {SAME_REPORT_MAX_ACTORS} actors), but no link between "
            "them was extracted. The quote is the report's sentence about the item; read it before relying on the pair.",
        ]
        lines += _ranked_actor_lines(weak, limit, around=name)
    if mentioning is not None:
        lines += _coverage_lines(name, {e.url for e in (*evidence, *weak, *ransomware)}, mentioning)
    if longer:
        lines += ["", f"Also stored under longer names: {', '.join(longer)}. Ask for one by name to include its reports."]
    return "\n".join(lines) + "\n"


def _also_searched(others: list[str]) -> str:
    return f" Reports under ATT&CK's other names for it are included: {', '.join(others)}." if others else ""


def who_uses(connection: sqlite3.Connection, name: str, since: Optional[date] = None, limit: int = 20) -> str:
    names, others = software_names(connection, name)
    item = {_compact(n) for n in [name, *names]}
    # "LockBit deploys LockBit": the item is not one of its own users.
    evidence = [e for e in fetch_users(connection, names, since) if _compact(e.actor) not in item]
    weak = weak_links(evidence, fetch_comentions(connection, names, since))
    ransomware = fetch_ransomware_users(connection, names, since)
    if not evidence and not weak and not ransomware:
        suggestions = close_names(connection, name, ["malware", "tool", "service", "cve", "product", "platform"])
        longer = fetch_longer_names(connection, name, names)
        hint = f" Also stored under longer names: {', '.join(longer)}. Ask for one by name to include its reports." if longer else ""
        return f"No threat actor uses {name!r} in OPTIC{_since(since)}.{_suggest(suggestions)}{hint}{_also_searched(others)}\n"
    return render_who_uses(name, evidence, since, limit, weak, fetch_mentioning_reports(connection, names, since),
                           fetch_longer_names(connection, name, names), ransomware) + (_also_searched(others).lstrip() + "\n" if others else "")


def fetch_reports(connection: sqlite3.Connection, since: date, vendor: Optional[str] = None) -> list[Report]:
    rows = query(
        connection,
        """
        select a.publication_date, a.vendor, a.title, a.source_url,
               json_group_array(distinct coalesce(c.cluster_name, e.canonical_name))
                   filter (where coalesce(c.cluster_name, e.canonical_name) is not null) actors
        from articles a
        join preferred_article_extractions p on p.article_id = a.article_id
        left join article_entity_mentions m
               on m.extraction_id = p.extraction_id and m.entity_type = 'threat_actor' and m.mention_role = 'primary'
        left join entities e on e.entity_id = m.entity_id
        left join actor_clusters c on c.entity_id = m.entity_id
        where a.publication_date >= ?1 and (?2 is null or a.vendor like '%' || ?2 || '%')
        group by a.article_id
        order by a.publication_date desc, a.vendor, a.title
        """,
        since,
        vendor,
    )
    return [
        Report(r["publication_date"], r["vendor"], r["title"] or "", r["source_url"],
               tuple(sorted((n for n in json.loads(r["actors"]) if not DESCRIPTIVE_ACTOR_NAME.search(n)), key=str.lower)))
        for r in rows
    ]


def fetch_debuts(connection: sqlite3.Connection, since: date, vendor: Optional[str] = None) -> list[Debut]:
    """Items whose earliest mention in any preferred extraction is on or after `since`.

    Actors are keyed by cluster. Software is keyed by normalized name across malware, tool, service, product, and
    platform entities, so Google Chrome seen as a service in 2024 does not debut when one report types it as malware;
    only names typed malware or tool somewhere are listed. An item seen in an undated report never counts as new.
    With `vendor`, only items that vendor reported in the window are kept.
    """
    rows = query(
        connection,
        """
        with report_dates as materialized (
            select article_id, publication_date, vendor, source_url from articles
        ), appearances as materialized (
            select case m.entity_type when 'threat_actor' then 'actor' when 'cve' then 'cve' else 'software' end kind,
                   case when m.entity_type = 'threat_actor' then coalesce(c.cluster_entity_id, e.entity_id)
                        else e.normalized_name end key,
                   m.entity_type in ('malware', 'tool') malware_or_tool,
                   coalesce(c.cluster_name, e.canonical_name) name,
                   a.publication_date, a.vendor, a.source_url
            from article_entity_mentions m
            join preferred_article_extractions p on p.extraction_id = m.extraction_id
            join entities e on e.entity_id = m.entity_id
            join report_dates a on a.article_id = m.article_id
            left join actor_clusters c on c.entity_id = m.entity_id
            where m.entity_type in ('threat_actor', 'malware', 'tool', 'service', 'product', 'platform', 'cve')
        ), debuts as (
            select kind, key from appearances group by kind, key
            having min(publication_date) >= ?1 and count(*) = count(publication_date)
               and (kind <> 'software' or max(malware_or_tool))
               and (?2 is null or max(vendor like '%' || ?2 || '%'))
        ), ranked as (
            select kind, key, name, publication_date, vendor, source_url,
                   row_number() over (partition by kind, key order by publication_date, vendor) as rank
            from appearances where (kind, key) in (select kind, key from debuts)
        )
        select kind, name, publication_date, vendor, source_url
        from ranked where rank = 1 order by kind, key
        """,
        since,
        vendor,
    )
    return [
        Debut(r["kind"], r["name"], r["publication_date"], r["vendor"], r["source_url"])
        for r in rows
        if r["kind"] != "actor" or not DESCRIPTIVE_ACTOR_NAME.search(r["name"])
    ]


def render_whats_new(since: date, reports: list[Report], debuts: list[Debut], vendor: Optional[str] = None, limit: int = 40) -> str:
    scope = f" by vendors matching {vendor!r}" if vendor else ""
    if not reports:
        lines = [f"No reports published on or after {since.isoformat()}{scope}."]
    else:
        lines = [f"{len(reports)} reports published on or after {since.isoformat()}{scope}, newest first:"]
        for r in reports[:limit]:
            actors = f" | actors: {', '.join(r.actors)}" if r.actors else ""
            lines.append(f"- {_when(r.published)} {r.vendor}: {r.title} <{r.url}>{actors}")
        if len(reports) > limit:
            lines.append(f"- and {len(reports) - limit} older reports in the window (raise limit to list them).")
    counts = ", ".join(f"{sum(d.kind == kind for d in debuts)} {title.lower()}" for kind, title in DEBUT_TITLES)
    lines += ["", f"First reported in this window, with no earlier mention anywhere in OPTIC: {counts}. By first report:"]
    by_report: dict[tuple[date, str, str], list[Debut]] = defaultdict(list)
    for d in debuts:
        by_report[(d.published, d.vendor, d.url)].append(d)
    ordered = sorted(by_report.items(), key=lambda kv: kv[0], reverse=True)
    for (published, vendor_name, url), items in ordered[:limit]:
        parts = []
        for kind, title in DEBUT_TITLES:
            names = sorted((d.name for d in items if d.kind == kind), key=str.lower)
            if names:
                parts.append(f"{title.lower()} {', '.join(names)}")
        lines.append(f"- {published.isoformat()} {vendor_name} <{url}>: {'; '.join(parts)}")
    if len(ordered) > limit:
        lines.append(f"- and {len(ordered) - limit} older reports (raise limit to list them).")
    return "\n".join(lines) + "\n"


def whats_new(connection: sqlite3.Connection, since: date, vendor: Optional[str] = None, limit: int = 40) -> str:
    reports = fetch_reports(connection, since, vendor)
    debuts = fetch_debuts(connection, since, vendor) if reports else []
    return render_whats_new(since, reports, debuts, vendor, limit)


def _subject_ids(connection: sqlite3.Connection, subject: str) -> list[str]:
    """Every member of the actor cluster when the subject is an actor, else the entities with that name or alias."""
    try:
        _, members = _members(connection, find_cluster(connection, subject))
        return [m[0] for m in members]
    except LookupError:
        rows = query(
            connection,
            """
            select e.entity_id from entities e where e.normalized_name = ?1
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name = ?1 and a.alias_type <> 'binary_name'
            """,
            normalize_name(subject),
        )
        return [r[0] for r in rows]


def fetch_claims(connection: sqlite3.Connection, subject_ids: list[str], subject: str, objects: list[str]) -> list[Evidence]:
    rows = query(
        connection,
        """
        with obj as (
            select e.entity_id from entities e where e.normalized_name in (select value from json_each(?3))
            union select a.entity_id from entity_aliases a
            where a.normalized_alias_name in (select value from json_each(?3)) and a.alias_type <> 'binary_name')
        select r.subject_name actor, r.predicate, a.vendor, a.publication_date, a.title, a.source_url, r.source_quote,
               r.provenance, r.confidence, r.article_id, r.extraction_id, r.relationship_id
        from article_relationships r
        join preferred_article_extractions p on p.extraction_id = r.extraction_id and p.article_id = r.article_id
        join articles a on a.article_id = r.article_id
        where (r.subject_entity_id in (select value from json_each(?1)) or r.subject_normalized_name = ?2)
          and (r.object_entity_id in (select entity_id from obj) or r.object_normalized_name in (select value from json_each(?3)))
        order by a.publication_date desc nulls last, a.vendor, r.predicate
        """,
        subject_ids,
        normalize_name(subject),
        objects,
    )
    return _evidence(rows)


def fetch_report_sources(connection: sqlite3.Connection, urls: Iterable[str]) -> dict[str, ReportSource]:
    """Read each current stored report body once, only for URLs in the claim result."""
    wanted = sorted(set(urls))
    if not wanted:
        return {}
    rows = query(
        connection,
        """select article_id, source_url, body_text from articles
           where source_url in (select value from json_each(?1))""",
        wanted,
    )
    return {r["source_url"]: ReportSource(r["article_id"], r["body_text"]) for r in rows}


def render_claim_evidence(
    subject: str, object_: str, evidence: list[Evidence], weak: list[Evidence] = (),
    sources: Optional[dict[str, ReportSource]] = None,
) -> str:
    by_report: dict[str, list[Evidence]] = defaultdict(list)
    for e in evidence:
        by_report[e.url].append(e)
    vendors = {e.vendor for e in evidence}
    sources = sources or {}
    lines = [f"{len(by_report)} reports from {len(vendors)} vendors contain stored links between {subject} and {object_}.",
             "Counts describe extracted links. Provenance and extractor confidence are not independent semantic verification. "
             "Quote status checks text against the current stored report body, not the live web page."]

    def quote_lines(e: Evidence, co_mention: bool = False) -> list[str]:
        receipt = quote_receipt(e.quote, sources.get(e.url))
        status = {
            "exact": "exact (full stored quote found verbatim in current body)",
            "not_found": "not_found (stored quote unverified; no exact match in current body)",
            "empty": "empty (no stored quote to verify)",
            "unavailable": "unavailable (stored quote unverified; current report body unavailable)",
        }[receipt.status]
        shown = f'"{e.quote[:QUOTE_CHARS]}"' if e.quote else "(no quote)"
        if len(e.quote) > QUOTE_CHARS:
            shown += " [stored quote clipped; status checks full quote]"
        prefix = "" if co_mention else f"{e.actor} {e.predicate}: "
        strength = "co-mention only; no extracted link" if co_mention else f"extracted {e.provenance or 'unknown'}"
        if not co_mention and e.confidence is not None:
            strength += f"; extractor confidence {e.confidence:.3f}"
        return [f"  {prefix}{shown}", f"  Strength: {strength}. Quote status: {status}."]

    def context_lines(rows: list[Evidence]) -> list[str]:
        source = sources.get(rows[0].url)
        if source is None or not source.body:
            return ["  Source context unavailable: current report body unavailable."]
        contexts = report_context(rows, source, object_, subject)
        result = []
        for context in contexts:
            result.append(f"  Source context ({context.anchor}; exact body passage):")
            if context.omitted_before:
                result.append("  [context omitted before]")
            result.append(f'"{context.text}"')
            if context.omitted_after:
                result.append("  [context omitted after]")
        if source and source.body:
            if not contexts:
                result.append("  Source context unavailable: no exact quote or literal item/actor-name mention found.")
            if not any(name and name in source.body for name in [*(e.actor for e in rows), subject]):
                result.append("  Actor-name context unavailable: no literal stored actor name or queried subject found.")
        return result

    for url, rows in by_report.items():
        first = rows[0]
        lines.append(f"- {_when(first.published)} {first.vendor}: {first.title} <{url}>")
        seen = set()
        for e in rows:
            key = (e.actor, e.predicate, e.quote, e.provenance, e.confidence)
            if key not in seen:
                seen.add(key)
                lines += quote_lines(e)
        lines += context_lines(rows)

    weak_reports = {e.url: e for e in weak if e.url not in by_report}
    if weak_reports:
        lines += [
            "",
            f"Weaker: {len(weak_reports)} more reports from {len({e.vendor for e in weak_reports.values()})} vendors name "
            f"{subject} as a main actor and mention {object_}, but no link between them was extracted. "
            "These co-mentions do not count as support for the link.",
        ]
        for url, e in weak_reports.items():
            lines.append(f"- {_when(e.published)} {e.vendor}: {e.title} <{url}>")
            lines += quote_lines(e, co_mention=True)
            lines += context_lines([e])
    return "\n".join(lines) + "\n"


def claim_evidence(connection: sqlite3.Connection, subject: str, object_: str) -> str:
    subject_ids = _subject_ids(connection, subject)
    objects, others = software_names(connection, object_)
    evidence = fetch_claims(connection, subject_ids, subject, objects)
    weak = fetch_comentions(connection, objects, actor_ids=subject_ids) if subject_ids else []
    if not evidence and not weak:
        return f"No stored link or qualifying co-mention in OPTIC connects {subject} to {object_}.{_also_searched(others)}\n"
    sources = fetch_report_sources(connection, (e.url for e in (*evidence, *weak)))
    return render_claim_evidence(subject, object_, evidence, weak, sources) + (_also_searched(others).lstrip() + "\n" if others else "")


PERIODS = ("year", "quarter")
# U+00A0, U+2010, and U+2011 are the no-break space, the hyphen, and the no-break hyphen, which web pages also use.
NAME_SEPARATOR = r"[\s\u00a0\u2010\u2011_-]+"


@dataclass(frozen=True)
class Hit:
    """One report about an item: `named` when its text or an extracted mention has the name itself, not only another name
    of the same actor; `extracted` when the extractor recorded the item; `linked` when an extracted relationship involves it."""

    name: str
    article_id: str
    published: Optional[date]
    vendor: str
    named: bool
    extracted: bool
    linked: bool


def _period(day: date, by: str) -> str:
    return str(day.year) if by == "year" else f"{day.year}-Q{(day.month - 1) // 3 + 1}"


def _name_words(names: Iterable[str]) -> list[list[str]]:
    """The words of each name; a name of separators alone ("-") is one word."""
    return [[w for w in re.split(NAME_SEPARATOR, n) if w] or [n] for n in sorted({n.lower() for n in names}) if n]


def _name_pattern(words: list[list[str]]) -> str:
    """Matches any of the names as a whole word, with spaces, hyphens, and underscores interchangeable."""
    return rf"(?<!\w)(?:{'|'.join(NAME_SEPARATOR.join(map(re.escape, w)) for w in words)})(?!\w)"


def fetch_hits(connection: sqlite3.Connection, name: str, since: Optional[date] = None) -> list[Hit]:
    spelled = spellings(connection, name)
    words = _name_words([name, *spelled])
    pattern = re.compile(_name_pattern(words), re.IGNORECASE)
    rows = query(
        connection,
        """
        with ids as (select value entity_id from json_each(?1)),
             names as (select value name from json_each(?2)),
             recorded as materialized (
                 select m.article_id, m.extraction_id, max(m.normalized_name in (select name from names)) own_name
                 from article_entity_mentions m
                 where m.entity_id in (select entity_id from ids)
                    or m.normalized_name in (select name from names)
                 group by m.article_id, m.extraction_id
             )
        select a.article_id, a.publication_date, a.vendor, a.title, a.body_text, m.own_name,
               exists (select 1 from article_relationships r
                       where r.extraction_id = p.extraction_id
                         and (r.subject_entity_id in (select entity_id from ids)
                              or r.object_entity_id in (select entity_id from ids)
                              or r.subject_normalized_name in (select name from names)
                              or r.object_normalized_name in (select name from names))) linked
        from articles a
        join preferred_article_extractions p on p.article_id = a.article_id
        left join recorded m on m.extraction_id = p.extraction_id and m.article_id = p.article_id
        where (?3 is null or a.publication_date >= ?3)
          and (m.article_id is not null
               or exists (select 1 from json_each(?4) w where instr(lower(a.title || ' ' || coalesce(a.body_text, '')), w.value) > 0))
        """,
        _subject_ids(connection, name),
        spelled,
        since,
        sorted({max(w, key=len) for w in words}),
    )
    hits = []
    for r in rows:
        extracted = r["own_name"] is not None
        named = bool(r["own_name"] or pattern.search(r["title"] or "") or pattern.search(r["body_text"] or ""))
        if named or extracted:
            hits.append(Hit(name, r["article_id"], r["publication_date"], r["vendor"], named, extracted, bool(r["linked"])))
    return hits


def fetch_report_totals(connection: sqlite3.Connection, by: str, since: Optional[date] = None) -> dict[str, int]:
    rows = query(
        connection,
        """
        select a.publication_date from articles a
        join preferred_article_extractions p on p.article_id = a.article_id
        where a.publication_date is not null and (?1 is null or a.publication_date >= ?1)
        """,
        since,
    )
    totals: dict[str, int] = defaultdict(int)
    for r in rows:
        totals[_period(r["publication_date"], by)] += 1
    return totals


def render_report_counts(names: list[str], hits: list[Hit], totals: dict[str, int], by: str = "year",
                         since: Optional[date] = None) -> str:
    named = [h for h in hits if h.named]
    reports = {h.article_id: h for h in named}
    extracted = {h.article_id for h in named if h.extracted}
    linked = {h.article_id for h in named if h.linked}
    label = " or ".join(names)
    vendors = {h.vendor for h in reports.values()}
    lines = [
        f"Reports in OPTIC that name {label}{_since(since)}: {len(reports)} reports from {len(vendors)} vendors. "
        "A report counts when its title or text has the name as a word, or when the extractor recorded the name. "
        "'extracted' counts those where the extractor recorded it as an entity, and 'linked' those with an extracted "
        "relationship involving it. When the name is also an ordinary word, such as Play, 'extracted' is the safer number. "
        f"'share' divides by every report OPTIC holds for that {by}, so growth in collection does not read as growth in activity."
    ]
    by_period: dict[str, list[Hit]] = defaultdict(list)
    undated = 0
    for h in reports.values():
        if h.published:
            by_period[_period(h.published, by)].append(h)
        else:
            undated += 1
    for period in sorted(by_period):
        rows = by_period[period]
        per_vendor: dict[str, int] = defaultdict(int)
        for h in rows:
            per_vendor[h.vendor] += 1
        split = ", ".join(f"{v} {n}" for v, n in sorted(per_vendor.items(), key=lambda kv: (-kv[1], kv[0])))
        total = totals.get(period, 0)
        share = f"{len(rows) / total:.1%} of {total}" if total else "no total"
        extracted_here, linked_here = (sum(h.article_id in ids for h in rows) for ids in (extracted, linked))
        lines.append(f"- {period}: {len(rows)} reports, {extracted_here} extracted, {linked_here} linked, share {share}. {split}")
    if undated:
        lines.append(f"- undated: {undated} reports.")
    other_names = Counter(
        _period(h.published, by) if h.published else "undated"
        for h in {h.article_id: h for h in hits if h.article_id not in reports}.values()
    )
    if other_names:
        lines.append("Under other names of the same actor only: " + ", ".join(f"{p} {n}" for p, n in sorted(other_names.items())) + ".")
    if len(names) > 1:
        per_name = ", ".join(f"{n} {len({h.article_id for h in named if h.name == n})}" for n in names)
        lines.append(f"Per name (a report can mention several): {per_name}.")
    return "\n".join(lines) + "\n"


def report_counts(connection: sqlite3.Connection, names: list[str], by: str = "year", since: Optional[date] = None) -> str:
    if by not in PERIODS:
        raise ValueError(f"by must be one of {', '.join(PERIODS)}, got {by!r}")
    hits, missing = [], []
    for name in names:
        found = fetch_hits(connection, name, since)
        hits += found
        if not found:
            missing.append(name)
    note = ""
    if missing:
        suggestions = [f"{n}{_suggest(close_names(connection, n, ['threat_actor', 'malware', 'tool', 'service', 'cve', 'product', 'platform']))}"
                       for n in missing]
        note = f"No report mentions: {'; '.join(suggestions)}\n"
    if not hits:
        return note or "No names given.\n"
    found_names = [n for n in names if n not in missing]
    return render_report_counts(found_names, hits, fetch_report_totals(connection, by, since), by, since) + note
