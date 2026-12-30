"""Entity spelling and public actor naming conventions."""

import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass

DESCRIPTIVE_ACTOR_NAME = re.compile(
    r"\b(unnamed|unidentified|unknown|unattributed|copycat|actors?|operators?|attackers?|attacks?|hackers?"
    r"|adversar(?:y|ies)|affiliates?)\b",
    re.IGNORECASE,
)

_ELEMENTS = (
    "actinium|aluminum|americium|antimony|argon|arsenic|astatine|barium|berkelium|beryllium|bismuth|bohrium|"
    "boron|bromine|cadmium|calcium|californium|carbon|cerium|cesium|chlorine|chromium|cobalt|copernicium|"
    "copper|curium|darmstadtium|dubnium|dysprosium|einsteinium|erbium|europium|fermium|fluorine|francium|"
    "gadolinium|gallium|germanium|gold|hafnium|hassium|helium|holmium|hydrogen|indium|iodine|iridium|iron|"
    "krypton|lanthanum|lawrencium|lead|lithium|lutetium|magnesium|manganese|meitnerium|mendelevium|mercury|"
    "molybdenum|neodymium|neon|neptunium|nickel|niobium|nitrogen|nobelium|osmium|oxygen|palladium|"
    "phosphorus|platinum|plutonium|polonium|potassium|praseodymium|promethium|protactinium|radium|radon|"
    "rhenium|rhodium|roentgenium|rubidium|ruthenium|rutherfordium|samarium|scandium|seaborgium|selenium|"
    "silicon|silver|sodium|strontium|sulfur|tantalum|technetium|tellurium|terbium|thallium|thorium|thulium|"
    "tin|titanium|tungsten|uranium|vanadium|xenon|ytterbium|yttrium|zinc|zirconium"
)

# A vendor is authoritative about equivalences involving a name from its own taxonomy.
NAME_OWNERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Google/Mandiant", re.compile(r"^(apt\d+|unc\d+|fin\d+|temp\.[a-z0-9]+)$|^[a-z]+ (castle|comet|ion|neptune|relic)$")),
    (
        "Microsoft Security",
        re.compile(
            r"^(storm|dev)-\d+$"
            r"|^[a-z]+ (typhoon|blizzard|sandstorm|sleet|tempest|tsunami|flood|dust|hail|cyclone|rain)$"
            rf"|^({_ELEMENTS})$"
        ),
    ),
    (
        "CrowdStrike",
        re.compile(
            r"^(?!hidden lynx$|white lynx$)[a-z0-9]+ (spider|panda|bear|kitten|chollima|jackal|tiger|buffalo|leopard|crane|ocelot|hawk|lynx|wolf|eagle|mantis|bison)$"
        ),
    ),
    ("Unit 42", re.compile(r"^[a-z]+ (taurus|ursa|serpens|pisces|libra|scorpius|draco)$|^white lynx$")),
    ("Cisco Talos", re.compile(r"^uat-?\d+$")),
    ("Sophos", re.compile(r"^(gold|bronze|iron|cobalt|nickel|tin|zinc|platinum|aluminum|copper|tungsten) [a-z]+$")),
)


def name_owner(normalized_name: str) -> str | None:
    for vendor, pattern in NAME_OWNERS:
        if pattern.match(normalized_name):
            return vendor
    return None


def normalize_name(value: str) -> str:
    """Normalize a display name into a stable comparison key."""
    normalized = value.strip().lower()
    normalized = normalized.replace("’", "'")
    normalized = re.sub(r"[^a-z0-9._:+#/@-]+", " ", normalized)
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized.strip()


ATTACK = "ATT&CK"
CROWDSTRIKE_INDEX_URL = "https://www.crowdstrike.com/en-us/adversaries/"
SOPHOS_PROFILES_URL = "https://www.sophos.com/en-us/threat-profiles/"
MICROSOFT_NAMING_URL = "https://learn.microsoft.com/en-us/unified-secops/microsoft-threat-actor-naming"
UNIT42_GROUPS_URL = "https://unit42.paloaltonetworks.com/threat-actor-groups-tracked-by-palo-alto-networks-unit-42/"
GOOGLE_NAMING_URL = "https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system"
CROWDSTRIKE_OLDER = "CrowdStrike older profile"  # profiles that CrowdStrike's index no longer links
DISPLAY_ONLY = {CROWDSTRIKE_OLDER: "CrowdStrike", "Sophos": "Sophos"}  # source -> the vendor it speaks for
# The lists a brief shows, with the page to cite. CrowdStrike and Sophos have a page for each group. MISP is a
# community list that mixes groups more freely, so it is evidence for grouping only.
LIST_PAGES = {
    "CrowdStrike": CROWDSTRIKE_INDEX_URL, CROWDSTRIKE_OLDER: CROWDSTRIKE_INDEX_URL, "Google/Mandiant": GOOGLE_NAMING_URL,
    "Microsoft Security": MICROSOFT_NAMING_URL, "Sophos": SOPHOS_PROFILES_URL, "Unit 42": UNIT42_GROUPS_URL,
    ATTACK: "https://attack.mitre.org/groups/",
}


@dataclass(frozen=True, slots=True)
class NameList:
    """The names that one source publishes as one actor."""

    source: str
    name: str
    names: frozenset[str]


def vendor_of(source: str) -> str:
    return DISPLAY_ONLY.get(source, source)


def list_page(source: str, list_name: str) -> str:
    """The page that publishes the list `list_name` of `source`."""
    page = LIST_PAGES[source]
    if page not in (CROWDSTRIKE_INDEX_URL, SOPHOS_PROFILES_URL):
        return page
    slug = re.sub(r"[^a-z0-9]+", "-", list_name.lower()).strip("-")
    return f"{page}{slug}/" if page == CROWDSTRIKE_INDEX_URL else f"{page}{slug}"


def names_on_lists(lists: Iterable[NameList], own: Collection[str], elsewhere: Collection[str]) -> list[NameList]:
    """The published lists about one group, with the names on them that can stand for it.

    `own` holds the normalized names that lead to the group, `elsewhere` those of other groups. A list is about the group
    when its own name leads there. A name that a source puts on several of its lists stands for none of them.
    """
    lists = [item for item in lists if item.source in LIST_PAGES]
    listings = Counter((vendor_of(item.source), key) for item in lists for key in {normalize_name(name) for name in item.names})
    return [
        NameList(item.source, item.name, frozenset(
            name for name in item.names
            if (key := normalize_name(name)) == normalize_name(item.name) or (listings[vendor_of(item.source), key] == 1 and key not in elsewhere)
        ))
        for item in lists
        if normalize_name(item.name) in own and normalize_name(item.name) not in elsewhere
    ]
