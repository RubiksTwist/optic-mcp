"""Entity spelling and public actor naming conventions."""

import re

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
    ("Google/Mandiant", re.compile(r"^(apt\d+|unc\d+|fin\d+|temp\.[a-z0-9]+)$")),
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
            r"^[a-z0-9]+ (spider|panda|bear|kitten|chollima|jackal|tiger|buffalo|leopard|crane|ocelot|hawk|lynx|wolf|eagle|mantis|bison)$"
        ),
    ),
    ("Unit 42", re.compile(r"^[a-z]+ (taurus|ursa|serpens|pisces|libra|scorpius)$")),
    ("Cisco Talos", re.compile(r"^uat-?\d+$")),
    ("Sophos", re.compile(r"^(gold|bronze|iron|cobalt|nickel|tin|zinc|platinum|aluminum|copper) [a-z]+$")),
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


CROWDSTRIKE_INDEX_URL = "https://www.crowdstrike.com/en-us/adversaries/"
MICROSOFT_NAMING_URL = "https://learn.microsoft.com/en-us/unified-secops/microsoft-threat-actor-naming"
ALIAS_TYPES = {"CrowdStrike": "crowdstrike_profile", "Microsoft Security": "microsoft_naming"}


def vendor_list_url(alias_type: str, name: str) -> str:
    """The page a vendor-list alias came from: the CrowdStrike profile for that adversary, or Microsoft's table."""
    if alias_type == ALIAS_TYPES["CrowdStrike"]:
        return f"{CROWDSTRIKE_INDEX_URL}{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}/"
    return MICROSOFT_NAMING_URL
