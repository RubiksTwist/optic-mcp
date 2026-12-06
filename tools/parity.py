"""Compare the installed SQLite port with the upstream PostgreSQL tools.

Requires a checkout of the upstream application, its database dependencies, and
read access to the PostgreSQL corpus used to build the SQLite snapshot.

    python tools/parity.py --app-root APP_CHECKOUT --db SNAPSHOT
"""

import argparse
import asyncio
import sys
from dataclasses import dataclass
from datetime import date
from difflib import unified_diff
from pathlib import Path
from time import perf_counter

from optic_mcp import tools
from optic_mcp.database import open_database


@dataclass(frozen=True)
class Case:
    tool: str
    args: tuple

    @property
    def label(self) -> str:
        return f"{self.tool}({', '.join(str(arg) for arg in self.args)})"


NOV_20 = date(2026, 11, 20)
DEC_1 = date(2026, 12, 1)
CASES = (
    Case("actor_brief", ("APT29",)),
    Case("actor_brief", ("Scattered Spider",)),
    Case("actor_brief", ("HURRICANE PANDA",)),
    Case("actor_brief", ("RENAISSANCE SPIDER",)),
    Case("actor_brief", ("Lazarus",)),
    Case("actor_brief", ("Volt Typhoon",)),
    Case("actor_brief", ("Tycoon2FA operators",)),
    Case("actor_brief", ("APT29", date(2024, 1, 1))),
    Case("who_uses", ("Cobalt Strike",)),
    Case("who_uses", ("PlugX",)),
    Case("who_uses", ("Mimikatz",)),
    Case("who_uses", ("CVE-2023-34362",)),
    Case("who_uses", ("NetSupport RAT",)),
    Case("who_uses", ("Cobalt Strike", date(2025, 1, 1), 5)),
    Case("who_uses", ("Example missing tool",)),
    Case("whats_new", (NOV_20,)),
    Case("whats_new", (DEC_1,)),
    Case("whats_new", (NOV_20, "Talos", 10)),
    Case("whats_new", (DEC_1, "Unknown vendor")),
    Case("claim_evidence", ("APT29", "Cobalt Strike")),
    Case("claim_evidence", ("Scattered Spider", "Mimikatz")),
    Case("claim_evidence", ("Mustang Panda", "PlugX")),
    Case("claim_evidence", ("Volt Typhoon", "Mimikatz")),
    Case("claim_evidence", ("Lazarus", "Example missing tool")),
    Case("report_counts", (["Cobalt Strike"],)),
    Case("report_counts", (["APT29", "Midnight Blizzard"], "quarter")),
    Case("report_counts", (["PlugX", "Mimikatz"], "year", date(2024, 1, 1))),
    Case("report_counts", (["Tycoon2FA operators", "NetSupport RAT"],)),
    Case("report_counts", (["CVE-2023-34362", "Example missing tool"],)),
)


async def compare(database: Path, app: Path, show_diff: bool) -> int:
    sys.path.insert(0, str(app / "src"))
    from dotenv import load_dotenv
    from optic.database.connection import connect
    from optic.mcp import tools as upstream

    load_dotenv(app / ".env")
    postgres = await connect()
    differences = 0
    try:
        async with postgres.transaction(isolation="repeatable_read", readonly=True):
            for case in CASES:
                expected = await getattr(upstream, case.tool)(postgres, *case.args)
                start = perf_counter()
                with open_database(database) as sqlite:
                    actual = getattr(tools, case.tool)(sqlite, *case.args)
                elapsed_ms = (perf_counter() - start) * 1_000
                identical = expected == actual
                differences += not identical
                print(f"{'identical' if identical else 'different'} | {elapsed_ms:7.1f} ms | {case.label}", flush=True)
                if show_diff and not identical:
                    sys.stdout.writelines(unified_diff(
                        expected.splitlines(keepends=True),
                        actual.splitlines(keepends=True),
                        fromfile="PostgreSQL",
                        tofile="SQLite",
                    ))
    finally:
        await postgres.close()
    print(f"{len(CASES) - differences}/{len(CASES)} identical; {differences} different", flush=True)
    return int(differences > 0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-root", required=True, type=Path)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--diff", action="store_true", help="Print the unified text diff for each mismatch")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(compare(args.db, args.app_root.resolve(), args.diff)))


if __name__ == "__main__":
    main()
