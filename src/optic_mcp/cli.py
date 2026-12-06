"""Command line interface for the OPTIC MCP server."""

import argparse
import lzma
import sqlite3
import zipfile
from pathlib import Path

from .download import download_database


def main() -> None:
    parser = argparse.ArgumentParser(prog="optic-mcp")
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve", help="Run the read-only MCP server over stdio")
    server.add_argument("--db", required=True, type=Path, help="Path to optic-current.sqlite")
    download = commands.add_parser("download", help="Download and verify the latest SQLite release")
    download.add_argument("--dir", default=Path.cwd(), type=Path, help="Destination directory (default: current directory)")
    args = parser.parse_args()

    try:
        if args.command == "download":
            print(download_database(args.dir))
        else:
            from .server import create_server

            create_server(args.db).run("stdio")
    except (OSError, EOFError, ValueError, sqlite3.Error, KeyError, lzma.LZMAError, zipfile.BadZipFile) as error:
        parser.exit(1, f"optic-mcp: {error}\n")
