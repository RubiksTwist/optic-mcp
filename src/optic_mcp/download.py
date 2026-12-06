"""Download and verify the latest public OPTIC database."""

import hashlib
import json
import lzma
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

RELEASE_API = "https://api.github.com/repos/RubiksTwist/opticLab/releases/latest"
DATABASE_NAME = "optic-current.sqlite"
ARCHIVE_NAMES = (DATABASE_NAME + ".xz", DATABASE_NAME + ".zip")
CHUNK_SIZE = 1024 * 1024


class _HTTPSRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _require_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _require_https(url: str) -> None:
    if urlsplit(url).scheme != "https":
        raise ValueError("The release and its assets must be downloaded over HTTPS")


def _get(url: str):
    _require_https(url)
    request = Request(url, headers={"User-Agent": "optic-mcp"})
    return build_opener(_HTTPSRedirects()).open(request, timeout=60)


def _checksum(lines: str, filename: str) -> str:
    for line in lines.splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if match and match[2] == filename:
            return match[1].lower()
    raise ValueError(f"SHA256SUMS has no entry for {filename}")


def download_database(directory: Path) -> Path:
    with _get(RELEASE_API) as response:
        release = json.load(response)
    assets = {asset["name"]: asset["browser_download_url"] for asset in release["assets"]}
    archive_name = next((name for name in ARCHIVE_NAMES if name in assets), None)
    if archive_name is None or "SHA256SUMS" not in assets:
        raise ValueError("The latest release must provide a SQLite archive and SHA256SUMS")
    with _get(assets["SHA256SUMS"]) as response:
        expected = _checksum(response.read().decode("utf-8"), archive_name)

    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / DATABASE_NAME
    with tempfile.TemporaryDirectory(prefix=".optic-mcp-", dir=directory) as staging:
        archive = Path(staging) / archive_name
        with _get(assets[archive_name]) as response, archive.open("wb") as output:
            shutil.copyfileobj(response, output, CHUNK_SIZE)
        with archive.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {archive_name}")

        database = Path(staging) / DATABASE_NAME
        with database.open("wb") as output:
            if archive_name.endswith(".xz"):
                with lzma.open(archive, "rb") as source:
                    shutil.copyfileobj(source, output, CHUNK_SIZE)
            else:
                with zipfile.ZipFile(archive) as bundle, bundle.open(DATABASE_NAME) as source:
                    shutil.copyfileobj(source, output, CHUNK_SIZE)
        with database.open("rb") as source:
            if source.read(16) != b"SQLite format 3\x00":
                raise ValueError("The release archive does not contain a SQLite database")
        database.replace(destination)
    return destination
