import hashlib
import io
import json
import lzma
import zipfile

import pytest

from optic_mcp import download


@pytest.fixture(params=["xz", "zip"])
def release(request, monkeypatch, database):
    contents = database.read_bytes()
    name = f"{download.DATABASE_NAME}.{request.param}"
    if request.param == "xz":
        archive = lzma.compress(contents)
    else:
        with io.BytesIO() as buffer:
            with zipfile.ZipFile(buffer, "w") as bundle:
                bundle.writestr(download.DATABASE_NAME, contents)
            archive = buffer.getvalue()
    asset_base = "https://example.com/"
    metadata = {
        "assets": [
            {"name": name, "browser_download_url": asset_base + name},
            {"name": "SHA256SUMS", "browser_download_url": asset_base + "SHA256SUMS"},
        ]
    }
    responses = {
        download.RELEASE_API: json.dumps(metadata).encode(),
        asset_base + "SHA256SUMS": f"{hashlib.sha256(archive).hexdigest()}  {name}\n".encode(),
        asset_base + name: archive,
    }
    monkeypatch.setattr(download, "_get", lambda url: io.BytesIO(responses[url]))
    return contents, responses, asset_base + name


def test_download_verifies_and_restores_database(release, tmp_path):
    contents, _, _ = release
    database = download.download_database(tmp_path / "downloads")
    assert database.name == download.DATABASE_NAME
    assert database.read_bytes() == contents
    assert list(database.parent.iterdir()) == [database]


def test_bad_checksum_preserves_existing_database(release, tmp_path):
    contents, responses, archive_url = release
    destination = tmp_path / download.DATABASE_NAME
    destination.write_bytes(contents)
    responses[archive_url] += b"tampered"
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        download.download_database(tmp_path)
    assert destination.read_bytes() == contents
    assert set(tmp_path.glob(".optic-mcp-*")) == set()
