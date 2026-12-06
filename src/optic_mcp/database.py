"""Read access and type conversion for the public SQLite snapshot."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import date
from pathlib import Path

QueryParam = str | date | list[str] | None


def _row(cursor: sqlite3.Cursor, values: tuple) -> sqlite3.Row:
    return sqlite3.Row(
        cursor,
        tuple(
            date.fromisoformat(value) if field[0] == "publication_date" and value is not None else value
            for field, value in zip(cursor.description, values)
        ),
    )


@contextmanager
def open_database(path: Path) -> Iterator[sqlite3.Connection]:
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = _row
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        yield connection


def query(connection: sqlite3.Connection, sql: str, *params: QueryParam) -> sqlite3.Cursor:
    """Bind dates as ISO text and lists as JSON arrays for json_each()."""
    bindings = [
        param.isoformat() if isinstance(param, date) else json.dumps(param) if isinstance(param, list) else param
        for param in params
    ]
    return connection.execute(sql, bindings)
