"""A minimal SQLite-backed store shared by the investigation and report repositories.

Why SQLite and why hand-rolled: the domain objects are already Pydantic
models with exact, validated schemas (`Investigation`, `SecurityReport`), so
the durable representation is simply their JSON. That needs a key/value
table with an insertion order and a timestamp — not an ORM, not a
migration framework, and not a new dependency (`sqlite3` is stdlib). Adding
SQLAlchemy/Alembic to store two JSON blobs would be complexity this product
does not need.

Concurrency: every call runs the blocking `sqlite3` work in a worker thread
via `asyncio.to_thread`, so a slow disk cannot block the event loop, and
each call opens its own short-lived connection (`sqlite3` connections are
not safe to share across threads). WAL mode lets reads proceed during a
write, and `busy_timeout` makes concurrent writers wait rather than raise
`database is locked`. The per-collection `seq` is assigned by a subquery
inside the INSERT (see `put`) so concurrent writers cannot hand two records
the same `seq` and, with it, an unstable `list()` order.

Schema changes are applied idempotently in `_initialize` — `CREATE TABLE IF
NOT EXISTS` only. Nothing here ever drops or rewrites existing rows.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    collection  TEXT    NOT NULL,
    id          TEXT    NOT NULL,
    payload     TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    seq         INTEGER NOT NULL,
    PRIMARY KEY (collection, id)
);
CREATE INDEX IF NOT EXISTS records_collection_seq ON records (collection, seq DESC);
"""


class SqliteStore:
    """A tiny JSON document store: `(collection, id) -> payload`, ordered by insertion."""

    def __init__(self, database_path: str) -> None:
        # `:memory:` cannot work here: every operation opens its own
        # short-lived connection (the threading model this store depends on),
        # and each `sqlite3.connect(":memory:")` gets a *private* database, so
        # the schema created below is gone by the first write and every
        # operation fails with "no such table". Reject it with a pointer to
        # the supported way to run without a durable file rather than let it
        # look supported and then 500 on the first investigation.
        if database_path == ":memory:":
            raise ValueError(
                "SqliteStore does not support ':memory:' (each connection would get its own "
                "empty database). Set PHISHSCAN_PERSISTENCE=memory for non-durable storage, or "
                "point PHISHSCAN_PERSISTENCE_PATH at a file."
            )
        self._path = database_path
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=10.0)
        # WAL: readers don't block on a concurrent writer. busy_timeout:
        # a concurrent writer waits instead of raising immediately.
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(_SCHEMA)

    async def _run[R](self, fn: Callable[[sqlite3.Connection], R]) -> R:
        def call() -> R:
            with self._connect() as connection:
                return fn(connection)

        return await asyncio.to_thread(call)

    async def put(self, collection: str, record_id: str, payload: str, *, timestamp: str) -> None:
        """Insert or update one record, preserving its original `created_at` and `seq`."""

        def run(connection: sqlite3.Connection) -> None:
            # A monotonically increasing sequence gives a stable
            # "most recent first" ordering that does not depend on parsing
            # timestamps or on rowid reuse.
            #
            # `MAX(seq) + 1` is computed as a scalar subquery *inside* the
            # INSERT, not as a separate `SELECT` first: a bare `SELECT` runs
            # in autocommit (sqlite3's default deferred isolation begins a
            # transaction only on the first write), so two concurrent
            # `put`s would both read the same MAX before either's INSERT
            # took the write lock, and both would write `MAX + 1` — colliding
            # `seq` values, and with them an unstable `list()` order for
            # records created concurrently. The subquery here executes as
            # part of the INSERT statement, under the write lock SQLite
            # serializes writers on, so each writer sees the previous
            # writer's committed `seq`.
            #
            # On ON CONFLICT the subquery still runs and its value is
            # discarded (the DO UPDATE clause never touches `seq`) — one
            # wasted integer, no correctness cost.
            connection.execute(
                """
                INSERT INTO records (collection, id, payload, created_at, updated_at, seq)
                VALUES (
                    ?, ?, ?, ?, ?,
                    (SELECT COALESCE(MAX(seq), 0) + 1 FROM records WHERE collection = ?)
                )
                ON CONFLICT(collection, id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (collection, record_id, payload, timestamp, timestamp, collection),
            )

        await self._run(run)

    async def get(self, collection: str, record_id: str) -> str | None:
        def run(connection: sqlite3.Connection) -> str | None:
            row = connection.execute(
                "SELECT payload FROM records WHERE collection = ? AND id = ?", (collection, record_id)
            ).fetchone()
            return None if row is None else str(row[0])

        return await self._run(run)

    async def list(self, collection: str) -> list[str]:
        """Every payload in `collection`, most recently created first."""

        def run(connection: sqlite3.Connection) -> list[str]:
            rows = connection.execute(
                "SELECT payload FROM records WHERE collection = ? ORDER BY seq DESC", (collection,)
            ).fetchall()
            return [str(row[0]) for row in rows]

        return await self._run(run)
