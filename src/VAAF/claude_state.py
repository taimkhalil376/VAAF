"""What the team firewall remembers, and how it is kept on disk.

The store is an SQLite file. The firewall saves every change before it answers, so
a crash cannot lose a label. Anything unexpected in the file raises StoreError: a
damaged file must never look like a file without labels.
"""

import json
import sqlite3
from dataclasses import dataclass, field, fields
from pathlib import Path

SCHEMA_VERSION = 1
TABLES = ("agents", "files", "spawns", "calls")


class StoreError(Exception):
    """The saved state cannot be read or written."""


class StoreBusy(Exception):
    """Another VAAF is using this state file."""


@dataclass
class TeamAgent:
    key: str
    agent_type: str | None = None
    labels: set[str] = field(default_factory=set)
    why: list[str] = field(default_factory=list)  # first reason per label, for explanations
    parents: set[str] = field(default_factory=set)
    parent_known: bool = False
    names: set[str] = field(default_factory=set)      # names it may be addressed by
    listeners: set[str] = field(default_factory=set)  # agents that messaged it: they get its answer


@dataclass
class PendingSpawn:
    """A call that may start a helper. Messages can reach the helper by name before
    its first event, so what they carry is kept here until it appears."""

    caller: str
    subagent_type: str | None  # None: unknown, so it could be any helper
    name: str | None = None
    labels: set[str] = field(default_factory=set)
    listeners: set[str] = field(default_factory=set)


@dataclass
class OpenCall:
    """A call that was approved and whose result has not been reported yet. If VAAF
    is down when it finishes, this is all that is known about what it showed."""

    agent: str
    tool: str
    paths: list[str]
    cwd: str | None
    could_reveal: bool  # it may show a secret that its input does not name


@dataclass
class FileLabels:
    labels: set[str]


ROW_TYPES = {"agents": TeamAgent, "files": FileLabels, "spawns": PendingSpawn, "calls": OpenCall}


def encode(value) -> str:
    row = {f.name: getattr(value, f.name) for f in fields(value)}
    return json.dumps({k: sorted(v) if isinstance(v, set) else v for k, v in row.items()}, sort_keys=True)


def decode(table: str, text: str):
    kind = ROW_TYPES[table]
    try:
        row = json.loads(text)
    except (TypeError, ValueError):
        row = None
    if not isinstance(row, dict) or set(row) != {f.name for f in fields(kind)}:
        raise StoreError(f"unexpected data in {table}")
    for f in fields(kind):
        value = row[f.name]
        if f.type in (set[str], list[str]):
            valid = isinstance(value, list) and all(isinstance(v, str) for v in value)
            row[f.name] = set(value) if valid and f.type == set[str] else value
        else:
            valid = isinstance(value, f.type)
        if not valid:
            raise StoreError(f"unexpected data in {table}")
    return kind(**row)


def row_key(*parts: str) -> str:
    return json.dumps(parts)


class StateStore:
    """One VAAF process per file: the file stays locked until close()."""

    def __init__(self, path: Path):
        self._rows: dict[tuple[str, str], str] = {}  # what is on disk now
        self._connection = None
        try:
            existed = path.exists()  # an existing file without our format is damaged, not new
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # The firewall's lock makes sure that only one thread uses the connection at a time.
            self._connection = sqlite3.connect(path, timeout=1, isolation_level=None, check_same_thread=False)
            self._connection.execute("PRAGMA locking_mode = EXCLUSIVE")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.execute("BEGIN EXCLUSIVE")
            if existed:
                self._read()
            else:
                for table in TABLES:
                    self._connection.execute(f"CREATE TABLE {table} (key TEXT PRIMARY KEY, data TEXT NOT NULL)")
                self._connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._connection.execute("COMMIT")
        except StoreError:
            self.close()
            raise
        except (sqlite3.Error, OSError) as error:
            self.close()
            if getattr(error, "sqlite_errorcode", 0) & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise StoreBusy(str(path)) from None
            raise StoreError(str(error)) from None

    def _read(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            raise StoreError(f"the file has format {version}, not {SCHEMA_VERSION}")
        if self._connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise StoreError("the file is damaged")
        for table in TABLES:
            for key, data in self._connection.execute(f"SELECT key, data FROM {table}"):
                decode(table, data)
                self._rows[table, key] = data

    def load(self, table: str) -> dict[tuple[str, ...], object]:
        """All rows of a table, by the parts of their key."""
        result = {}
        for (row_table, key), data in self._rows.items():
            if row_table == table:
                try:
                    parts = json.loads(key)
                except (TypeError, ValueError):
                    parts = None
                if not isinstance(parts, list) or not all(isinstance(p, str) for p in parts):
                    raise StoreError(f"unexpected key in {table}")
                result[tuple(parts)] = decode(table, data)
        return result

    def save(self, rows: dict[tuple[str, str], str | None]) -> None:
        """Write the rows that changed, all or nothing. None deletes a row."""
        changed = {k: v for k, v in rows.items() if self._rows.get(k) != v}
        if not changed:
            return
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            for (table, key), data in changed.items():
                if data is None:
                    self._connection.execute(f"DELETE FROM {table} WHERE key = ?", (key,))
                else:
                    self._connection.execute(f"INSERT OR REPLACE INTO {table} VALUES (?, ?)", (key, data))
            self._connection.execute("COMMIT")
        except sqlite3.Error as error:
            try:
                self._connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise StoreError(str(error)) from None
        for row, data in changed.items():
            if data is None:
                del self._rows[row]
            else:
                self._rows[row] = data

    def saved_keys(self, table: str, first: str) -> list[str]:
        """Keys on disk whose first part is `first`."""
        prefix = row_key(first)[:-1] + ","
        return [key for row_table, key in self._rows if row_table == table and key.startswith(prefix)]

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
