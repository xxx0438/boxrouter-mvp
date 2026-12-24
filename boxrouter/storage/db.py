"""Unified Database Abstraction for SQLite (default) and PostgreSQL (runtime)."""
from __future__ import annotations

import importlib
import os
import re
import sqlite3
import threading
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence, Tuple


def resolve_database_url(database_url: Optional[str] = None) -> Optional[str]:
    """Return a validated PostgreSQL DSN if configured, or None for SQLite default.

    Fails clearly on unsupported schemes instead of silently falling back to SQLite.
    """
    raw = (database_url if database_url is not None else os.environ.get("BOXROUTER_DATABASE_URL", "")).strip()
    if not raw:
        return None
    lower = raw.lower()
    if lower.startswith("postgresql://") or lower.startswith("postgres://"):
        return raw
    scheme = raw.split("://", 1)[0] if "://" in raw else raw
    raise RuntimeError(
        f"BOXROUTER_DATABASE_URL is set to an unsupported backend scheme '{scheme}'. "
        "Expected 'postgresql://' or 'postgres://'. Refusing to fall back to SQLite."
    )


class HybridRow:
    """Row object matching sqlite3.Row semantics: index, slice, column-name, iter, and dict(row)."""

    __slots__ = ("_columns", "_index", "_values")

    def __init__(self, columns: Tuple[str, ...], values: Tuple[Any, ...]) -> None:
        self._columns = columns
        self._index = {col: idx for idx, col in enumerate(columns)}
        self._values = values

    def keys(self) -> List[str]:
        return list(self._columns)

    def __len__(self) -> int:
        return len(self._values)

    def __iter__(self):
        return iter(self._values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        if isinstance(key, str):
            idx = self._index.get(key)
            if idx is None:
                raise KeyError(key)
            return self._values[idx]
        raise TypeError(f"Row indices must be integers, slices, or strings, not {type(key).__name__}")

    def get(self, key: str, default: Any = None) -> Any:
        idx = self._index.get(key)
        return self._values[idx] if idx is not None else default

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, HybridRow):
            return self._columns == other._columns and self._values == other._values
        if isinstance(other, tuple):
            return self._values == other
        return False

    def __repr__(self) -> str:
        pairs = ", ".join(f"{k}={v!r}" for k, v in zip(self._columns, self._values))
        return f"HybridRow({pairs})"


class _PostgresCursorWrapper:
    """Thin cursor wrapper returning HybridRow instances with sqlite3-compatible API."""

    def __init__(self, cursor: Any) -> None:
        self._cur = cursor
        self._columns: Optional[Tuple[str, ...]] = None
        if cursor.description is not None:
            self._columns = tuple(desc[0] for desc in cursor.description)

    @property
    def rowcount(self) -> int:
        return int(self._cur.rowcount) if self._cur.rowcount is not None else -1

    @property
    def description(self) -> Any:
        return self._cur.description

    def fetchone(self) -> Optional[HybridRow]:
        row = self._cur.fetchone()
        if row is None:
            return None
        cols = self._columns or tuple(str(i) for i in range(len(row)))
        return HybridRow(cols, tuple(row))

    def fetchall(self) -> List[HybridRow]:
        rows = self._cur.fetchall()
        if not rows:
            return []
        cols = self._columns or tuple(str(i) for i in range(len(rows[0])))
        return [HybridRow(cols, tuple(r)) for r in rows]


def translate_qmark_to_pyformat(sql: str) -> str:
    """Convert SQLite '?' placeholders to psycopg '%s' while escaping literal '%'.

    Respects single-quoted string literals, double-quoted identifiers,
    dollar-quoted strings ($$...$$), '--' line comments, and '/* ... */' block comments.
    """
    out: List[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Single-quoted string literal
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                if c == "%":
                    out.append("%%")
                else:
                    out.append(c)
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        out.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # Double-quoted identifier
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                if c == "%":
                    out.append("%%")
                else:
                    out.append(c)
                if c == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        out.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # Line comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            if end == -1:
                out.append(sql[i:].replace("%", "%%"))
                break
            out.append(sql[i : end + 1].replace("%", "%%"))
            i = end + 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                out.append(sql[i:].replace("%", "%%"))
                break
            out.append(sql[i : end + 2].replace("%", "%%"))
            i = end + 2
            continue
        # Dollar-quoted block
        if ch == "$" and i + 1 < n and sql[i + 1] == "$":
            end = sql.find("$$", i + 2)
            if end == -1:
                out.append(sql[i:].replace("%", "%%"))
                break
            out.append(sql[i : end + 2].replace("%", "%%"))
            i = end + 2
            continue
        if ch == "?":
            out.append("%s")
            i += 1
            continue
        if ch == "%":
            out.append("%%")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_sql_statements(script: str) -> List[str]:
    """Split a SQL script into individual statements, respecting quotes, comments, and $$ blocks."""
    stmts: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "'":
            buf.append(ch)
            i += 1
            while i < n:
                c = script[i]
                buf.append(c)
                if c == "'":
                    if i + 1 < n and script[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == '"':
            buf.append(ch)
            i += 1
            while i < n:
                c = script[i]
                buf.append(c)
                if c == '"':
                    if i + 1 < n and script[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and script[i + 1] == "-":
            end = script.find("\n", i)
            if end == -1:
                break
            buf.append("\n")
            i = end + 1
            continue
        if ch == "/" and i + 1 < n and script[i + 1] == "*":
            end = script.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
            continue
        if ch == "$" and i + 1 < n and script[i + 1] == "$":
            end = script.find("$$", i + 2)
            if end == -1:
                buf.append(script[i:])
                break
            buf.append(script[i : end + 2])
            i = end + 2
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


_REAL_TYPE_RE = re.compile(r"\bREAL\b")
_CREATE_TABLE_INE_RE = re.compile(
    r'^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?', re.IGNORECASE
)
_CREATE_INDEX_INE_RE = re.compile(
    r'^CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?', re.IGNORECASE
)


def _translate_ddl_for_postgres(sql: str) -> str:
    """Promote SQLite REAL (64-bit) to PostgreSQL DOUBLE PRECISION (64-bit)."""
    # Only replace outside single-quoted strings.
    parts: List[str] = []
    i = 0
    n = len(sql)
    seg_start = 0
    while i < n:
        if sql[i] == "'":
            parts.append(_REAL_TYPE_RE.sub("DOUBLE PRECISION", sql[seg_start:i]))
            q_start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            parts.append(sql[q_start:i])
            seg_start = i
            continue
        i += 1
    parts.append(_REAL_TYPE_RE.sub("DOUBLE PRECISION", sql[seg_start:]))
    return "".join(parts)


def _normalize_pg_params(params: Sequence[Any]) -> Tuple[Any, ...]:
    """Convert Python bool to int (0/1) for INTEGER boolean columns shared with SQLite."""
    return tuple(int(p) if isinstance(p, bool) else p for p in params)


class Database(ABC):
    """Thin backend-agnostic database adapter shared by GovernanceStore and companion managers."""

    dialect: str = "sqlite"

    @abstractmethod
    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> Any: ...

    @abstractmethod
    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> Any: ...

    @abstractmethod
    def executescript(self, sql: str) -> None: ...

    @abstractmethod
    def begin_write(self, lock_key: str = "boxrouter:write") -> None: ...

    @abstractmethod
    def commit(self) -> None: ...

    @abstractmethod
    def rollback(self) -> None: ...

    @abstractmethod
    def table_exists(self, table: str) -> bool: ...

    @abstractmethod
    def list_tables(self) -> List[str]: ...

    @abstractmethod
    def columns(self, table: str) -> set[str]: ...

    @abstractmethod
    def list_audit_triggers(self, table: str = "audit_events") -> set[str]: ...

    @abstractmethod
    def ensure_audit_append_only_triggers(self) -> None: ...

    @abstractmethod
    def close(self) -> None: ...

    def schema_guard(self):
        """Serialize schema creation/migration across processes (no-op by default)."""
        return contextmanager(lambda: (yield))()

    def add_column_if_missing(self, table: str, column: str, ddl: str) -> bool:
        raise NotImplementedError


class SQLiteDatabase(Database):
    dialect = "sqlite"

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._raw = sqlite3.connect(
            db_path, check_same_thread=False, timeout=15.0, isolation_level=None
        )
        self._raw.row_factory = sqlite3.Row
        if db_path != ":memory:":
            self._raw.execute("PRAGMA journal_mode=WAL;")
            self._raw.execute("PRAGMA synchronous=NORMAL;")
        self._raw.execute("PRAGMA busy_timeout=10000;")

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> Any:
        if params is None:
            return self._raw.execute(sql)
        return self._raw.execute(sql, params)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> Any:
        return self._raw.executemany(sql, seq_of_params)

    def executescript(self, sql: str) -> None:
        self._raw.executescript(sql)

    def add_column_if_missing(self, table: str, column: str, ddl: str) -> bool:
        if column in self.columns(table):
            return False
        self._raw.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        return True

    def begin_write(self, lock_key: str = "boxrouter:write") -> None:
        self._raw.execute("BEGIN IMMEDIATE")

    def commit(self) -> None:
        self._raw.execute("COMMIT")

    def rollback(self) -> None:
        try:
            self._raw.execute("ROLLBACK")
        except sqlite3.OperationalError:
            pass

    def table_exists(self, table: str) -> bool:
        row = self._raw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        return row is not None

    def list_tables(self) -> List[str]:
        rows = self._raw.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        return [str(r[0]) for r in rows]

    def columns(self, table: str) -> set[str]:
        return {
            str(r[1]) for r in self._raw.execute(f"PRAGMA table_info({table})").fetchall()
        }

    def list_audit_triggers(self, table: str = "audit_events") -> set[str]:
        rows = self._raw.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
            (table,),
        ).fetchall()
        return {
            str(row["name"])
            for row in rows
            if row["sql"] and "RAISE(ABORT" in str(row["sql"]).upper()
        }

    def ensure_audit_append_only_triggers(self) -> None:
        self._raw.executescript(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_replace
            BEFORE INSERT ON audit_events
            WHEN EXISTS (SELECT 1 FROM audit_events WHERE event_id = NEW.event_id)
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only: replacing existing rows is forbidden');
            END;
            """
        )

    def close(self) -> None:
        self._raw.close()


class PostgresDatabase(Database):
    dialect = "postgresql"

    def __init__(self, dsn: str, conn: Optional[Any] = None) -> None:
        self.dsn = dsn
        self._schema_lock = threading.RLock()
        self._schema_depth = 0
        try:
            psycopg = importlib.import_module("psycopg")
        except ImportError as exc:
            raise RuntimeError(
                "BOXROUTER_DATABASE_URL is set, but PostgreSQL backend requires psycopg "
                "(`pip install 'boxrouter[postgres]'`). Refusing to fall back to SQLite."
            ) from exc
        self._psycopg = psycopg
        if conn is not None:
            self._raw = conn
        else:
            try:
                self._raw = psycopg.connect(dsn, autocommit=True, connect_timeout=5)
            except Exception as exc:
                raise RuntimeError(
                    f"BOXROUTER_DATABASE_URL is set, but PostgreSQL connection failed: {exc}. "
                    "Refusing to fall back to SQLite."
                ) from exc

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> _PostgresCursorWrapper:
        if params is None:
            cur = self._raw.execute(sql)
            return _PostgresCursorWrapper(cur)
        pg_sql = translate_qmark_to_pyformat(sql)
        cur = self._raw.execute(pg_sql, _normalize_pg_params(params))
        return _PostgresCursorWrapper(cur)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> Any:
        pg_sql = translate_qmark_to_pyformat(sql)
        norm = [_normalize_pg_params(p) for p in seq_of_params]
        with self._raw.cursor() as cur:
            cur.executemany(pg_sql, norm)
            return _PostgresCursorWrapper(cur)

    @contextmanager
    def schema_guard(self):
        """Hold the session-level boxrouter:ddl advisory lock for a whole schema phase.

        Unlike the transaction-level lock taken by begin_write, a session lock spans
        several transactions, so table creation, column migrations, index creation,
        triggers and the migration record can all run under one lock. Re-entrant per
        connection (guard inside guard, or guard around executescript).
        """
        with self._schema_lock:
            if self._schema_depth == 0:
                self._raw.execute("SELECT pg_advisory_lock(hashtext(%s))", ("boxrouter:ddl",))
            self._schema_depth += 1
            try:
                yield
            finally:
                self._schema_depth -= 1
                if self._schema_depth == 0:
                    try:
                        self._raw.execute("SELECT pg_advisory_unlock(hashtext(%s))", ("boxrouter:ddl",))
                    except Exception:
                        pass

    def _ddl_object_exists(self, stmt: str) -> bool:
        """True if a CREATE TABLE/INDEX IF NOT EXISTS statement's object already exists.

        CREATE INDEX IF NOT EXISTS still takes a ShareLock on the table when the
        index already exists, which can deadlock with concurrent writers. Skipping
        statements whose object exists avoids taking those locks on an initialized schema.
        Must be called while holding the schema guard.
        """
        m = _CREATE_TABLE_INE_RE.match(stmt)
        if m:
            return self.table_exists(m.group(1))
        m = _CREATE_INDEX_INE_RE.match(stmt)
        if m:
            row = self._raw.execute(
                "SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = %s",
                (m.group(1),),
            ).fetchone()
            return row is not None
        return False

    def executescript(self, sql: str) -> None:
        translated = _translate_ddl_for_postgres(sql)
        stmts = [s for s in _split_sql_statements(translated) if not s.upper().startswith("PRAGMA ")]
        if not stmts:
            return
        with self.schema_guard():
            pending = [s for s in stmts if not self._ddl_object_exists(s)]
            if not pending:
                return
            self.begin_write("boxrouter:ddl")
            try:
                for stmt in pending:
                    self._raw.execute(stmt)
                self.commit()
            except BaseException:
                self.rollback()
                raise

    def add_column_if_missing(self, table: str, column: str, ddl: str) -> bool:
        """Add a column only if it is missing, under the schema guard. Returns True if added."""
        with self.schema_guard():
            if column in self.columns(table):
                return False
            self.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {ddl}")
            return True

    def begin_write(self, lock_key: str = "boxrouter:write") -> None:
        self._raw.execute("BEGIN")
        self._raw.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))

    def commit(self) -> None:
        self._raw.execute("COMMIT")

    def rollback(self) -> None:
        try:
            pq = getattr(self._psycopg, "pq", None)
            idle = getattr(getattr(pq, "TransactionStatus", None), "IDLE", None)
            info = getattr(self._raw, "info", None)
            if idle is not None and info is not None and info.transaction_status == idle:
                return
            self._raw.execute("ROLLBACK")
        except Exception:
            pass

    def table_exists(self, table: str) -> bool:
        row = self._raw.execute(
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_schema = current_schema() AND table_name = %s",
            (table,),
        ).fetchone()
        return row is not None

    def list_tables(self) -> List[str]:
        rows = self._raw.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
        ).fetchall()
        return [str(r[0]) for r in rows]

    def columns(self, table: str) -> set[str]:
        rows = self._raw.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = %s",
            (table,),
        ).fetchall()
        return {str(r[0]) for r in rows}

    def list_audit_triggers(self, table: str = "audit_events") -> set[str]:
        rows = self._raw.execute(
            """
            SELECT t.tgname, p.prosrc
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_proc p ON p.oid = t.tgfoid
            WHERE n.nspname = current_schema()
              AND c.relname = %s
              AND NOT t.tgisinternal
              AND t.tgenabled <> 'D'
            """,
            (table,),
        ).fetchall()
        return {
            str(row[0])
            for row in rows
            if row[1] and "RAISE EXCEPTION" in str(row[1]).upper()
        }

    def ensure_audit_append_only_triggers(self) -> None:
        with self.schema_guard():
            self._ensure_audit_append_only_triggers_locked()

    def _ensure_audit_append_only_triggers_locked(self) -> None:
        if self.table_exists("audit_events"):
            present = self.list_audit_triggers("audit_events")
            if all(
                t in present
                for t in (
                    "trg_audit_events_no_update",
                    "trg_audit_events_no_delete",
                    "trg_audit_events_no_replace",
                )
            ):
                # Nothing to create: do not take locks on audit_events or pg_proc.
                return
        self.begin_write("boxrouter:ddl")
        try:
            self._raw.execute(
                """
                CREATE OR REPLACE FUNCTION boxrouter_audit_events_immutable()
                RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'audit_events is append-only';
                END;
                $$ LANGUAGE plpgsql
                """
            )
            existing = self.list_audit_triggers("audit_events")
            if "trg_audit_events_no_update" not in existing:
                self._raw.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update ON audit_events")
                self._raw.execute(
                    """
                    CREATE TRIGGER trg_audit_events_no_update
                    BEFORE UPDATE ON audit_events
                    FOR EACH ROW EXECUTE FUNCTION boxrouter_audit_events_immutable()
                    """
                )
            if "trg_audit_events_no_delete" not in existing:
                self._raw.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete ON audit_events")
                self._raw.execute(
                    """
                    CREATE TRIGGER trg_audit_events_no_delete
                    BEFORE DELETE ON audit_events
                    FOR EACH ROW EXECUTE FUNCTION boxrouter_audit_events_immutable()
                    """
                )
            if "trg_audit_events_no_replace" not in existing:
                self._raw.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_replace ON audit_events")
                self._raw.execute(
                    """
                    CREATE TRIGGER trg_audit_events_no_replace
                    BEFORE TRUNCATE ON audit_events
                    FOR EACH STATEMENT EXECUTE FUNCTION boxrouter_audit_events_immutable()
                    """
                )
            self.commit()
        except BaseException:
            self.rollback()
            raise

    def record_runtime_migration(self, version: int, name: str) -> None:
        with self.schema_guard():
            self._record_runtime_migration_locked(version, name)

    def _record_runtime_migration_locked(self, version: int, name: str) -> None:
        if self.table_exists("schema_migrations"):
            row = self._raw.execute(
                "SELECT 1 FROM schema_migrations WHERE version = %s", (version,)
            ).fetchone()
            if row is not None:
                return
        self.begin_write("boxrouter:ddl")
        try:
            self._raw.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            self._raw.execute(
                "INSERT INTO schema_migrations (version, name) VALUES (%s, %s) ON CONFLICT (version) DO NOTHING",
                (version, name),
            )
            self.commit()
        except BaseException:
            self.rollback()
            raise

    def close(self) -> None:
        self._raw.close()


def open_database(
    db_path: str = ":memory:",
    database_url: Optional[str] = None,
) -> Database:
    """Open PostgreSQL if configured via database_url or BOXROUTER_DATABASE_URL, else SQLite."""
    pg_url = resolve_database_url(database_url)
    if pg_url is not None:
        return PostgresDatabase(pg_url)
    return SQLiteDatabase(db_path)
