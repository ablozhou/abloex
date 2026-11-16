"""Optional PostgreSQL store. A database/schema-scoped lock serializes admission writes."""

from contextlib import contextmanager
import hashlib
import re
import psycopg
from psycopg.rows import dict_row
from .store import SCHEMA


class Connection:
    def __init__(self, conn):
        self.raw = conn

    def execute(self, statement, parameters=()):
        # Only framework-owned SQL is supported; identifiers are never user interpolated.
        statement = statement.replace("?", "%s")
        if "INSERT OR IGNORE INTO" in statement:
            statement = (
                statement.replace("INSERT OR IGNORE INTO", "INSERT INTO")
                + " ON CONFLICT DO NOTHING"
            )
        return self.raw.execute(statement, parameters)


class PostgresStore:
    def __init__(self, dsn, *, schema="abloex"):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", schema):
            raise ValueError("Invalid database schema")
        self.dsn, self.schema = dsn, schema
        self._lock_id = int.from_bytes(
            hashlib.sha256(schema.encode()).digest()[:8], "big", signed=True
        )
        with self.transaction() as conn:
            conn.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
            sql = SCHEMA.replace("PRAGMA user_version=1;", "")
            sql = sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
            sql = re.sub(r"\bINTEGER\b", "BIGINT", sql)
            sql = re.sub(r"\bREAL\b", "DOUBLE PRECISION", sql)
            for statement in sql.split(";"):
                if statement.strip():
                    conn.execute(statement)
            conn.execute("ALTER TABLE executions ADD COLUMN IF NOT EXISTS lease_owner TEXT")
            conn.execute(
                "ALTER TABLE executions ADD COLUMN IF NOT EXISTS lease_expires DOUBLE PRECISION NOT NULL DEFAULT 0"
            )

    @contextmanager
    def connection(self):
        with psycopg.connect(
            self.dsn, autocommit=True, row_factory=dict_row, connect_timeout=10
        ) as conn:
            conn.execute(f'SET search_path TO "{self.schema}"')
            yield Connection(conn)

    @contextmanager
    def transaction(self):
        with self.connection() as conn:
            with conn.raw.transaction():
                conn.raw.execute("SELECT pg_advisory_xact_lock(%s)", (self._lock_id,))
                yield conn
