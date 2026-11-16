"""Single-host SQLite store. Every mutation and its audit event share a transaction."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3


SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 owner TEXT NOT NULL, owner_subject TEXT NOT NULL, title TEXT NOT NULL,
 status TEXT NOT NULL, root_grant TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
 id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id),
 parent_id TEXT REFERENCES grants(id), holder TEXT NOT NULL,
 permissions TEXT NOT NULL, expires REAL NOT NULL, depth INTEGER NOT NULL,
 max_calls INTEGER NOT NULL, max_units INTEGER NOT NULL,
 used_calls INTEGER NOT NULL DEFAULT 0, used_units INTEGER NOT NULL DEFAULT 0,
 revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS grants_task_holder ON grants(task_id,holder);
CREATE TABLE IF NOT EXISTS actions (
 id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id),
 grant_id TEXT NOT NULL REFERENCES grants(id), holder TEXT NOT NULL,
 idem_key TEXT NOT NULL, spec TEXT NOT NULL, digest TEXT NOT NULL,
 status TEXT NOT NULL, approval_id TEXT, created REAL NOT NULL,
 UNIQUE(task_id,holder,idem_key));
CREATE TABLE IF NOT EXISTS approvals (
 id TEXT PRIMARY KEY, action_id TEXT NOT NULL REFERENCES actions(id),
 digest TEXT NOT NULL, policy_version TEXT NOT NULL, status TEXT NOT NULL,
 reviewer TEXT, expires REAL NOT NULL, version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS executions (
 id TEXT PRIMARY KEY, action_id TEXT NOT NULL UNIQUE REFERENCES actions(id),
 permit_id TEXT NOT NULL UNIQUE, claims TEXT NOT NULL, status TEXT NOT NULL,
 result TEXT, created REAL NOT NULL, updated REAL NOT NULL,
 lease_owner TEXT, lease_expires REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
 created REAL NOT NULL, task_id TEXT NOT NULL REFERENCES tasks(id),
 principal TEXT NOT NULL, kind TEXT NOT NULL, metadata TEXT NOT NULL,
 prev_hash TEXT NOT NULL DEFAULT '', record_hash TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS policy_snapshots (
 tenant TEXT NOT NULL, version TEXT NOT NULL, document TEXT NOT NULL,
 PRIMARY KEY(tenant,version));
CREATE TABLE IF NOT EXISTS policy_active (
 tenant TEXT PRIMARY KEY, version TEXT NOT NULL, revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS policy_changes (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, revision INTEGER NOT NULL,
 old_version TEXT, new_version TEXT NOT NULL, actor TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS revoked_tokens (
 issuer TEXT NOT NULL, jti_hash TEXT NOT NULL, expires REAL NOT NULL,
 PRIMARY KEY(issuer,jti_hash));
CREATE TABLE IF NOT EXISTS audit_outbox (
 event_id TEXT PRIMARY KEY, payload TEXT NOT NULL, created REAL NOT NULL,
 delivered REAL, lease_owner TEXT, lease_expires REAL NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS governed_memory (
 tenant TEXT NOT NULL, project TEXT NOT NULL, resource TEXT NOT NULL,
 content TEXT NOT NULL, version INTEGER NOT NULL,
 PRIMARY KEY(tenant,project,resource));
CREATE TABLE IF NOT EXISTS memory_operations (
 operation_id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT NOT NULL);
PRAGMA user_version=1;
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise RuntimeError("Unsupported database schema version")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit)").fetchall()}
            if "prev_hash" not in columns:
                conn.execute("ALTER TABLE audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
            if "record_hash" not in columns:
                conn.execute("ALTER TABLE audit ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''")
            columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(executions)").fetchall()
            }
            if "lease_owner" not in columns:
                conn.execute("ALTER TABLE executions ADD COLUMN lease_owner TEXT")
            if "lease_expires" not in columns:
                conn.execute(
                    "ALTER TABLE executions ADD COLUMN lease_expires REAL NOT NULL DEFAULT 0"
                )

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=FULL")
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
