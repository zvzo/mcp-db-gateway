"""基于 SQLite 的网关元数据与审计日志持久化层。"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.security import SecretCipher, generate_mcp_token, hash_token


DEFAULT_MASKED_COLUMNS = ["password", "passwd", "secret", "token", "api_key", "private_key"]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean_str_list(values: Any) -> list[str]:
    """清洗字符串列表：去空白、去重并保持原有顺序。"""
    if isinstance(values, str):
        values = [part.strip() for part in values.split(",")]
    if not isinstance(values, (list, tuple, set)):
        return []
    cleaned: list[str] = []
    for item in values:
        text = str(item).strip()
        if text and text not in cleaned:
            cleaned.append(text)
    return cleaned


class GatewayStorage:
    """管理数据源配置、AI 访问令牌与审计日志的持久化存储。"""

    def __init__(self, db_path: Path, cipher: SecretCipher) -> None:
        self._db_path = db_path
        self._cipher = cipher
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS datasources (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    env TEXT NOT NULL,
                    db_type TEXT NOT NULL,
                    host TEXT DEFAULT '',
                    port INTEGER DEFAULT 0,
                    database_name TEXT DEFAULT '',
                    username TEXT DEFAULT '',
                    encrypted_password TEXT DEFAULT '',
                    sqlite_path TEXT DEFAULT '',
                    extra_options TEXT DEFAULT '{}',
                    mode TEXT NOT NULL DEFAULT 'readonly',
                    max_rows INTEGER NOT NULL DEFAULT 100,
                    timeout_seconds INTEGER NOT NULL DEFAULT 15,
                    block_dangerous INTEGER NOT NULL DEFAULT 1,
                    masked_columns TEXT NOT NULL DEFAULT '[]',
                    allowed_databases TEXT NOT NULL DEFAULT '[]',
                    description TEXT DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_datasources_env ON datasources(env);

                CREATE TABLE IF NOT EXISTS api_tokens (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    token_preview TEXT NOT NULL,
                    allowed_envs TEXT NOT NULL DEFAULT '["*"]',
                    allow_write INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_used_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    token_id TEXT DEFAULT '',
                    env TEXT DEFAULT '',
                    datasource_name TEXT DEFAULT '',
                    tool_name TEXT NOT NULL,
                    statement_preview TEXT DEFAULT '',
                    status TEXT NOT NULL,
                    rows_affected INTEGER DEFAULT 0,
                    duration_ms INTEGER DEFAULT 0,
                    error_message TEXT DEFAULT '',
                    database_name TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
                """
            )
            # 兼容旧版本数据库文件：按需补齐新增字段
            self._ensure_column(conn, "datasources", "allowed_databases", "allowed_databases TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "audit_logs", "database_name", "database_name TEXT DEFAULT ''")

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")

    # ---------- 数据源管理 ----------

    def _row_to_datasource(self, row: sqlite3.Row, include_secret: bool = False) -> dict[str, Any]:
        item = {
            "id": row["id"],
            "name": row["name"],
            "env": row["env"],
            "db_type": row["db_type"],
            "host": row["host"],
            "port": row["port"],
            "database_name": row["database_name"],
            "username": row["username"],
            "has_password": bool(row["encrypted_password"]),
            "sqlite_path": row["sqlite_path"],
            "extra_options": json.loads(row["extra_options"] or "{}"),
            "mode": row["mode"],
            "max_rows": row["max_rows"],
            "timeout_seconds": row["timeout_seconds"],
            "block_dangerous": bool(row["block_dangerous"]),
            "masked_columns": json.loads(row["masked_columns"] or "[]"),
            "allowed_databases": json.loads(row["allowed_databases"] or "[]"),
            "description": row["description"],
            "enabled": bool(row["enabled"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_secret:
            item["password"] = self._cipher.decrypt(row["encrypted_password"])
        return item

    def list_datasources(
        self,
        env: str | None = None,
        enabled_only: bool = False,
        include_secret: bool = False,
    ) -> list[dict[str, Any]]:
        """查询数据源列表，可按环境及启用状态过滤。"""
        clauses: list[str] = []
        params: list[Any] = []
        if env:
            clauses.append("env = ?")
            params.append(env)
        if enabled_only:
            clauses.append("enabled = 1")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM datasources {where_sql} ORDER BY env ASC, name ASC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_datasource(r, include_secret=include_secret) for r in rows]

    def get_datasource(self, ds_id: str, include_secret: bool = False) -> dict[str, Any] | None:
        """按 ID 查询单个数据源。"""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM datasources WHERE id = ?", (ds_id,)).fetchone()
            return self._row_to_datasource(row, include_secret=include_secret) if row else None

    def get_datasource_by_name(
        self,
        name: str,
        env: str | None = None,
        include_secret: bool = False,
    ) -> dict[str, Any] | None:
        """按名称（和可选环境）查询数据源。"""
        with self._connect() as conn:
            if env:
                row = conn.execute(
                    "SELECT * FROM datasources WHERE name = ? AND env = ?",
                    (name, env),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM datasources WHERE name = ?", (name,)).fetchone()
            return self._row_to_datasource(row, include_secret=include_secret) if row else None

    def create_datasource(self, data: dict[str, Any]) -> dict[str, Any]:
        """创建新的数据源配置，密码自动加密存储。"""
        ds_id = str(uuid.uuid4())
        now = _utc_now()
        masked_cols = data.get("masked_columns")
        if masked_cols is None:
            masked_cols = DEFAULT_MASKED_COLUMNS
        encrypted_pwd = self._cipher.encrypt(data.get("password") or "")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO datasources (
                    id, name, env, db_type, host, port, database_name, username,
                    encrypted_password, sqlite_path, extra_options, mode, max_rows,
                    timeout_seconds, block_dangerous, masked_columns, allowed_databases,
                    description, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ds_id,
                    data["name"].strip(),
                    data["env"].strip().lower(),
                    data["db_type"].strip().lower(),
                    (data.get("host") or "").strip(),
                    int(data.get("port") or 0),
                    (data.get("database_name") or "").strip(),
                    (data.get("username") or "").strip(),
                    encrypted_pwd,
                    (data.get("sqlite_path") or "").strip(),
                    json.dumps(data.get("extra_options") or {}, ensure_ascii=False),
                    data.get("mode", "readonly"),
                    int(data.get("max_rows") or 100),
                    int(data.get("timeout_seconds") or 15),
                    1 if data.get("block_dangerous", True) else 0,
                    json.dumps(masked_cols, ensure_ascii=False),
                    json.dumps(_clean_str_list(data.get("allowed_databases") or []), ensure_ascii=False),
                    (data.get("description") or "").strip(),
                    1 if data.get("enabled", True) else 0,
                    now,
                    now,
                ),
            )
        created = self.get_datasource(ds_id)
        assert created is not None
        return created

    def update_datasource(self, ds_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """更新数据源；若 password 未传或为 None 则保留原有密码。"""
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM datasources WHERE id = ?", (ds_id,)).fetchone()
            if not existing:
                return None

            new_pwd = data.get("password")
            if new_pwd is not None and new_pwd != "":
                encrypted_pwd = self._cipher.encrypt(new_pwd)
            elif data.get("clear_password"):
                encrypted_pwd = ""
            else:
                encrypted_pwd = existing["encrypted_password"]

            now = _utc_now()
            conn.execute(
                """
                UPDATE datasources SET
                    name = ?,
                    env = ?,
                    db_type = ?,
                    host = ?,
                    port = ?,
                    database_name = ?,
                    username = ?,
                    encrypted_password = ?,
                    sqlite_path = ?,
                    extra_options = ?,
                    mode = ?,
                    max_rows = ?,
                    timeout_seconds = ?,
                    block_dangerous = ?,
                    masked_columns = ?,
                    allowed_databases = ?,
                    description = ?,
                    enabled = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    data.get("name", existing["name"]).strip(),
                    data.get("env", existing["env"]).strip().lower(),
                    data.get("db_type", existing["db_type"]).strip().lower(),
                    (data.get("host", existing["host"]) or "").strip(),
                    int(data.get("port", existing["port"]) or 0),
                    (data.get("database_name", existing["database_name"]) or "").strip(),
                    (data.get("username", existing["username"]) or "").strip(),
                    encrypted_pwd,
                    (data.get("sqlite_path", existing["sqlite_path"]) or "").strip(),
                    json.dumps(
                        data["extra_options"]
                        if "extra_options" in data and data["extra_options"] is not None
                        else json.loads(existing["extra_options"] or "{}"),
                        ensure_ascii=False,
                    ),
                    data.get("mode", existing["mode"]),
                    int(data.get("max_rows", existing["max_rows"]) or 100),
                    int(data.get("timeout_seconds", existing["timeout_seconds"]) or 15),
                    1
                    if data.get("block_dangerous", bool(existing["block_dangerous"]))
                    else 0,
                    json.dumps(
                        data["masked_columns"]
                        if "masked_columns" in data and data["masked_columns"] is not None
                        else json.loads(existing["masked_columns"] or "[]"),
                        ensure_ascii=False,
                    ),
                    json.dumps(
                        _clean_str_list(data["allowed_databases"])
                        if "allowed_databases" in data and data["allowed_databases"] is not None
                        else json.loads(existing["allowed_databases"] or "[]"),
                        ensure_ascii=False,
                    ),
                    (data.get("description", existing["description"]) or "").strip(),
                    1 if data.get("enabled", bool(existing["enabled"])) else 0,
                    now,
                    ds_id,
                ),
            )
        return self.get_datasource(ds_id)

    def delete_datasource(self, ds_id: str) -> bool:
        """删除指定数据源。"""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM datasources WHERE id = ?", (ds_id,))
            return cursor.rowcount > 0

    def list_environments(self) -> list[dict[str, Any]]:
        """聚合统计所有环境及其数据源数量。"""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    env,
                    COUNT(*) AS total,
                    SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS active_count,
                    SUM(CASE WHEN mode = 'readwrite' AND enabled = 1 THEN 1 ELSE 0 END) AS writable_count
                FROM datasources
                GROUP BY env
                ORDER BY env ASC
                """
            ).fetchall()
            return [
                {
                    "env": r["env"],
                    "total": r["total"],
                    "active_count": r["active_count"] or 0,
                    "writable_count": r["writable_count"] or 0,
                }
                for r in rows
            ]

    # ---------- MCP Token 管理 ----------

    def create_token(
        self,
        name: str,
        allowed_envs: list[str],
        allow_write: bool = False,
    ) -> dict[str, Any]:
        """创建新的 AI 访问令牌，仅在创建时返回一次明文 Token。"""
        raw_token, token_hash, preview = generate_mcp_token()
        token_id = str(uuid.uuid4())
        now = _utc_now()
        clean_envs = [e.strip().lower() for e in allowed_envs if e.strip()] or ["*"]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO api_tokens (
                    id, name, token_hash, token_preview, allowed_envs, allow_write, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    token_id,
                    name.strip(),
                    token_hash,
                    preview,
                    json.dumps(clean_envs, ensure_ascii=False),
                    1 if allow_write else 0,
                    now,
                ),
            )
        return {
            "id": token_id,
            "name": name.strip(),
            "token": raw_token,
            "token_preview": preview,
            "allowed_envs": clean_envs,
            "allow_write": allow_write,
            "enabled": True,
            "created_at": now,
        }

    def list_tokens(self) -> list[dict[str, Any]]:
        """列出所有访问令牌（不含哈希或明文）。"""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM api_tokens ORDER BY created_at DESC").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "token_preview": r["token_preview"],
                    "allowed_envs": json.loads(r["allowed_envs"] or '["*"]'),
                    "allow_write": bool(r["allow_write"]),
                    "enabled": bool(r["enabled"]),
                    "last_used_at": r["last_used_at"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def verify_mcp_token(self, raw_token: str) -> dict[str, Any] | None:
        """校验 AI 客户端传入的 Bearer Token 并更新最近使用时间。"""
        if not raw_token:
            return None
        token_hash = hash_token(raw_token.strip())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash = ? AND enabled = 1",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
                (_utc_now(), row["id"]),
            )
            return {
                "id": row["id"],
                "name": row["name"],
                "allowed_envs": json.loads(row["allowed_envs"] or '["*"]'),
                "allow_write": bool(row["allow_write"]),
            }

    def update_token(self, token_id: str, enabled: bool | None = None) -> bool:
        """启用或停用指定 Token。"""
        if enabled is None:
            return False
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE api_tokens SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, token_id),
            )
            return cursor.rowcount > 0

    def delete_token(self, token_id: str) -> bool:
        """删除指定 Token。"""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
            return cursor.rowcount > 0

    def count_tokens(self) -> int:
        """返回现有 Token 数量。"""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM api_tokens").fetchone()
            return int(row["cnt"]) if row else 0

    # ---------- 审计日志 ----------

    def record_audit(
        self,
        client_name: str,
        token_id: str,
        env: str,
        datasource_name: str,
        tool_name: str,
        statement_preview: str,
        status: str,
        rows_affected: int = 0,
        duration_ms: int = 0,
        error_message: str = "",
        database_name: str = "",
    ) -> None:
        """记录单次 MCP 工具调用审计日志。"""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    created_at, client_name, token_id, env, datasource_name,
                    tool_name, statement_preview, status, rows_affected, duration_ms,
                    error_message, database_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    client_name,
                    token_id,
                    env,
                    datasource_name,
                    tool_name,
                    statement_preview[:20000],
                    status,
                    rows_affected,
                    duration_ms,
                    error_message[:4000],
                    database_name,
                ),
            )

    def list_audit_logs(
        self,
        limit: int = 100,
        env: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """查询审计日志。"""
        clauses: list[str] = []
        params: list[Any] = []
        if env:
            clauses.append("env = ?")
            params.append(env)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(max(limit, 1), 500))
        sql = f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def count_audit_logs(
        self,
        env: str | None = None,
        status: str | None = None,
    ) -> int:
        """统计审计日志数量（支持按环境与状态过滤）。"""
        clauses: list[str] = []
        params: list[Any] = []
        if env:
            clauses.append("env = ?")
            params.append(env)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            row = conn.execute(f"SELECT COUNT(*) AS cnt FROM audit_logs {where_sql}", params).fetchone()
            return int(row["cnt"]) if row else 0

    def get_audit_log(self, log_id: int) -> dict[str, Any] | None:
        """按 ID 查询单条审计日志（包含完整语句与错误信息）。"""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM audit_logs WHERE id = ?", (log_id,)).fetchone()
            return dict(row) if row else None

    def delete_audit_log(self, log_id: int) -> bool:
        """删除单条审计日志。"""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM audit_logs WHERE id = ?", (log_id,))
            return cursor.rowcount > 0

    def clear_audit_logs(
        self,
        env: str | None = None,
        status: str | None = None,
        before_days: int | None = None,
    ) -> int:
        """清理审计日志；支持按环境、状态及保留天数（清理 N 天前）过滤，返回删除条数。"""
        clauses: list[str] = []
        params: list[Any] = []
        if env:
            clauses.append("env = ?")
            params.append(env)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if before_days is not None and before_days > 0:
            cutoff = datetime.fromtimestamp(
                datetime.now(timezone.utc).timestamp() - before_days * 86400,
                tz=timezone.utc,
            ).isoformat()
            clauses.append("created_at < ?")
            params.append(cutoff)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            cursor = conn.execute(f"DELETE FROM audit_logs {where_sql}", params)
            return int(cursor.rowcount or 0)

    def get_dashboard_stats(self) -> dict[str, Any]:
        """获取管理后台仪表盘聚合统计数据。"""
        with self._connect() as conn:
            ds_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS active
                FROM datasources
                """
            ).fetchone()
            env_row = conn.execute("SELECT COUNT(DISTINCT env) AS cnt FROM datasources").fetchone()
            token_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM api_tokens WHERE enabled = 1"
            ).fetchone()
            audit_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked_calls,
                    SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS error_calls
                FROM audit_logs
                """
            ).fetchone()
            return {
                "datasources_total": int(ds_row["total"] or 0),
                "datasources_active": int(ds_row["active"] or 0),
                "environments_count": int(env_row["cnt"] or 0),
                "active_tokens": int(token_row["cnt"] or 0),
                "total_calls": int(audit_row["total_calls"] or 0),
                "blocked_calls": int(audit_row["blocked_calls"] or 0),
                "error_calls": int(audit_row["error_calls"] or 0),
            }
