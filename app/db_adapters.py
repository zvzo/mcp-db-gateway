"""多数据库统一适配层（PostgreSQL / MySQL / SQLite / SQL Server / MongoDB / Redis）。

数据库选择策略（对调用方完全显式，无隐藏默认库）：

* 数据源可配置 `database_name`（默认数据库，可为空）与 `allowed_databases`（允许访问的数据库列表）。
* 访问范围判定顺序：
  1. `allowed_databases` 包含 `*` → 允许访问实例上所有可见数据库；
  2. `allowed_databases` 非空 → 仅允许列表内的数据库；
  3. `allowed_databases` 为空且配置了 `database_name` → 仅允许该默认数据库；
  4. `allowed_databases` 为空且未配置 `database_name` → 实例级接入，允许访问实例上所有可见数据库。
* 除 `test_connection` 与 `list_databases` 这类实例级操作外，所有数据操作都必须能确定目标数据库：
  调用参数显式传入 `database`，或数据源配置了默认数据库。若两者都没有，直接报错并提示先调用
  `list_databases`，不会静默回退到任何默认库。
* `test_connection` 与 `list_databases` 仅做连通性/库清单查询：若未设置默认数据库，PG 使用 `postgres`
  维护库、MSSQL 使用 `master` 系统库、Redis 使用 DB 0 建立临时连接；这些连接不会用于任何用户数据查询。
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from abc import ABC, abstractmethod
from decimal import Decimal
from typing import Any

from app.security import (
    SecurityViolationError,
    mask_records,
    validate_mongo_operation,
    validate_redis_command,
    validate_sql,
)


SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-$]+$")


def _validate_identifier(name: str) -> str:
    """校验表名或 Schema 名，防止元数据接口拼接注入。"""
    clean = name.strip()
    if not clean or not SAFE_IDENTIFIER_RE.match(clean):
        raise SecurityViolationError(f"非法的表或集合名称：`{name}`")
    return clean


def _normalize_row(row_dict: dict[str, Any]) -> dict[str, Any]:
    """将单行数据中的特殊对象转换为 JSON 友好类型。"""
    out: dict[str, Any] = {}
    for k, v in row_dict.items():
        if isinstance(v, Decimal):
            out[k] = float(v)
        elif isinstance(v, (bytes, bytearray)):
            out[k] = f"<bytes:{len(v)}>"
        elif v is None or isinstance(v, (str, int, float, bool)):
            out[k] = v
        else:
            out[k] = str(v)
    return out


class BaseDatabaseAdapter(ABC):
    """数据库适配器抽象基类。"""

    def __init__(self, ds: dict[str, Any]) -> None:
        self.ds = ds
        self.mode: str = ds.get("mode", "readonly")
        self.max_rows: int = int(ds.get("max_rows") or 100)
        self.timeout_seconds: int = int(ds.get("timeout_seconds") or 15)
        self.block_dangerous: bool = bool(ds.get("block_dangerous", True))
        self.masked_columns: list[str] = list(ds.get("masked_columns") or [])

    # ---------- 数据库选择与权限策略 ----------

    def default_database(self) -> str:
        """数据源配置中显式指定的默认数据库（未配置返回空字符串）。"""
        return str(self.ds.get("database_name") or "").strip()

    def _configured_allowed_databases(self) -> list[str]:
        raw = self.ds.get("allowed_databases") or []
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:
                raw = [part.strip() for part in raw.split(",")]
        if not isinstance(raw, (list, tuple)):
            return []
        result: list[str] = []
        for item in raw:
            text = str(item).strip()
            if text and text not in result:
                result.append(text)
        return result

    def allowed_database_policy(self) -> tuple[bool, list[str]]:
        """返回 (是否允许全部数据库, 显式允许的数据库列表)。"""
        allowed = self._configured_allowed_databases()
        if "*" in allowed:
            return True, []
        if allowed:
            return False, allowed
        default = self.default_database()
        if default:
            return False, [default]
        return True, []

    def database_access_mode(self) -> str:
        """返回可访问范围模式：`all`（全部可见库）或 `restricted`（仅允许列表内）。"""
        allow_all, _ = self.allowed_database_policy()
        return "all" if allow_all else "restricted"

    def database_allowed(self, database: str | None) -> bool:
        """判断指定数据库是否在当前数据源的允许范围内。"""
        db = (database or "").strip()
        if not db:
            return True
        allow_all, allowed = self.allowed_database_policy()
        if allow_all:
            return True
        lowered = {item.lower() for item in allowed}
        return db in allowed or db.lower() in lowered

    def resolve_database(self, requested: str | None = None) -> str:
        """解析并校验本次调用实际使用的数据库；未指定时返回配置的默认库（可能为空）。"""
        db = (requested or "").strip()
        if db and not self.database_allowed(db):
            _, allowed = self.allowed_database_policy()
            raise SecurityViolationError(
                f"数据源 `{self.ds.get('name', '')}` 不允许访问数据库 `{db}`，"
                f"允许范围：{', '.join(allowed)}。"
            )
        return db or self.default_database()

    def _require_database(self, database: str | None) -> str:
        """未设置默认库时必须显式传入 database，禁止静默回退。"""
        db = (database or "").strip()
        if not db:
            raise ValueError(
                "当前数据源未设置默认数据库，请显式指定 `database` 参数；"
                "可先调用 `list_databases` 查看允许访问的数据库列表。"
            )
        return db

    @abstractmethod
    def test_connection(self) -> dict[str, Any]:
        """测试数据库连通性并返回版本信息（实例级操作，无需选定业务库）。"""

    def list_databases(self) -> list[str]:
        """列出当前数据源可见的数据库名称列表（实例级操作）。"""
        return []

    @abstractmethod
    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        """列出指定数据库中的表、集合或键概览。"""

    @abstractmethod
    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        """获取指定表或集合的结构信息。"""

    @abstractmethod
    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        """执行只读查询并返回脱敏与截断后的结果。"""

    @abstractmethod
    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        """执行写操作（仅在 readwrite 模式下允许）。"""

    def _apply_mask_and_limit(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        normalized = [_normalize_row(r) for r in rows]
        masked, truncated = mask_records(normalized, self.masked_columns, self.max_rows)
        return {
            "row_count": len(masked),
            "truncated": truncated,
            "max_rows": self.max_rows,
            "rows": masked,
        }


class PostgresAdapter(BaseDatabaseAdapter):
    """PostgreSQL 适配器（支持按 database 参数切换数据库）。"""

    def _connect(self, database: str | None = None):
        import psycopg

        # 仅当 database 为空（仅可能出现在 test_connection / list_databases /
        # 使用默认库的场景）时回退到维护库 postgres，业务查询前都会经过 _require_database 校验。
        dbname = (database or "").strip() or self.default_database() or "postgres"
        return psycopg.connect(
            host=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 5432),
            dbname=dbname,
            user=self.ds.get("username") or "postgres",
            password=self.ds.get("password") or "",
            connect_timeout=self.timeout_seconds,
            options=f"-c statement_timeout={self.timeout_seconds * 1000}",
        )

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                version = cur.fetchone()[0]
        return {
            "ok": True,
            "db_type": "postgresql",
            "version": str(version),
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    def list_databases(self) -> list[str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT datname
                    FROM pg_database
                    WHERE datistemplate = false AND datallowconn = true
                    ORDER BY datname
                    """
                )
                return [str(r[0]) for r in cur.fetchall()]

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        db = self._require_database(database)
        sql = """
            SELECT
                table_schema,
                table_name,
                table_type
            FROM information_schema.tables
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY table_schema, table_name
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [
                    {
                        "schema": r[0],
                        "name": f"{r[0]}.{r[1]}" if r[0] != "public" else r[1],
                        "type": r[2],
                        "database": db,
                    }
                    for r in cur.fetchall()
                ]

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        db = self._require_database(database)
        clean = _validate_identifier(table_name)
        if "." in clean:
            schema, tbl = clean.split(".", 1)
        else:
            schema, tbl = "public", clean

        sql = """
            SELECT
                column_name,
                data_type,
                is_nullable,
                column_default
            FROM information_schema.columns
            WHERE table_schema = %s AND table_name = %s
            ORDER BY ordinal_position
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (schema, tbl))
                cols = [
                    {
                        "column": r[0],
                        "type": r[1],
                        "nullable": r[2] == "YES",
                        "default": r[3],
                    }
                    for r in cur.fetchall()
                ]
        return {"database": db, "table": f"{schema}.{tbl}", "columns": cols}

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect(db) as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute(cleaned)
                if not cur.description:
                    return {"row_count": 0, "truncated": False, "max_rows": self.max_rows, "rows": []}
                col_names = [desc.name for desc in cur.description]
                fetched = cur.fetchmany(self.max_rows + 1)
                rows = [dict(zip(col_names, row)) for row in fetched]
                return self._apply_mask_and_limit(rows)

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            conn.commit()
        return {"ok": True, "rows_affected": affected}


class MySQLAdapter(BaseDatabaseAdapter):
    """MySQL / MariaDB 适配器（支持按 database 参数切换数据库）。"""

    def _connect(self, database: str | None = None):
        import pymysql
        from pymysql.cursors import DictCursor

        target_db = database.strip() if isinstance(database, str) else database
        if target_db is None:
            target_db = self.default_database()
        return pymysql.connect(
            host=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 3306),
            database=target_db or None,
            user=self.ds.get("username") or "root",
            password=self.ds.get("password") or "",
            charset="utf8mb4",
            connect_timeout=self.timeout_seconds,
            read_timeout=self.timeout_seconds,
            write_timeout=self.timeout_seconds,
            cursorclass=DictCursor,
        )

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        with self._connect(database="") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION() AS ver")
                row = cur.fetchone()
        return {
            "ok": True,
            "db_type": "mysql",
            "version": str(row["ver"]) if row else "unknown",
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    def list_databases(self) -> list[str]:
        # 实例级操作：不选择任何库，直接 SHOW DATABASES
        with self._connect(database="") as conn:
            with conn.cursor() as cur:
                cur.execute("SHOW DATABASES")
                rows = cur.fetchall()
                names = [str(next(iter(row.values()))) for row in rows]
                return sorted(names)

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        db = self._require_database(database)
        sql = """
            SELECT TABLE_NAME AS name, TABLE_TYPE AS type, TABLE_COMMENT AS comment
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = %s
            ORDER BY TABLE_NAME
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (db,))
                rows = [_normalize_row(r) for r in cur.fetchall()]
                for row in rows:
                    row["database"] = db
                return rows

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        db = self._require_database(database)
        clean = _validate_identifier(table_name)
        sql = """
            SELECT
                COLUMN_NAME AS `column`,
                COLUMN_TYPE AS `type`,
                IS_NULLABLE AS `nullable`,
                COLUMN_KEY AS `key`,
                COLUMN_DEFAULT AS `default`,
                COLUMN_COMMENT AS `comment`
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
            ORDER BY ORDINAL_POSITION
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (db, clean))
                cols = [_normalize_row(r) for r in cur.fetchall()]
        return {"database": db, "table": clean, "columns": cols}

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
                cur.execute(cleaned)
                fetched = cur.fetchmany(self.max_rows + 1)
                return self._apply_mask_and_limit(list(fetched))

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                affected = cur.execute(cleaned)
            conn.commit()
        return {"ok": True, "rows_affected": int(affected or 0)}


class SQLiteAdapter(BaseDatabaseAdapter):
    """SQLite 本地文件数据库适配器（单文件，无多库切换概念）。"""

    def default_database(self) -> str:
        path = self.ds.get("sqlite_path") or self.ds.get("database_name") or ""
        return os.path.basename(str(path)) if path else ""

    def allowed_database_policy(self) -> tuple[bool, list[str]]:
        # SQLite 只有一个数据库文件：若显式配置 allowed_databases 则按配置限制，否则允许访问当前文件
        allowed = self._configured_allowed_databases()
        if "*" in allowed:
            return True, []
        if allowed:
            return False, allowed
        return True, []

    def database_allowed(self, database: str | None) -> bool:
        db = (database or "").strip()
        if not db:
            return True
        allow_all, allowed = self.allowed_database_policy()
        if allow_all:
            return True
        filename = self.default_database()
        candidates = {filename.lower(), os.path.splitext(filename)[0].lower()}
        return db.lower() in candidates or db.lower() in {a.lower() for a in allowed}

    def resolve_database(self, requested: str | None = None) -> str:
        db = (requested or "").strip()
        if db and not self.database_allowed(db):
            raise SecurityViolationError(f"SQLite 数据源 `{self.ds.get('name', '')}` 不允许访问数据库 `{db}`。")
        return self.default_database()

    def _path(self) -> str:
        return self.ds.get("sqlite_path") or self.ds.get("database_name") or ""

    def _connect(self, readonly: bool = False, database: str | None = None) -> sqlite3.Connection:
        db_path = self._path()
        if not db_path:
            raise ValueError("SQLite 数据源未配置 sqlite_path。")
        if readonly:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=self.timeout_seconds)
            conn.execute("PRAGMA query_only = ON")
        else:
            conn = sqlite3.connect(db_path, timeout=self.timeout_seconds)
        conn.row_factory = sqlite3.Row
        return conn

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        conn = self._connect(readonly=(self.mode == "readonly"))
        try:
            ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
        finally:
            conn.close()
        return {
            "ok": True,
            "db_type": "sqlite",
            "version": f"SQLite {ver}",
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    def list_databases(self) -> list[str]:
        label = self.default_database()
        return [label] if label else []

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        if database:
            self.resolve_database(database)
        conn = self._connect(readonly=True)
        try:
            rows = conn.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return [{"name": r["name"], "type": r["type"]} for r in rows]
        finally:
            conn.close()

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        if database:
            self.resolve_database(database)
        clean = _validate_identifier(table_name)
        conn = self._connect(readonly=True)
        try:
            rows = conn.execute(f'PRAGMA table_info("{clean}")').fetchall()
            cols = [
                {
                    "column": r["name"],
                    "type": r["type"],
                    "nullable": not bool(r["notnull"]),
                    "primary_key": bool(r["pk"]),
                    "default": r["dflt_value"],
                }
                for r in rows
            ]
            return {"table": clean, "columns": cols}
        finally:
            conn.close()

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        if database:
            self.resolve_database(database)
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        conn = self._connect(readonly=True)
        try:
            cur = conn.execute(cleaned)
            if not cur.description:
                return {"row_count": 0, "truncated": False, "max_rows": self.max_rows, "rows": []}
            fetched = cur.fetchmany(self.max_rows + 1)
            rows = [dict(r) for r in fetched]
            return self._apply_mask_and_limit(rows)
        finally:
            conn.close()

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        if database:
            self.resolve_database(database)
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        conn = self._connect(readonly=False)
        try:
            cur = conn.execute(cleaned)
            conn.commit()
            return {"ok": True, "rows_affected": cur.rowcount if cur.rowcount >= 0 else 0}
        finally:
            conn.close()


class MSSQLAdapter(BaseDatabaseAdapter):
    """Microsoft SQL Server (MSSQL) 适配器（基于纯 Python pytds，支持按 database 参数切换）。"""

    def _connect(self, database: str | None = None):
        import pytds

        # 仅 test_connection / list_databases 且未配置默认库时会回退到 master 系统库；
        # 所有业务数据操作在调用前都会经过 _require_database 校验。
        target_db = (database or "").strip() or self.default_database() or "master"
        return pytds.connect(
            server=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 1433),
            database=target_db,
            user=self.ds.get("username") or "sa",
            password=self.ds.get("password") or "",
            timeout=self.timeout_seconds,
            as_dict=True,
        )

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT @@VERSION AS ver")
                row = cur.fetchone()
        return {
            "ok": True,
            "db_type": "mssql",
            "version": str(row["ver"]).splitlines()[0] if row else "unknown",
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    def list_databases(self) -> list[str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT name FROM sys.databases WHERE state = 0 ORDER BY name")
                return [str(r["name"]) for r in cur.fetchall()]

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        db = self._require_database(database)
        sql = """
            SELECT TABLE_SCHEMA AS [schema], TABLE_NAME AS [name], TABLE_TYPE AS [type]
            FROM INFORMATION_SCHEMA.TABLES
            ORDER BY TABLE_SCHEMA, TABLE_NAME
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = [_normalize_row(r) for r in cur.fetchall()]
                for row in rows:
                    row["database"] = db
                return rows

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        db = self._require_database(database)
        clean = _validate_identifier(table_name)
        if "." in clean:
            schema, tbl = clean.split(".", 1)
        else:
            schema, tbl = "dbo", clean

        sql = """
            SELECT
                COLUMN_NAME AS [column],
                DATA_TYPE AS [type],
                IS_NULLABLE AS [nullable],
                COLUMN_DEFAULT AS [default]
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
            ORDER BY ORDINAL_POSITION
        """
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (schema, tbl))
                cols = [_normalize_row(r) for r in cur.fetchall()]
        return {"database": db, "table": f"{schema}.{tbl}", "columns": cols}

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                if not cur.description:
                    return {"row_count": 0, "truncated": False, "max_rows": self.max_rows, "rows": []}
                fetched = cur.fetchmany(self.max_rows + 1)
                return self._apply_mask_and_limit(list(fetched))

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect(db) as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            conn.commit()
        return {"ok": True, "rows_affected": affected}


class MongoDBAdapter(BaseDatabaseAdapter):
    """MongoDB 文档数据库适配器（支持按 database 参数切换数据库）。"""

    def _client(self):
        from pymongo import MongoClient

        host = self.ds.get("host") or "localhost"
        port = int(self.ds.get("port") or 27017)
        username = self.ds.get("username") or ""
        password = self.ds.get("password") or ""
        auth_source = (self.ds.get("extra_options") or {}).get("authSource", "admin")
        timeout_ms = self.timeout_seconds * 1000
        if host.startswith(("mongodb://", "mongodb+srv://")):
            return MongoClient(host, serverSelectionTimeoutMS=timeout_ms)
        kwargs: dict[str, Any] = {
            "host": host,
            "port": port,
            "serverSelectionTimeoutMS": timeout_ms,
        }
        if username:
            kwargs["username"] = username
            kwargs["password"] = password
            kwargs["authSource"] = auth_source
        return MongoClient(**kwargs)

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        client = self._client()
        try:
            info = client.server_info()
            return {
                "ok": True,
                "db_type": "mongodb",
                "version": f"MongoDB {info.get('version', 'unknown')}",
                "latency_ms": int((time.perf_counter() - start) * 1000),
            }
        finally:
            client.close()

    def list_databases(self) -> list[str]:
        client = self._client()
        try:
            return sorted(str(name) for name in client.list_database_names())
        finally:
            client.close()

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        db_name = self._require_database(database)
        client = self._client()
        try:
            db = client[db_name]
            names = sorted(db.list_collection_names())
            return [{"name": n, "type": "collection", "database": db_name} for n in names]
        finally:
            client.close()

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        clean = _validate_identifier(table_name)
        db_name = self._require_database(database)
        client = self._client()
        try:
            col = client[db_name][clean]
            sample = list(col.find({}, limit=5))
            field_types: dict[str, set[str]] = {}
            for doc in sample:
                for k, v in doc.items():
                    field_types.setdefault(k, set()).add(type(v).__name__)
            columns = [
                {"column": k, "type": ", ".join(sorted(types))}
                for k, types in field_types.items()
            ]
            return {
                "database": db_name,
                "collection": clean,
                "estimated_count": col.estimated_document_count(),
                "inferred_fields": columns,
            }
        finally:
            client.close()

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        """接收 JSON 格式查询描述：{"collection": "users", "action": "find", "filter": {}, "limit": 20}。"""
        try:
            payload = json.loads(statement) if isinstance(statement, str) else statement
        except json.JSONDecodeError as exc:
            raise ValueError(
                'MongoDB 查询必须为合法 JSON，例如：{"collection": "users", "action": "find", "filter": {}, "limit": 20}'
            ) from exc

        collection_name = _validate_identifier(str(payload.get("collection", "")))
        action = str(payload.get("action", "find")).lower()
        pipeline = payload.get("pipeline")
        validate_mongo_operation(action, pipeline, mode="readonly")

        # 优先使用调用参数 database；也兼容在 JSON 查询体内通过 database 字段显式指定
        db_name = self._require_database((database or "").strip() or str(payload.get("database") or "").strip())
        limit = min(int(payload.get("limit") or self.max_rows), self.max_rows)
        client = self._client()
        try:
            col = client[db_name][collection_name]
            if action == "count":
                cnt = col.count_documents(payload.get("filter") or {})
                return {"row_count": 1, "truncated": False, "max_rows": self.max_rows, "rows": [{"count": cnt}]}
            if action == "aggregate":
                docs = list(col.aggregate(pipeline or []))[: self.max_rows + 1]
                return self._apply_mask_and_limit(docs)
            cursor = col.find(payload.get("filter") or {}, payload.get("projection"))
            if payload.get("sort"):
                cursor = cursor.sort(list(payload["sort"].items()))
            docs = list(cursor.limit(limit + 1))
            return self._apply_mask_and_limit(docs)
        finally:
            client.close()

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        try:
            payload = json.loads(statement) if isinstance(statement, str) else statement
        except json.JSONDecodeError as exc:
            raise ValueError("MongoDB 写操作指令必须为合法 JSON。") from exc

        collection_name = _validate_identifier(str(payload.get("collection", "")))
        action = str(payload.get("action", "")).lower()
        validate_mongo_operation(action, payload.get("pipeline"), mode=self.mode)

        db_name = self._require_database((database or "").strip() or str(payload.get("database") or "").strip())
        client = self._client()
        try:
            col = client[db_name][collection_name]
            if action == "insert_one":
                res = col.insert_one(payload["document"])
                return {"ok": True, "inserted_id": str(res.inserted_id), "rows_affected": 1}
            if action == "update_many":
                flt = payload.get("filter") or {}
                if self.block_dangerous and not flt:
                    raise SecurityViolationError("安全护栏禁止执行空 filter 的批量更新。")
                res = col.update_many(flt, payload["update"])
                return {"ok": True, "rows_affected": res.modified_count}
            if action == "delete_many":
                flt = payload.get("filter") or {}
                if self.block_dangerous and not flt:
                    raise SecurityViolationError("安全护栏禁止执行空 filter 的批量删除。")
                res = col.delete_many(flt)
                return {"ok": True, "rows_affected": res.deleted_count}
            raise SecurityViolationError(f"不支持的写操作 `{action}`。")
        finally:
            client.close()


class RedisAdapter(BaseDatabaseAdapter):
    """Redis 键值数据库适配器（`database` 参数为数字 DB 索引）。"""

    def _client(self, database: str | None = None):
        import redis

        # 仅 test_connection / list_databases 在未配置默认库时使用 DB 0 建立实例级连接；
        # 业务数据操作前均通过 _require_database 校验，不会静默落到 DB 0。
        raw_index = (database or "").strip() or self.default_database() or "0"
        try:
            db_index = int(raw_index)
        except ValueError as exc:
            raise ValueError(f"Redis 数据源 `database` 必须为数字 DB 索引，收到：{raw_index}") from exc
        return redis.Redis(
            host=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 6379),
            db=db_index,
            username=self.ds.get("username") or None,
            password=self.ds.get("password") or None,
            socket_timeout=self.timeout_seconds,
            socket_connect_timeout=self.timeout_seconds,
            decode_responses=True,
        )

    def database_allowed(self, database: str | None) -> bool:
        db = (database or "").strip()
        if not db:
            return True
        try:
            normalized = str(int(db))
        except ValueError:
            return False
        return super().database_allowed(normalized)

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        client = self._client(self.default_database() or "0")
        try:
            info = client.info("server")
            return {
                "ok": True,
                "db_type": "redis",
                "version": f"Redis {info.get('redis_version', 'unknown')}",
                "latency_ms": int((time.perf_counter() - start) * 1000),
            }
        finally:
            client.close()

    def list_databases(self) -> list[str]:
        # 使用 DB 0 读取实例配置中的 databases 数量，仅做枚举，不读写任何业务键
        client = self._client("0")
        try:
            count = 16
            try:
                conf = client.config_get("databases")
                if isinstance(conf, dict) and "databases" in conf:
                    count = int(conf["databases"])
            except Exception:
                count = 16
            return [str(i) for i in range(max(count, 1))]
        finally:
            client.close()

    def list_tables(self, database: str | None = None) -> list[dict[str, Any]]:
        db = self._require_database(database)
        client = self._client(db)
        try:
            _, keys = client.scan(cursor=0, count=min(self.max_rows, 100))
            return [{"name": k, "type": client.type(k), "database": db} for k in keys[: self.max_rows]]
        finally:
            client.close()

    def describe_table(self, table_name: str, database: str | None = None) -> dict[str, Any]:
        db = self._require_database(database)
        client = self._client(db)
        try:
            key_type = client.type(table_name)
            ttl = client.ttl(table_name)
            return {"database": db, "key": table_name, "type": key_type, "ttl_seconds": ttl}
        finally:
            client.close()

    def _parse_command(self, statement: str) -> tuple[str, list[Any]]:
        import shlex

        parts = shlex.split(statement.strip())
        if not parts:
            raise ValueError("Redis 命令不能为空。")
        return parts[0], parts[1:]

    def execute_query(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        cmd, args = self._parse_command(statement)
        normalized = validate_redis_command(cmd, args, mode="readonly")
        client = self._client(db)
        try:
            result = client.execute_command(normalized, *args)
            if isinstance(result, list):
                rows = [{"index": i, "value": v} for i, v in enumerate(result)]
                return self._apply_mask_and_limit(rows)
            if isinstance(result, dict):
                return self._apply_mask_and_limit([result])
            return {"row_count": 1, "truncated": False, "max_rows": self.max_rows, "rows": [{"result": result}]}
        finally:
            client.close()

    def execute_write(
        self,
        statement: str,
        params: dict[str, Any] | None = None,
        database: str | None = None,
    ) -> dict[str, Any]:
        db = self._require_database(database)
        if self.mode != "readwrite":
            raise SecurityViolationError("当前 Redis 数据源处于只读模式，禁止执行写入操作。")
        cmd, args = self._parse_command(statement)
        normalized = validate_redis_command(cmd, args, mode=self.mode)
        client = self._client(db)
        try:
            result = client.execute_command(normalized, *args)
            return {"ok": True, "result": str(result), "rows_affected": 1}
        finally:
            client.close()


ADAPTER_REGISTRY: dict[str, type[BaseDatabaseAdapter]] = {
    "postgresql": PostgresAdapter,
    "postgres": PostgresAdapter,
    "mysql": MySQLAdapter,
    "mariadb": MySQLAdapter,
    "sqlite": SQLiteAdapter,
    "mssql": MSSQLAdapter,
    "sqlserver": MSSQLAdapter,
    "mongodb": MongoDBAdapter,
    "mongo": MongoDBAdapter,
    "redis": RedisAdapter,
}


def get_adapter(ds: dict[str, Any]) -> BaseDatabaseAdapter:
    """根据数据源类型返回对应适配器实例。"""
    db_type = str(ds.get("db_type", "")).strip().lower()
    adapter_cls = ADAPTER_REGISTRY.get(db_type)
    if not adapter_cls:
        raise ValueError(f"不支持的数据库类型：`{db_type}`")
    return adapter_cls(ds)
