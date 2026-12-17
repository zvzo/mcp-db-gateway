"""多数据库统一适配层（PostgreSQL / MySQL / SQLite / SQL Server / MongoDB / Redis）。"""

from __future__ import annotations

import json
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

    @abstractmethod
    def test_connection(self) -> dict[str, Any]:
        """测试数据库连通性并返回版本信息。"""

    @abstractmethod
    def list_tables(self) -> list[dict[str, Any]]:
        """列出当前数据库中的表、集合或键概览。"""

    @abstractmethod
    def describe_table(self, table_name: str) -> dict[str, Any]:
        """获取指定表或集合的结构信息。"""

    @abstractmethod
    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """执行只读查询并返回脱敏与截断后的结果。"""

    @abstractmethod
    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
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
    """PostgreSQL 适配器。"""

    def _connect(self):
        import psycopg

        return psycopg.connect(
            host=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 5432),
            dbname=self.ds.get("database_name") or "postgres",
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

    def list_tables(self) -> list[dict[str, Any]]:
        sql = """
            SELECT
                table_schema,
                table_name,
                table_type
            FROM information_schema.tables
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY table_schema, table_name
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [
                    {
                        "schema": r[0],
                        "name": f"{r[0]}.{r[1]}" if r[0] != "public" else r[1],
                        "type": r[2],
                    }
                    for r in cur.fetchall()
                ]

    def describe_table(self, table_name: str) -> dict[str, Any]:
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
        with self._connect() as conn:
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
        return {"table": f"{schema}.{tbl}", "columns": cols}

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect() as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute(cleaned)
                if not cur.description:
                    return {"row_count": 0, "truncated": False, "max_rows": self.max_rows, "rows": []}
                col_names = [desc.name for desc in cur.description]
                fetched = cur.fetchmany(self.max_rows + 1)
                rows = [dict(zip(col_names, row)) for row in fetched]
                return self._apply_mask_and_limit(rows)

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            conn.commit()
        return {"ok": True, "rows_affected": affected}


class MySQLAdapter(BaseDatabaseAdapter):
    """MySQL / MariaDB 适配器。"""

    def _connect(self):
        import pymysql
        from pymysql.cursors import DictCursor

        return pymysql.connect(
            host=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 3306),
            database=self.ds.get("database_name") or None,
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
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION() AS ver")
                row = cur.fetchone()
        return {
            "ok": True,
            "db_type": "mysql",
            "version": str(row["ver"]) if row else "unknown",
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    def list_tables(self) -> list[dict[str, Any]]:
        sql = """
            SELECT TABLE_NAME AS name, TABLE_TYPE AS type, TABLE_COMMENT AS comment
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = DATABASE()
            ORDER BY TABLE_NAME
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [_normalize_row(r) for r in cur.fetchall()]

    def describe_table(self, table_name: str) -> dict[str, Any]:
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
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s
            ORDER BY ORDINAL_POSITION
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (clean,))
                cols = [_normalize_row(r) for r in cur.fetchall()]
        return {"table": clean, "columns": cols}

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
                cur.execute(cleaned)
                fetched = cur.fetchmany(self.max_rows + 1)
                return self._apply_mask_and_limit(list(fetched))

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect() as conn:
            with conn.cursor() as cur:
                affected = cur.execute(cleaned)
            conn.commit()
        return {"ok": True, "rows_affected": int(affected or 0)}


class SQLiteAdapter(BaseDatabaseAdapter):
    """SQLite 本地文件数据库适配器。"""

    def _connect(self, readonly: bool = False) -> sqlite3.Connection:
        db_path = self.ds.get("sqlite_path") or self.ds.get("database_name") or ""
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

    def list_tables(self) -> list[dict[str, Any]]:
        conn = self._connect(readonly=True)
        try:
            rows = conn.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return [{"name": r["name"], "type": r["type"]} for r in rows]
        finally:
            conn.close()

    def describe_table(self, table_name: str) -> dict[str, Any]:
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

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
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

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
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
    """Microsoft SQL Server (MSSQL) 适配器（基于纯 Python pytds）。"""

    def _connect(self):
        import pytds

        return pytds.connect(
            server=self.ds.get("host") or "localhost",
            port=int(self.ds.get("port") or 1433),
            database=self.ds.get("database_name") or "master",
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

    def list_tables(self) -> list[dict[str, Any]]:
        sql = """
            SELECT TABLE_SCHEMA AS [schema], TABLE_NAME AS [name], TABLE_TYPE AS [type]
            FROM INFORMATION_SCHEMA.TABLES
            ORDER BY TABLE_SCHEMA, TABLE_NAME
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [_normalize_row(r) for r in cur.fetchall()]

    def describe_table(self, table_name: str) -> dict[str, Any]:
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
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (schema, tbl))
                cols = [_normalize_row(r) for r in cur.fetchall()]
        return {"table": f"{schema}.{tbl}", "columns": cols}

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cleaned = validate_sql(statement, mode=self.mode, allow_write_tool=False)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                if not cur.description:
                    return {"row_count": 0, "truncated": False, "max_rows": self.max_rows, "rows": []}
                fetched = cur.fetchmany(self.max_rows + 1)
                return self._apply_mask_and_limit(list(fetched))

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        cleaned = validate_sql(
            statement,
            mode=self.mode,
            allow_write_tool=True,
            block_dangerous=self.block_dangerous,
        )
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(cleaned)
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            conn.commit()
        return {"ok": True, "rows_affected": affected}


class MongoDBAdapter(BaseDatabaseAdapter):
    """MongoDB 文档数据库适配器。"""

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

    def list_tables(self) -> list[dict[str, Any]]:
        db_name = self.ds.get("database_name") or "test"
        client = self._client()
        try:
            db = client[db_name]
            names = sorted(db.list_collection_names())
            return [{"name": n, "type": "collection"} for n in names]
        finally:
            client.close()

    def describe_table(self, table_name: str) -> dict[str, Any]:
        clean = _validate_identifier(table_name)
        db_name = self.ds.get("database_name") or "test"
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
                "collection": clean,
                "estimated_count": col.estimated_document_count(),
                "inferred_fields": columns,
            }
        finally:
            client.close()

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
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

        db_name = self.ds.get("database_name") or "test"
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

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前数据源处于只读模式，禁止执行写入操作。")
        try:
            payload = json.loads(statement) if isinstance(statement, str) else statement
        except json.JSONDecodeError as exc:
            raise ValueError("MongoDB 写操作指令必须为合法 JSON。") from exc

        collection_name = _validate_identifier(str(payload.get("collection", "")))
        action = str(payload.get("action", "")).lower()
        validate_mongo_operation(action, payload.get("pipeline"), mode=self.mode)

        db_name = self.ds.get("database_name") or "test"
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
    """Redis 键值数据库适配器。"""

    def _client(self):
        import redis

        db_index = int(self.ds.get("database_name") or 0)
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

    def test_connection(self) -> dict[str, Any]:
        start = time.perf_counter()
        client = self._client()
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

    def list_tables(self) -> list[dict[str, Any]]:
        client = self._client()
        try:
            _, keys = client.scan(cursor=0, count=min(self.max_rows, 100))
            return [{"name": k, "type": client.type(k)} for k in keys[: self.max_rows]]
        finally:
            client.close()

    def describe_table(self, table_name: str) -> dict[str, Any]:
        client = self._client()
        try:
            key_type = client.type(table_name)
            ttl = client.ttl(table_name)
            return {"key": table_name, "type": key_type, "ttl_seconds": ttl}
        finally:
            client.close()

    def _parse_command(self, statement: str) -> tuple[str, list[Any]]:
        import shlex

        parts = shlex.split(statement.strip())
        if not parts:
            raise ValueError("Redis 命令不能为空。")
        return parts[0], parts[1:]

    def execute_query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cmd, args = self._parse_command(statement)
        normalized = validate_redis_command(cmd, args, mode="readonly")
        client = self._client()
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

    def execute_write(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.mode != "readwrite":
            raise SecurityViolationError("当前 Redis 数据源处于只读模式，禁止执行写入操作。")
        cmd, args = self._parse_command(statement)
        normalized = validate_redis_command(cmd, args, mode=self.mode)
        client = self._client()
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
