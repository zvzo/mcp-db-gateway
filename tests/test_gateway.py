"""网关核心安全引擎与端到端 MCP 协议测试。"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import settings
from app.db_adapters import MySQLAdapter, PostgresAdapter, RedisAdapter
from app.main import create_app
from app.security import (
    SecretCipher,
    SecurityViolationError,
    mask_records,
    validate_mongo_operation,
    validate_redis_command,
    validate_sql,
)


class SecurityEngineTests(unittest.TestCase):
    """测试加解密、SQL/Redis/Mongo 安全拦截与脱敏逻辑。"""

    def test_cipher_roundtrip_and_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cipher = SecretCipher("", Path(tmp) / ".master.key")
            encrypted = cipher.encrypt("super-secret-db-pass")
            self.assertNotEqual(encrypted, "super-secret-db-pass")
            self.assertEqual(cipher.decrypt(encrypted), "super-secret-db-pass")

            token = cipher.sign_session({"role": "admin"}, ttl_seconds=60)
            parsed = cipher.verify_session(token)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["role"], "admin")
            self.assertIsNone(cipher.verify_session(token + "tamper"))

    def test_sql_readonly_guardrails(self) -> None:
        self.assertEqual(
            validate_sql("SELECT id, name FROM users LIMIT 10;", mode="readonly"),
            "SELECT id, name FROM users LIMIT 10",
        )
        # 多语句注入拦截
        with self.assertRaises(SecurityViolationError):
            validate_sql("SELECT 1; DROP TABLE users;", mode="readonly")
        # CTE 夹带写操作拦截
        with self.assertRaises(SecurityViolationError):
            validate_sql(
                "WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x",
                mode="readonly",
            )
        # 注释绕过拦截
        with self.assertRaises(SecurityViolationError):
            validate_sql("/* select */ DELETE FROM users WHERE id = 1", mode="readonly")
        # SELECT INTO 拦截
        with self.assertRaises(SecurityViolationError):
            validate_sql("SELECT * INTO tmp_users FROM users", mode="readonly")

    def test_sql_readwrite_guardrails(self) -> None:
        # 读写模式允许带 WHERE 的更新
        self.assertIn(
            "UPDATE users",
            validate_sql(
                "UPDATE users SET status = 'ok' WHERE id = 1",
                mode="readwrite",
                allow_write_tool=True,
            ),
        )
        # 拦截无 WHERE 的 DELETE/UPDATE
        with self.assertRaises(SecurityViolationError):
            validate_sql(
                "DELETE FROM users",
                mode="readwrite",
                allow_write_tool=True,
                block_dangerous=True,
            )
        # 拦截删库
        with self.assertRaises(SecurityViolationError):
            validate_sql(
                "DROP DATABASE prod_db",
                mode="readwrite",
                allow_write_tool=True,
                block_dangerous=True,
            )

    def test_redis_and_mongo_guardrails(self) -> None:
        self.assertEqual(validate_redis_command("get", ["k1"], mode="readonly"), "GET")
        with self.assertRaises(SecurityViolationError):
            validate_redis_command("set", ["k1", "v1"], mode="readonly")
        with self.assertRaises(SecurityViolationError):
            validate_redis_command("FLUSHALL", [], mode="readwrite")

        with self.assertRaises(SecurityViolationError):
            validate_mongo_operation(
                "aggregate",
                [{"$match": {}}, {"$out": "stolen"}],
                mode="readonly",
            )

    def test_mask_and_limit(self) -> None:
        rows = [
            {"id": 1, "username": "alice", "password": "123", "api_key": "sk-abc"},
            {"id": 2, "username": "bob", "password": "456", "api_key": "sk-xyz"},
            {"id": 3, "username": "carol", "password": "789", "api_key": "sk-000"},
        ]
        masked, truncated = mask_records(rows, ["password", "api_key"], max_rows=2)
        self.assertTrue(truncated)
        self.assertEqual(len(masked), 2)
        self.assertEqual(masked[0]["password"], "***")
        self.assertEqual(masked[0]["api_key"], "***")
        self.assertEqual(masked[0]["username"], "alice")


class DatabasePolicyTests(unittest.TestCase):
    """测试多数据库访问范围与显式 database 解析策略。"""

    def test_instance_level_allows_any_database(self) -> None:
        adapter = PostgresAdapter({"name": "pg", "db_type": "postgresql", "database_name": "", "allowed_databases": []})
        self.assertEqual(adapter.database_access_mode(), "all")
        self.assertEqual(adapter.resolve_database("any_db"), "any_db")
        self.assertEqual(adapter.resolve_database(None), "")
        # 未设置默认库且未显式传 database 时不得静默回退，直接报错
        with self.assertRaises(ValueError):
            adapter.list_tables(None)

    def test_allowed_database_restriction(self) -> None:
        adapter = PostgresAdapter(
            {"name": "pg", "db_type": "postgresql", "database_name": "", "allowed_databases": ["app_db", "report_db"]}
        )
        self.assertEqual(adapter.database_access_mode(), "restricted")
        self.assertEqual(adapter.resolve_database("app_db"), "app_db")
        with self.assertRaises(SecurityViolationError):
            adapter.resolve_database("secret_db")

    def test_default_database_limits_scope_when_allowed_empty(self) -> None:
        adapter = MySQLAdapter({"name": "my", "db_type": "mysql", "database_name": "orders", "allowed_databases": []})
        self.assertEqual(adapter.resolve_database(None), "orders")
        self.assertEqual(adapter.resolve_database("orders"), "orders")
        with self.assertRaises(SecurityViolationError):
            adapter.resolve_database("other_db")
        wildcard = MySQLAdapter(
            {"name": "my", "db_type": "mysql", "database_name": "orders", "allowed_databases": ["*"]}
        )
        self.assertEqual(wildcard.resolve_database("other_db"), "other_db")

    def test_redis_database_index_policy(self) -> None:
        adapter = RedisAdapter({"name": "r", "db_type": "redis", "database_name": "", "allowed_databases": ["0", "1"]})
        self.assertEqual(adapter.resolve_database("1"), "1")
        with self.assertRaises(SecurityViolationError):
            adapter.resolve_database("2")
        with self.assertRaises(ValueError):
            RedisAdapter({"name": "r2", "db_type": "redis", "database_name": "", "allowed_databases": []}).list_tables()


class EndToEndMCPFlowTests(unittest.TestCase):
    """使用真实 SQLite 数据库测试管理 API 与 MCP Streamable HTTP 完整流程。"""

    def test_end_to_end_sqlite_mcp_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_db = tmp_path / "sample.db"
            conn = sqlite3.connect(sample_db)
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)")
            conn.execute("INSERT INTO users VALUES (1, 'a@test.com', 'secret123')")
            conn.commit()
            conn.close()

            orig_data_dir = settings.data_dir
            orig_pwd = settings.admin_password
            settings.data_dir = str(tmp_path / "gw_data")
            settings.admin_password = "test-admin-password"
            try:
                app = create_app()
                client = TestClient(app)

                # 1. 登录管理台
                login_res = client.post("/api/auth/login", json={"password": "test-admin-password"})
                self.assertEqual(login_res.status_code, 200)

                # 2. 创建 test 环境只读 SQLite 数据源
                ds_res = client.post(
                    "/api/datasources",
                    json={
                        "name": "sample-test",
                        "env": "test",
                        "db_type": "sqlite",
                        "sqlite_path": str(sample_db),
                        "mode": "readonly",
                        "max_rows": 50,
                        "masked_columns": ["password"],
                        "allowed_databases": ["*"],
                    },
                )
                self.assertEqual(ds_res.status_code, 200)
                self.assertEqual(ds_res.json()["item"]["allowed_databases"], ["*"])

                # 3. 测试连接
                ds_id = ds_res.json()["item"]["id"]
                test_res = client.post(f"/api/datasources/{ds_id}/test")
                self.assertTrue(test_res.json()["ok"])

                # 4. 创建仅允许 test 环境的只读 Token
                tok_res = client.post(
                    "/api/tokens",
                    json={"name": "ci-agent", "allowed_envs": ["test"], "allow_write": False},
                )
                self.assertEqual(tok_res.status_code, 200)
                mcp_token = tok_res.json()["item"]["token"]
                headers = {"Authorization": f"Bearer {mcp_token}"}

                # 5. MCP initialize & tools/list
                init_res = client.post(
                    "/mcp/test",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-03-26"},
                    },
                )
                self.assertEqual(init_res.status_code, 200)
                self.assertIn("Mcp-Session-Id", init_res.headers)

                tools_res = client.post(
                    "/mcp/test",
                    headers=headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                tool_names = [t["name"] for t in tools_res.json()["result"]["tools"]]
                self.assertIn("query_readonly", tool_names)
                self.assertIn("list_databases", tool_names)
                self.assertNotIn("execute_write", tool_names)

                # 5.1 list_databases 返回允许访问的数据库（SQLite 为数据库文件名）
                dbs_res = client.post(
                    "/mcp/test",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {"name": "list_databases", "arguments": {}},
                    },
                )
                dbs_text = dbs_res.json()["result"]["content"][0]["text"]
                self.assertIn("sample.db", dbs_text)

                # 6. 调用 query_readonly 并验证脱敏生效
                call_res = client.post(
                    "/mcp/test",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "query_readonly",
                            "arguments": {
                                "statement": "SELECT id, email, password FROM users",
                                "database": "sample.db",
                            },
                        },
                    },
                )
                text_out = call_res.json()["result"]["content"][0]["text"]
                self.assertIn("a@test.com", text_out)
                self.assertNotIn("secret123", text_out)
                self.assertIn("***", text_out)

                # 7. 验证跨环境访问被拒绝
                cross_res = client.post(
                    "/mcp/prod",
                    headers=headers,
                    json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                )
                self.assertEqual(cross_res.status_code, 403)

                # 8. 验证审计日志记录
                audit_res = client.get("/api/audit-logs")
                logs = audit_res.json()["items"]
                self.assertGreaterEqual(len(logs), 1)
                self.assertEqual(logs[0]["status"], "success")
                self.assertEqual(logs[0]["database_name"], "sample.db")
                # list_datasources 返回默认库与可访问范围说明
                ds_logs = [x for x in logs if x["tool_name"] == "list_datasources"]
                if ds_logs:
                    self.assertTrue(ds_logs[0]["statement_preview"])
            finally:
                settings.data_dir = orig_data_dir
                settings.admin_password = orig_pwd


if __name__ == "__main__":
    unittest.main()
