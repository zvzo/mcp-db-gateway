"""安全校验、凭据加密、Token 鉴权与结果脱敏引擎。"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any

import sqlparse
from cryptography.fernet import Fernet, InvalidToken
from sqlparse.sql import Token
from sqlparse.tokens import Keyword, Comment


# 只读模式允许的 SQL 首关键字
READONLY_SQL_PREFIXES = frozenset({
    "SELECT",
    "WITH",
    "SHOW",
    "DESCRIBE",
    "DESC",
    "EXPLAIN",
    "PRAGMA",
})

# 只读模式中无论出现在何处都必须拦截的写/高危关键字（防止 WITH CTE 夹带写操作）
FORBIDDEN_IN_READONLY_KEYWORDS = frozenset({
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "MERGE",
    "GRANT",
    "REVOKE",
    "EXEC",
    "EXECUTE",
    "CALL",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "COPY",
    "LOCK",
})

# 即使在读写模式下也默认拦截的高危关键字组合
ALWAYS_DANGEROUS_PATTERNS = (
    re.compile(r"\bDROP\s+(DATABASE|SCHEMA)\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
    re.compile(r"\bFLUSH\s+(ALL|DB|PRIVILEGES)\b", re.IGNORECASE),
)

# Redis 只读白名单命令
REDIS_READONLY_COMMANDS = frozenset({
    "PING",
    "DBSIZE",
    "INFO",
    "TYPE",
    "TTL",
    "PTTL",
    "EXISTS",
    "GET",
    "MGET",
    "STRLEN",
    "KEYS",
    "SCAN",
    "HGET",
    "HMGET",
    "HGETALL",
    "HKEYS",
    "HVALS",
    "HLEN",
    "HEXISTS",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "SMEMBERS",
    "SCARD",
    "SISMEMBER",
    "ZRANGE",
    "ZREVRANGE",
    "ZRANGEBYSCORE",
    "ZCARD",
    "ZSCORE",
})

# Redis 高危命令（读写模式也默认禁止，防止破坏实例）
REDIS_FORBIDDEN_COMMANDS = frozenset({
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "CONFIG",
    "SLAVEOF",
    "REPLICAOF",
    "DEBUG",
    "EVAL",
    "EVALSHA",
    "SCRIPT",
    "ACL",
    "MODULE",
})


class SecurityViolationError(ValueError):
    """当查询或命令触发安全护栏时抛出的异常。"""


class SecretCipher:
    """使用 Fernet 对称加密托管数据库密码与敏感凭据。"""

    def __init__(self, master_key: str, key_file_path: os.PathLike[str] | str) -> None:
        key_bytes = self._resolve_key(master_key, key_file_path)
        self._fernet = Fernet(key_bytes)
        self._raw_key = key_bytes

    @staticmethod
    def _resolve_key(master_key: str, key_file_path: os.PathLike[str] | str) -> bytes:
        clean_key = master_key.strip()
        if clean_key:
            # 支持直接传入 Fernet 密钥，也兼容传入任意口令字符串并派生为 32 字节 Fernet key
            try:
                raw = clean_key.encode("utf-8")
                Fernet(raw)
                return raw
            except Exception:
                import base64

                digest = hashlib.sha256(clean_key.encode("utf-8")).digest()
                return base64.urlsafe_b64encode(digest)

        if os.path.exists(key_file_path):
            with open(key_file_path, "rb") as f:
                saved = f.read().strip()
                Fernet(saved)
                return saved

        generated = Fernet.generate_key()
        with open(key_file_path, "wb") as f:
            f.write(generated)
        try:
            os.chmod(key_file_path, 0o600)
        except OSError:
            # Windows 等平台可能不支持 POSIX chmod，忽略即可
            pass
        return generated

    def encrypt(self, plaintext: str) -> str:
        """加密明文字符串，空字符串直接返回空。"""
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """解密密文字符串。"""
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("凭据解密失败，请检查 GATEWAY_MASTER_KEY 是否发生变更。") from exc

    def sign_session(self, payload: dict[str, Any], ttl_seconds: int = 86400) -> str:
        """签发管理后台短期 Session Token。"""
        data = {**payload, "exp": int(time.time()) + ttl_seconds}
        raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        import base64

        b64 = base64.urlsafe_b64encode(raw).decode("utf-8")
        sig = hmac.new(self._raw_key, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_session(self, token: str) -> dict[str, Any] | None:
        """校验管理后台 Session Token，失败或过期返回 None。"""
        if not token or "." not in token:
            return None
        b64, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(self._raw_key, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        try:
            import base64

            raw = base64.urlsafe_b64decode(b64.encode("utf-8"))
            data = json.loads(raw.decode("utf-8"))
            if int(data.get("exp", 0)) < int(time.time()):
                return None
            return data
        except Exception:
            return None


def generate_mcp_token() -> tuple[str, str, str]:
    """生成 MCP 访问令牌，返回 (明文token, 哈希值, 脱敏前缀)。"""
    raw_token = f"mcp_{secrets.token_urlsafe(32)}"
    token_hash = hash_token(raw_token)
    preview = f"{raw_token[:10]}...{raw_token[-4:]}"
    return raw_token, token_hash, preview


def hash_token(token: str) -> str:
    """计算 Token 的 SHA-256 摘要，数据库中只落摘要不落明文。"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _strip_comments_and_split(sql: str) -> list[Any]:
    """清理 SQL 注释并拆分为非空语句列表。"""
    cleaned = sqlparse.format(sql, strip_comments=True).strip()
    if not cleaned:
        raise SecurityViolationError("SQL 语句不能为空。")
    statements = [stmt for stmt in sqlparse.parse(cleaned) if str(stmt).strip(" ;")]
    if not statements:
        raise SecurityViolationError("SQL 语句不能为空。")
    if len(statements) > 1:
        raise SecurityViolationError("安全策略禁止单次执行多条 SQL 语句（请拆分执行）。")
    return statements


def _iter_meaningful_tokens(statement: Any) -> list[Token]:
    """扁平提取有效词法 Token，过滤空白与注释。"""
    tokens: list[Token] = []
    for token in statement.flatten():
        if token.is_whitespace or token.ttype in Comment:
            continue
        tokens.append(token)
    return tokens


def validate_sql(
    sql: str,
    mode: str,
    allow_write_tool: bool = False,
    block_dangerous: bool = True,
) -> str:
    """校验 SQL 安全性并返回清洗后的单条 SQL。

    Args:
        sql: 待校验的 SQL 文本。
        mode: 数据源权限模式（readonly / readwrite）。
        allow_write_tool: 当前是否通过写工具调用。
        block_dangerous: 是否拦截无 WHERE 的 UPDATE/DELETE 与删库命令。
    """
    statements = _strip_comments_and_split(sql)
    stmt = statements[0]
    tokens = _iter_meaningful_tokens(stmt)
    if not tokens:
        raise SecurityViolationError("未识别到有效的 SQL 指令。")

    first_word = tokens[0].value.upper()
    cleaned_sql = str(stmt).strip().rstrip(";").strip()

    if mode == "readonly" or not allow_write_tool:
        if first_word not in READONLY_SQL_PREFIXES:
            raise SecurityViolationError(
                f"当前处于只读模式，禁止执行 `{first_word}` 语句，仅允许 SELECT / WITH / SHOW / DESCRIBE / EXPLAIN。"
            )
        for token in tokens:
            val_upper = token.value.upper()
            if token.ttype in Keyword and val_upper in FORBIDDEN_IN_READONLY_KEYWORDS:
                raise SecurityViolationError(
                    f"只读模式检测到受限写关键字 `{val_upper}`，已拦截。"
                )
            # 防止 SELECT ... INTO OUTFILE / INTO TABLE
            if token.ttype in Keyword and val_upper == "INTO" and first_word == "SELECT":
                raise SecurityViolationError("只读模式禁止执行 SELECT ... INTO 写入操作。")
        return cleaned_sql

    # 读写模式校验
    if block_dangerous:
        for pattern in ALWAYS_DANGEROUS_PATTERNS:
            if pattern.search(cleaned_sql):
                raise SecurityViolationError("检测到高危语句（DROP DATABASE / TRUNCATE 等），已被安全护栏拦截。")
        if first_word in {"DELETE", "UPDATE"}:
            has_where = any(t.ttype in Keyword and t.value.upper() == "WHERE" for t in tokens)
            if not has_where:
                raise SecurityViolationError(
                    f"安全策略禁止执行不带 WHERE 条件的 `{first_word}` 语句，请补充明确的过滤条件。"
                )

    return cleaned_sql


def validate_redis_command(command: str, args: list[Any], mode: str) -> str:
    """校验 Redis 命令合法性，返回标准化大写命令名。"""
    cmd = command.strip().upper()
    if not cmd:
        raise SecurityViolationError("Redis 命令不能为空。")
    if cmd in REDIS_FORBIDDEN_COMMANDS:
        raise SecurityViolationError(f"安全护栏禁止执行高危 Redis 命令 `{cmd}`。")
    if mode == "readonly" and cmd not in REDIS_READONLY_COMMANDS:
        raise SecurityViolationError(
            f"当前 Redis 数据源为只读模式，不允许执行写命令 `{cmd}`。"
        )
    if cmd == "KEYS" and args and str(args[0]) == "*":
        # 允许 KEYS 但提醒或保持受控；此处限制由适配器加截断保护
        pass
    return cmd


def validate_mongo_operation(action: str, pipeline: list[dict[str, Any]] | None, mode: str) -> None:
    """校验 MongoDB 操作与聚合管道安全性。"""
    act = action.strip().lower()
    readonly_actions = {"find", "count", "aggregate", "distinct"}
    write_actions = {"insert_one", "update_many", "delete_many"}

    if mode == "readonly" and act not in readonly_actions:
        raise SecurityViolationError(f"当前 MongoDB 数据源为只读模式，禁止执行 `{act}`。")
    if act not in readonly_actions | write_actions:
        raise SecurityViolationError(f"不支持的 MongoDB 操作 `{act}`。")

    if act == "aggregate" and pipeline:
        for stage in pipeline:
            if isinstance(stage, dict):
                for key in stage:
                    if key in {"$out", "$merge"} and mode == "readonly":
                        raise SecurityViolationError(
                            f"只读模式禁止在聚合管道中使用写入阶段 `{key}`。"
                        )


def mask_records(
    rows: list[dict[str, Any]],
    masked_columns: list[str],
    max_rows: int,
) -> tuple[list[dict[str, Any]], bool]:
    """对返回结果执行敏感列脱敏和最大行数截断。

    Returns:
        (处理后的记录列表, 是否发生截断)
    """
    truncated = len(rows) > max_rows
    sliced = rows[:max_rows]

    normalized_masks = {col.strip().lower() for col in masked_columns if col.strip()}
    if not normalized_masks:
        return sliced, truncated

    masked_rows: list[dict[str, Any]] = []
    for row in sliced:
        new_row: dict[str, Any] = {}
        for k, v in row.items():
            key_lower = str(k).lower()
            if key_lower in normalized_masks and v is not None:
                new_row[k] = "***"
            else:
                new_row[k] = _serialize_value(v)
        masked_rows.append(new_row)
    return masked_rows, truncated


def _serialize_value(value: Any) -> Any:
    """将数据库特殊类型安全转换为 JSON 可序列化值。"""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes:{len(value)}>"
    if isinstance(value, dict):
        return {str(k): _serialize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize_value(item) for item in value]
    return str(value)
