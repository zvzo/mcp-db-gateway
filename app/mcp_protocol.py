"""标准 MCP Streamable HTTP 协议路由与工具执行器。"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from app.db_adapters import get_adapter
from app.security import SecurityViolationError
from app.storage import GatewayStorage


SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")


def _jsonrpc_result(req_id: Any, result: dict[str, Any], session_id: str | None = None) -> JSONResponse:
    headers = {"Mcp-Session-Id": session_id} if session_id else {}
    return JSONResponse(
        content={"jsonrpc": "2.0", "id": req_id, "result": result},
        headers=headers,
    )


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    status_code: int = 200,
    session_id: str | None = None,
) -> JSONResponse:
    headers = {"Mcp-Session-Id": session_id} if session_id else {}
    return JSONResponse(
        status_code=status_code,
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        },
        headers=headers,
    )


def _tool_text_response(payload: Any, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _env_allowed(token_info: dict[str, Any], env: str) -> bool:
    allowed = token_info.get("allowed_envs") or []
    return "*" in allowed or env.lower() in allowed


def _build_tools_schema(locked_env: str | None, allow_write_anywhere: bool) -> list[dict[str, Any]]:
    """根据当前网关路由模式和权限动态构建 MCP Tool 清单。"""
    env_prop = {
        "type": "string",
        "description": (
            f"目标环境名称（已锁定为 `{locked_env}`，可省略）"
            if locked_env
            else "目标环境名称，如 local、dev、test、staging、prod"
        ),
    }
    ds_prop = {
        "type": "string",
        "description": (
            "数据源名称。当目标环境只有一个可用数据源时可省略；存在多个数据源时必须明确指定"
            "（若同时传入 database 且仅有一个数据源允许访问该库，会自动匹配该数据源）。"
        ),
    }
    database_prop = {
        "type": "string",
        "description": (
            "目标数据库名称（可选）。规则：数据源配置了默认数据库时可省略（省略即使用默认库）；"
            "数据源未配置默认数据库时必须显式传入，否则调用会报错。数据源若配置了允许访问的数据库范围，"
            "仅可指定范围内的数据库，省略默认库时不受影响；可先调用 list_databases 查看允许的数据库列表。"
            "Redis 的 database 为数字 DB 索引（如 0、1）；SQLite 为单文件库，可省略或填写数据库文件名。"
        ),
    }

    tools: list[dict[str, Any]] = [
        {
            "name": "list_datasources",
            "description": (
                "列出当前令牌有权访问的数据库环境与数据源（含数据库类型、只读/读写模式、"
                "默认数据库 default_database、可访问范围 database_access 与 allowed_databases，不含任何密码）。"
                "database_access=all 表示允许访问实例上全部可见数据库；restricted 表示仅允许 allowed_databases 中的库。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "env": env_prop,
                },
            },
        },
        {
            "name": "list_databases",
            "description": (
                "列出指定数据源（数据库实例）上允许访问的数据库列表。用于实例级数据源"
                "（未设置默认数据库）或配置了 allowed_databases 的数据源：先调用本工具确认可用数据库，"
                "再在 list_tables / describe_table / query_readonly / execute_write 中通过 database 参数指定。"
                "SQLite 返回当前数据库文件名；Redis 返回数字 DB 索引列表。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": ds_prop,
                    "env": env_prop,
                },
            },
        },
        {
            "name": "list_tables",
            "description": (
                "列出指定数据库中的表、集合（MongoDB）或采样键（Redis）。"
                "通过 database 参数指定目标数据库：数据源未设置默认数据库时必须指定；已设置默认库时可省略。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": ds_prop,
                    "database": database_prop,
                    "env": env_prop,
                },
            },
        },
        {
            "name": "describe_table",
            "description": (
                "查看指定表/集合的字段结构、类型与约束，或 Redis 键的类型和 TTL。"
                "通过 database 参数指定目标数据库：数据源未设置默认数据库时必须指定；已设置默认库时可省略。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "table": {
                        "type": "string",
                        "description": "表名、集合名或 Redis Key 名称",
                    },
                    "datasource": ds_prop,
                    "database": database_prop,
                    "env": env_prop,
                },
                "required": ["table"],
            },
        },
        {
            "name": "query_readonly",
            "description": (
                "执行只读查询（SQL 仅允许 SELECT/WITH/SHOW/DESCRIBE/EXPLAIN；"
                "MongoDB 传 JSON 如 {\"collection\":\"users\",\"action\":\"find\",\"filter\":{},\"limit\":20}；"
                "Redis 传只读命令如 GET key）。结果受 max_rows 限制并自动脱敏。"
                "通过 database 参数指定目标数据库：数据源未设置默认数据库时必须指定；已设置默认库时可省略。"
                "PostgreSQL / MySQL / SQL Server 的查询在所选 database 内执行。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "statement": {
                        "type": "string",
                        "description": "只读 SQL、MongoDB JSON 查询或 Redis 只读命令",
                    },
                    "datasource": ds_prop,
                    "database": database_prop,
                    "env": env_prop,
                },
                "required": ["statement"],
            },
        },
    ]

    if allow_write_anywhere:
        tools.append(
            {
                "name": "execute_write",
                "description": (
                    "在允许读写的非生产数据源上执行写入/DDL 操作。受安全护栏保护，默认禁止无 WHERE 的修改或删库命令。"
                    "通过 database 参数指定目标数据库：数据源未设置默认数据库时必须指定；已设置默认库时可省略。"
                    "写入仅对所选数据库生效，且数据源与允许范围校验同样生效。"
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "statement": {
                            "type": "string",
                            "description": "写 SQL、MongoDB JSON 写操作或 Redis 写命令",
                        },
                        "datasource": ds_prop,
                        "database": database_prop,
                        "env": env_prop,
                    },
                    "required": ["statement"],
                },
            }
        )

    return tools


def create_mcp_router(storage: GatewayStorage) -> APIRouter:
    """创建 MCP Streamable HTTP 路由（支持 /mcp 与 /mcp/{env}）。"""
    router = APIRouter(tags=["MCP Gateway"])

    def _authenticate(authorization: str | None, token_query: str | None) -> dict[str, Any] | None:
        raw_token = ""
        if authorization and authorization.lower().startswith("bearer "):
            raw_token = authorization[7:].strip()
        elif token_query:
            raw_token = token_query.strip()
        if not raw_token:
            return None
        return storage.verify_mcp_token(raw_token)

    def _resolve_target_datasource(
        token_info: dict[str, Any],
        locked_env: str | None,
        arg_env: str | None,
        arg_ds: str | None,
        include_secret: bool = False,
        arg_db: str | None = None,
    ) -> dict[str, Any]:
        target_env = (locked_env or arg_env or "").strip().lower()
        if locked_env and arg_env and arg_env.strip().lower() != locked_env:
            raise SecurityViolationError(
                f"当前 MCP 端点已锁定为 `{locked_env}` 环境，禁止跨环境访问 `{arg_env}`。"
            )

        if target_env and not _env_allowed(token_info, target_env):
            raise SecurityViolationError(f"当前令牌无权访问环境 `{target_env}`。")

        ds_name = (arg_ds or "").strip()
        if ds_name:
            ds = storage.get_datasource_by_name(
                ds_name,
                env=target_env or None,
                include_secret=include_secret,
            )
            if not ds or not ds["enabled"]:
                raise ValueError(f"未找到已启用的数据源 `{ds_name}`。")
            if not _env_allowed(token_info, ds["env"]):
                raise SecurityViolationError(f"当前令牌无权访问数据源 `{ds_name}` 所属环境 `{ds['env']}`。")
            return ds

        # 未指定数据源名时：若目标环境下只有一个已启用数据源则自动选中
        candidates = storage.list_datasources(
            env=target_env or None,
            enabled_only=True,
            include_secret=include_secret,
        )
        candidates = [c for c in candidates if _env_allowed(token_info, c["env"])]
        if not candidates:
            raise ValueError("当前权限范围内没有可用的已启用数据源。")
        if len(candidates) > 1 and arg_db:
            # 显式传入了 database 且只有一个数据源允许访问该库时自动匹配该数据源
            compatible = [c for c in candidates if get_adapter(c).database_allowed(arg_db)]
            if len(compatible) == 1:
                return compatible[0]
            if compatible:
                candidates = compatible
        if len(candidates) > 1:
            names = ", ".join(f"{c['name']}({c['env']})" for c in candidates)
            raise ValueError(f"存在多个可用数据源，请在 `datasource` 参数中明确指定：{names}")
        return candidates[0]

    async def _handle_tool_call(
        token_info: dict[str, Any],
        locked_env: str | None,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        start = time.perf_counter()
        arg_env = arguments.get("env")
        arg_ds = arguments.get("datasource")
        arg_db = str(arguments.get("database") or "").strip()
        stmt = str(arguments.get("statement") or arguments.get("table") or "")
        resolved_env = locked_env or (str(arg_env).strip().lower() if arg_env else "")
        resolved_ds_name = str(arg_ds or "")
        resolved_db = arg_db

        try:
            if tool_name == "list_datasources":
                effective_env = locked_env or (str(arg_env).strip().lower() if arg_env else None)
                if effective_env and not _env_allowed(token_info, effective_env):
                    raise SecurityViolationError(f"当前令牌无权访问环境 `{effective_env}`。")
                items = storage.list_datasources(env=effective_env, enabled_only=True, include_secret=False)
                visible = []
                for d in items:
                    if not _env_allowed(token_info, d["env"]):
                        continue
                    ds_adapter = get_adapter(d)
                    allow_all, allowed_list = ds_adapter.allowed_database_policy()
                    visible.append(
                        {
                            "name": d["name"],
                            "env": d["env"],
                            "db_type": d["db_type"],
                            "mode": d["mode"],
                            "max_rows": d["max_rows"],
                            "default_database": d["database_name"] or None,
                            "database_access": "all" if allow_all else "restricted",
                            "allowed_databases": [] if allow_all else allowed_list,
                            "description": d["description"],
                        }
                    )
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=effective_env or "*",
                    datasource_name="",
                    tool_name=tool_name,
                    statement_preview="list_datasources",
                    status="success",
                    rows_affected=len(visible),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response({"datasources": visible})

            if tool_name == "list_databases":
                ds = _resolve_target_datasource(
                    token_info=token_info,
                    locked_env=locked_env,
                    arg_env=arg_env,
                    arg_ds=arg_ds,
                    include_secret=True,
                )
                resolved_env = ds["env"]
                resolved_ds_name = ds["name"]
                adapter = get_adapter(ds)
                all_dbs = await asyncio.to_thread(adapter.list_databases)
                allow_all, allowed_list = adapter.allowed_database_policy()
                if allow_all:
                    databases = list(all_dbs)
                elif all_dbs:
                    lowered_allowed = {item.lower() for item in allowed_list}
                    databases = [d for d in all_dbs if d in allowed_list or d.lower() in lowered_allowed]
                else:
                    databases = list(allowed_list)
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=resolved_env,
                    datasource_name=resolved_ds_name,
                    database_name="",
                    tool_name=tool_name,
                    statement_preview="list_databases",
                    status="success",
                    rows_affected=len(databases),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response(
                    {
                        "datasource": resolved_ds_name,
                        "env": resolved_env,
                        "default_database": ds.get("database_name") or None,
                        "database_access": "all" if allow_all else "restricted",
                        "allowed_databases": [] if allow_all else allowed_list,
                        "databases": databases,
                    }
                )

            ds = _resolve_target_datasource(
                token_info=token_info,
                locked_env=locked_env,
                arg_env=arg_env,
                arg_ds=arg_ds,
                include_secret=True,
                arg_db=arg_db,
            )
            resolved_env = ds["env"]
            resolved_ds_name = ds["name"]
            adapter = get_adapter(ds)
            # 校验 database 是否在允许范围内，并解析最终目标库（未设置默认库且未传 database 时报错）
            resolved_db = adapter.resolve_database(arg_db)

            if tool_name == "list_tables":
                tables = await asyncio.to_thread(adapter.list_tables, resolved_db)
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=resolved_env,
                    datasource_name=resolved_ds_name,
                    database_name=resolved_db,
                    tool_name=tool_name,
                    statement_preview="list_tables",
                    status="success",
                    rows_affected=len(tables),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response(
                    {
                        "datasource": resolved_ds_name,
                        "env": resolved_env,
                        "database": resolved_db or None,
                        "tables": tables,
                    }
                )

            if tool_name == "describe_table":
                table_name = str(arguments.get("table") or "").strip()
                if not table_name:
                    raise ValueError("缺少必填参数 `table`。")
                schema_info = await asyncio.to_thread(adapter.describe_table, table_name, resolved_db)
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=resolved_env,
                    datasource_name=resolved_ds_name,
                    database_name=resolved_db,
                    tool_name=tool_name,
                    statement_preview=f"describe:{table_name}",
                    status="success",
                    rows_affected=len(schema_info.get("columns", [])),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response(schema_info)

            if tool_name == "query_readonly":
                if not stmt.strip():
                    raise ValueError("缺少必填参数 `statement`。")
                res = await asyncio.to_thread(adapter.execute_query, stmt, database=resolved_db)
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=resolved_env,
                    datasource_name=resolved_ds_name,
                    database_name=resolved_db,
                    tool_name=tool_name,
                    statement_preview=stmt,
                    status="success",
                    rows_affected=int(res.get("row_count", 0)),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response(res)

            if tool_name == "execute_write":
                if not token_info.get("allow_write"):
                    raise SecurityViolationError("当前 MCP 访问令牌未授予写入权限。")
                if ds["mode"] != "readwrite":
                    raise SecurityViolationError(
                        f"数据源 `{resolved_ds_name}`（{resolved_env}）处于只读模式，拒绝写入。"
                    )
                if not stmt.strip():
                    raise ValueError("缺少必填参数 `statement`。")
                res = await asyncio.to_thread(adapter.execute_write, stmt, database=resolved_db)
                storage.record_audit(
                    client_name=token_info["name"],
                    token_id=token_info["id"],
                    env=resolved_env,
                    datasource_name=resolved_ds_name,
                    database_name=resolved_db,
                    tool_name=tool_name,
                    statement_preview=stmt,
                    status="success",
                    rows_affected=int(res.get("rows_affected", 0)),
                    duration_ms=int((time.perf_counter() - start) * 1000),
                )
                return _tool_text_response(res)

            raise ValueError(f"未知的工具名称：`{tool_name}`")

        except SecurityViolationError as sec_err:
            storage.record_audit(
                client_name=token_info["name"],
                token_id=token_info["id"],
                env=resolved_env,
                datasource_name=resolved_ds_name,
                database_name=resolved_db,
                tool_name=tool_name,
                statement_preview=stmt,
                status="blocked",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=str(sec_err),
            )
            return _tool_text_response(f"[安全拦截] {sec_err}", is_error=True)

        except Exception as exc:
            storage.record_audit(
                client_name=token_info["name"],
                token_id=token_info["id"],
                env=resolved_env,
                datasource_name=resolved_ds_name,
                database_name=resolved_db,
                tool_name=tool_name,
                statement_preview=stmt,
                status="error",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=str(exc),
            )
            return _tool_text_response(f"[执行失败] {exc}", is_error=True)

    async def _dispatch_mcp_post(
        request: Request,
        locked_env: str | None,
        authorization: str | None,
        token: str | None,
        mcp_session_id: str | None,
    ) -> Response:
        token_info = _authenticate(authorization, token)
        if not token_info:
            return JSONResponse(
                status_code=401,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32001, "message": "未提供有效的 Bearer Token。"},
                },
            )

        if locked_env and not _env_allowed(token_info, locked_env):
            return JSONResponse(
                status_code=403,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32003, "message": f"当前令牌无权接入环境 `{locked_env}`。"},
                },
            )

        try:
            body = await request.json()
        except Exception:
            return _jsonrpc_error(None, -32700, "无效的 JSON 请求体。", status_code=400)

        if not isinstance(body, dict):
            return _jsonrpc_error(None, -32600, "仅支持单个 JSON-RPC 2.0 对象请求。", status_code=400)

        method = body.get("method", "")
        req_id = body.get("id")
        params = body.get("params") or {}
        session_id = mcp_session_id or str(uuid.uuid4())

        # JSON-RPC 通知（无 id）按 Streamable HTTP 规范返回 202 Accepted
        if req_id is None or method.startswith("notifications/"):
            return Response(status_code=202, headers={"Mcp-Session-Id": session_id})

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or SUPPORTED_PROTOCOL_VERSIONS[0])
            negotiated = (
                client_proto
                if client_proto in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[0]
            )
            server_name = f"db-mcp-gateway-{locked_env}" if locked_env else "db-mcp-gateway"
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": True},
                    },
                    "serverInfo": {
                        "name": server_name,
                        "version": "1.0.0",
                    },
                    "instructions": (
                        "统一多环境数据库 MCP 网关。请先调用 list_datasources 了解每个数据源的默认数据库"
                        "（default_database）与允许访问范围（database_access / allowed_databases）；"
                        "若数据源未设置默认数据库，请先调用 list_databases 获取可用数据库列表，"
                        "再在 list_tables / describe_table / query_readonly / execute_write 中通过 database 参数显式指定目标数据库。"
                    ),
                },
                session_id=session_id,
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {}, session_id=session_id)

        if method == "tools/list":
            # 判断当前令牌和目标环境中是否存在可写数据源，决定是否暴露 execute_write
            allow_write_anywhere = False
            if token_info.get("allow_write"):
                visible_ds = storage.list_datasources(
                    env=locked_env,
                    enabled_only=True,
                    include_secret=False,
                )
                allow_write_anywhere = any(
                    d["mode"] == "readwrite" and _env_allowed(token_info, d["env"])
                    for d in visible_ds
                )
            tools = _build_tools_schema(locked_env, allow_write_anywhere)
            return _jsonrpc_result(req_id, {"tools": tools}, session_id=session_id)

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "工具 arguments 必须为 JSON 对象。", session_id=session_id)
            result = await _handle_tool_call(token_info, locked_env, tool_name, arguments)
            return _jsonrpc_result(req_id, result, session_id=session_id)

        return _jsonrpc_error(req_id, -32601, f"不支持的 MCP 方法：`{method}`", session_id=session_id)

    async def _handle_mcp_get(
        request: Request,
        locked_env: str | None,
        authorization: str | None,
        token: str | None,
    ) -> Response:
        token_info = _authenticate(authorization, token)
        if not token_info:
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})
        if locked_env and not _env_allowed(token_info, locked_env):
            return JSONResponse(status_code=403, content={"error": "Forbidden environment"})

        accept = request.headers.get("accept", "")
        if "text/event-stream" in accept:
            async def _event_stream():
                yield ": connected\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    await asyncio.sleep(20)
                    yield ": keepalive\n\n"

            return StreamingResponse(_event_stream(), media_type="text/event-stream")

        return JSONResponse(
            {
                "status": "ok",
                "transport": "streamable-http",
                "env": locked_env or "all",
            }
        )

    @router.post("/mcp")
    async def mcp_unified_post(
        request: Request,
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
    ) -> Response:
        return await _dispatch_mcp_post(request, None, authorization, token, mcp_session_id)

    @router.get("/mcp")
    async def mcp_unified_get(
        request: Request,
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
    ) -> Response:
        return await _handle_mcp_get(request, None, authorization, token)

    @router.delete("/mcp")
    async def mcp_unified_delete() -> Response:
        return Response(status_code=200)

    @router.post("/mcp/{env}")
    async def mcp_env_post(
        env: str,
        request: Request,
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
    ) -> Response:
        return await _dispatch_mcp_post(request, env.strip().lower(), authorization, token, mcp_session_id)

    @router.get("/mcp/{env}")
    async def mcp_env_get(
        env: str,
        request: Request,
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
    ) -> Response:
        return await _handle_mcp_get(request, env.strip().lower(), authorization, token)

    @router.delete("/mcp/{env}")
    async def mcp_env_delete(env: str) -> Response:
        return Response(status_code=200)

    return router
