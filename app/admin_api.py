"""Web 管理后台 REST API 路由。"""

from __future__ import annotations

import asyncio
import hmac
from typing import Any

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from app.config import settings
from app.db_adapters import ADAPTER_REGISTRY, get_adapter
from app.security import SecretCipher
from app.storage import GatewayStorage


SESSION_COOKIE_NAME = "mcp_gateway_session"


class LoginRequest(BaseModel):
    password: str


class DatasourcePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    env: str = Field(..., min_length=1, max_length=32)
    db_type: str = Field(..., min_length=1, max_length=32)
    host: str = ""
    port: int = 0
    database_name: str = ""
    username: str = ""
    password: str | None = None
    clear_password: bool = False
    sqlite_path: str = ""
    extra_options: dict[str, Any] = Field(default_factory=dict)
    mode: str = Field(default="readonly", pattern="^(readonly|readwrite)$")
    max_rows: int = Field(default=100, ge=1, le=5000)
    timeout_seconds: int = Field(default=15, ge=1, le=120)
    block_dangerous: bool = True
    masked_columns: list[str] | None = None
    allowed_databases: list[str] = Field(default_factory=list)
    description: str = ""
    enabled: bool = True


class TestConnectionPayload(BaseModel):
    ds_id: str | None = None
    db_type: str
    host: str = ""
    port: int = 0
    database_name: str = ""
    username: str = ""
    password: str | None = None
    sqlite_path: str = ""
    extra_options: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = 10


class CreateTokenPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    allowed_envs: list[str] = Field(default_factory=lambda: ["*"])
    allow_write: bool = False


class UpdateTokenPayload(BaseModel):
    enabled: bool


def create_admin_router(storage: GatewayStorage, cipher: SecretCipher) -> APIRouter:
    """构建管理后台 REST API 路由。"""
    router = APIRouter(prefix="/api", tags=["Admin API"])

    def _extract_session_token(
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict[str, Any] | None:
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif session_cookie:
            token = session_cookie.strip()
        if not token:
            return None
        return cipher.verify_session(token)

    def require_admin(session: dict[str, Any] | None = Depends(_extract_session_token)) -> dict[str, Any]:
        if not session or session.get("role") != "admin":
            raise HTTPException(status_code=401, detail="请先登录管理后台。")
        return session

    @router.post("/auth/login")
    def login(payload: LoginRequest, response: Response) -> dict[str, Any]:
        expected = settings.admin_password
        if not hmac.compare_digest(payload.password, expected):
            raise HTTPException(status_code=401, detail="管理员密码错误。")
        token = cipher.sign_session({"role": "admin"}, ttl_seconds=86400)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=86400,
        )
        return {"ok": True, "token": token}

    @router.post("/auth/logout")
    def logout(response: Response) -> dict[str, Any]:
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"ok": True}

    @router.get("/auth/me")
    def auth_status(session: dict[str, Any] | None = Depends(_extract_session_token)) -> dict[str, Any]:
        return {"authenticated": bool(session and session.get("role") == "admin")}

    @router.get("/stats")
    def get_stats(_: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
        stats = storage.get_dashboard_stats()
        envs = storage.list_environments()
        return {"stats": stats, "environments": envs}

    @router.get("/datasources")
    def list_datasources(
        env: str | None = Query(default=None),
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        items = storage.list_datasources(env=env, include_secret=False)
        return {"items": items}

    @router.post("/datasources")
    def create_datasource(
        payload: DatasourcePayload,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        db_type = payload.db_type.strip().lower()
        if db_type not in ADAPTER_REGISTRY:
            raise HTTPException(status_code=400, detail=f"不支持的数据库类型：{db_type}")
        try:
            item = storage.create_datasource(payload.model_dump())
            return {"item": item}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"创建数据源失败：{exc}") from exc

    @router.put("/datasources/{ds_id}")
    def update_datasource(
        ds_id: str,
        payload: DatasourcePayload,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        db_type = payload.db_type.strip().lower()
        if db_type not in ADAPTER_REGISTRY:
            raise HTTPException(status_code=400, detail=f"不支持的数据库类型：{db_type}")
        try:
            updated = storage.update_datasource(ds_id, payload.model_dump())
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"更新数据源失败：{exc}") from exc
        if not updated:
            raise HTTPException(status_code=404, detail="数据源不存在。")
        return {"item": updated}

    @router.delete("/datasources/{ds_id}")
    def delete_datasource(
        ds_id: str,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        if not storage.delete_datasource(ds_id):
            raise HTTPException(status_code=404, detail="数据源不存在。")
        return {"ok": True}

    @router.post("/datasources/{ds_id}/test")
    async def test_saved_datasource(
        ds_id: str,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        ds = storage.get_datasource(ds_id, include_secret=True)
        if not ds:
            raise HTTPException(status_code=404, detail="数据源不存在。")
        try:
            adapter = get_adapter(ds)
            result = await asyncio.to_thread(adapter.test_connection)
            return result
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @router.post("/datasources/test-connection")
    async def test_draft_connection(
        payload: TestConnectionPayload,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        ds_dict = payload.model_dump()
        # 编辑已有数据源且未重新输入密码时，沿用库中加密保存的密码进行测试
        if payload.ds_id and not payload.password:
            existing = storage.get_datasource(payload.ds_id, include_secret=True)
            if existing:
                ds_dict["password"] = existing.get("password", "")
        try:
            adapter = get_adapter(ds_dict)
            result = await asyncio.to_thread(adapter.test_connection)
            return result
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @router.get("/tokens")
    def list_tokens(_: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
        return {"items": storage.list_tokens()}

    @router.post("/tokens")
    def create_token(
        payload: CreateTokenPayload,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        created = storage.create_token(
            name=payload.name,
            allowed_envs=payload.allowed_envs,
            allow_write=payload.allow_write,
        )
        return {"item": created}

    @router.patch("/tokens/{token_id}")
    def update_token(
        token_id: str,
        payload: UpdateTokenPayload,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        if not storage.update_token(token_id, enabled=payload.enabled):
            raise HTTPException(status_code=404, detail="令牌不存在。")
        return {"ok": True}

    @router.delete("/tokens/{token_id}")
    def delete_token(
        token_id: str,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        if not storage.delete_token(token_id):
            raise HTTPException(status_code=404, detail="令牌不存在。")
        return {"ok": True}

    @router.get("/audit-logs")
    def get_audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        env: str | None = Query(default=None),
        status: str | None = Query(default=None),
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        items = storage.list_audit_logs(limit=limit, env=env, status=status)
        total = storage.count_audit_logs(env=env, status=status)
        return {"items": items, "total": total}

    @router.get("/audit-logs/{log_id}")
    def get_audit_log_detail(
        log_id: int,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        item = storage.get_audit_log(log_id)
        if not item:
            raise HTTPException(status_code=404, detail="审计日志不存在或已被清理。")
        return {"item": item}

    @router.delete("/audit-logs/{log_id}")
    def delete_audit_log(
        log_id: int,
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        if not storage.delete_audit_log(log_id):
            raise HTTPException(status_code=404, detail="审计日志不存在或已被清理。")
        return {"ok": True}

    @router.delete("/audit-logs")
    def clear_audit_logs(
        env: str | None = Query(default=None),
        status: str | None = Query(default=None),
        before_days: int | None = Query(default=None, ge=1, le=3650),
        _: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        deleted = storage.clear_audit_logs(env=env, status=status, before_days=before_days)
        return {"ok": True, "deleted": deleted}

    return router
