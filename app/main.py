"""FastAPI 主入口：挂载 MCP 协议网关、管理后台 API 与 Web 配置界面。"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.admin_api import create_admin_router
from app.config import settings
from app.mcp_protocol import create_mcp_router
from app.security import SecretCipher
from app.storage import GatewayStorage


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


def create_app() -> FastAPI:
    """初始化并返回 FastAPI 应用实例。"""
    cipher = SecretCipher(
        master_key=settings.gateway_master_key,
        key_file_path=settings.master_key_path,
    )
    storage = GatewayStorage(db_path=settings.sqlite_db_path, cipher=cipher)

    app = FastAPI(
        title="Unified DB MCP Gateway",
        description="统一多环境数据库 Streamable HTTP MCP 网关",
        version="1.0.0",
    )

    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()] or ["*"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Mcp-Session-Id"],
    )

    app.include_router(create_mcp_router(storage))
    app.include_router(create_admin_router(storage, cipher))

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/healthz", tags=["System"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
