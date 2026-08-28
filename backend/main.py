"""FastAPI 应用入口：health、CORS、路由挂载（T01 壳，T04 挂路由）。

启动：python -m uvicorn backend.main:app --port 8000
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import register_error_handlers
from backend.api import routes_reports, routes_runs, routes_targets
from backend.config import Settings
from backend.core.storage import Storage


def create_app(settings: Settings | None = None, storage: Storage | None = None) -> FastAPI:
    """应用工厂：测试可注入临时 settings/storage，生产默认从 env/.env 加载。"""
    settings = settings or Settings()
    storage = storage or Storage(settings.data_dir)

    app = FastAPI(
        title="llm-agent-redteam",
        description="以 LLM 为决策大脑的红队评测 Agent（仅限授权目标）",
        version=settings.version,
    )

    # 全局状态（路由通过 request.app.state 访问）
    app.state.settings = settings
    app.state.storage = storage

    # CORS（前端 dev server 5173 → 后端 8000）
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 统一错误码 {code, message, data}（ARCHITECTURE §10）
    register_error_handlers(app)

    # 路由挂载（T04）
    app.include_router(routes_targets.router)
    app.include_router(routes_runs.router)
    app.include_router(routes_reports.router)

    @app.get("/api/health")
    async def health() -> dict:
        return {"code": "OK", "message": "ok", "data": {"status": "ok", "version": settings.version}}

    return app


app = create_app()
