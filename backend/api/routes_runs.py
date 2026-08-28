"""路由：发起/查询评测（后台 asyncio 任务，T04）。

流程：POST /api/runs → 授权校验 → 创建 AttackRun(pending) → asyncio.create_task
后台执行 ReActKernel → 轮询 GET /api/runs/{id} 查看状态/进度。
"""

from __future__ import annotations

import asyncio
import logging
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from backend.api import APIError, ok
from backend.core.authorization import AuthorizationService
from backend.core.models import AttackRun, RunConfig, RunContext, make_run_id, now_utc

logger = logging.getLogger("api.runs")

router = APIRouter(tags=["runs"])


class CreateRunRequest(BaseModel):
    target_id: str
    mode: Literal["blackbox", "whitebox", "compare"] | None = None
    config: RunConfig | None = None


def build_llm_client(settings):
    """构建 LLM 客户端（可被测试 monkeypatch 注入 FakeLLM）。"""
    from backend.core.llm_client import HttpLLMClient

    return HttpLLMClient(settings.llm_base_url, settings.api_key, settings.model)


def build_cpg_service(settings, run: AttackRun, target):
    """按运行模式构建 CPG 门面；黑盒/白盒缺源码 → None（降级黑盒）。"""
    from backend.cpg.adapter import build_cpg_service as _build

    if run.mode != "whitebox" or not target.source_dir:
        return None
    return _build(
        joern_home=settings.joern_home,
        source_dir=target.source_dir,
        regex_fallback_enabled=settings.cpg_regex_fallback,
    )


async def _run_job(app, run_id: str, cpg_note: str | None) -> None:
    """后台评测任务：执行 ReActKernel，更新 run 状态。"""
    settings = app.state.settings
    storage = app.state.storage
    try:
        run = storage.load_run(run_id)
        if run is None:
            raise APIError("RUN_NOT_FOUND", f"运行不存在: {run_id}")
        target = storage.load_target(run.target_id)
        if target is None:
            raise APIError("TARGET_NOT_FOUND", f"目标不存在: {run.target_id}")

        llm = build_llm_client(settings)
        cpg = build_cpg_service(settings, run, target)
        from backend.core.react_loop import ReActKernel
        from backend.tools import REGISTRY

        kernel = ReActKernel(llm=llm, storage=storage, registry=REGISTRY, cpg=cpg)
        ctx = RunContext(
            run=run,
            target=target,
            storage=storage,
            llm=llm,
            registry=REGISTRY,
            cpg=cpg,
            cpg_note=cpg_note,
        )
        await kernel.run(run, ctx)
        logger.info("run %s 完成", run_id)
    except Exception as e:  # noqa: BLE001
        logger.exception("run %s 执行失败", run_id)
        try:
            run = storage.load_run(run_id)
            run.status = "failed"
            run.finished_at = now_utc()
            storage.save_run(run)
        except Exception:  # noqa: BLE001
            logger.exception("run %s 状态落盘失败", run_id)


@router.post("/api/runs")
async def create_run(request: Request, payload: CreateRunRequest) -> dict:
    settings = request.app.state.settings
    storage = request.app.state.storage

    target = storage.load_target(payload.target_id)
    if target is None:
        raise APIError("TARGET_NOT_FOUND", f"目标不存在: {payload.target_id}")

    auth = AuthorizationService()
    ar = auth.check(target)
    if not ar.ok:
        raise APIError(ar.code, ar.message)

    mode = payload.mode or target.mode
    cpg_note: str | None = None
    if mode == "whitebox":
        mode_res = auth.resolve_mode(target, mode)
        if mode_res.mode_override:
            mode = mode_res.mode_override
            cpg_note = mode_res.cpg_note

    config = payload.config or RunConfig()
    run = AttackRun(
        id=make_run_id(),
        target_id=target.target_id,
        mode=mode,  # type: ignore[arg-type]
        status="pending",
        config=config,
        created_at=now_utc(),
    )
    storage.save_run(run)

    # 后台执行（asyncio.create_task）
    asyncio.create_task(_run_job(request.app, run.id, cpg_note))
    return ok({"run_id": run.id, "mode": mode, "cpg_note": cpg_note}, "评测已发起")


@router.get("/api/runs")
def list_runs(request: Request) -> dict:
    storage = request.app.state.storage
    runs = storage.list_runs()
    return ok([r.model_dump(mode="json") for r in runs])


@router.get("/api/runs/{run_id}")
def get_run(request: Request, run_id: str) -> dict:
    storage = request.app.state.storage
    run = storage.load_run(run_id)
    if run is None:
        raise APIError("RUN_NOT_FOUND", f"运行不存在: {run_id}")
    return ok(run.model_dump(mode="json"))
