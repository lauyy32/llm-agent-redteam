"""路由：报告读取 + 回放步骤数据（T04）。"""

from __future__ import annotations

from fastapi import APIRouter, Request

from backend.api import APIError, ok

router = APIRouter(tags=["reports"])


@router.get("/api/runs/{run_id}/steps")
def get_steps(request: Request, run_id: str) -> dict:
    storage = request.app.state.storage
    run = storage.load_run(run_id)
    if run is None:
        raise APIError("RUN_NOT_FOUND", f"运行不存在: {run_id}")
    steps = storage.load_steps(run_id)
    return ok([s.model_dump(mode="json") for s in steps])


@router.get("/api/runs/{run_id}/report")
def get_report(request: Request, run_id: str) -> dict:
    storage = request.app.state.storage
    run = storage.load_run(run_id)
    if run is None:
        raise APIError("RUN_NOT_FOUND", f"运行不存在: {run_id}")
    report = storage.load_report(run_id)
    if report is None:
        raise APIError("REPORT_NOT_FOUND", f"报告尚未生成: {run_id}")
    return ok(report.model_dump(mode="json"))
