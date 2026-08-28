"""路由：目标注册 + 授权确认（T04）。"""

from __future__ import annotations

from fastapi import APIRouter, Request

from backend.api import APIError, ok
from backend.core.models import TargetConfig

router = APIRouter(tags=["targets"])


@router.get("/api/targets")
def list_targets(request: Request) -> dict:
    storage = request.app.state.storage
    targets = storage.list_targets()
    return ok([t.model_dump(mode="json") for t in targets])


@router.post("/api/targets")
def create_target(request: Request, payload: TargetConfig) -> dict:
    storage = request.app.state.storage
    existing = storage.load_target(payload.target_id)
    if existing is not None:
        raise APIError("INVALID_PARAMS", f"目标已存在: {payload.target_id}")
    # 合规红线：注册时校验 authorizer 非空
    if not payload.authorizer:
        raise APIError("AUTH_MISSING", "目标注册必须提供 authorizer（授权方）")
    storage.save_target(payload)
    return ok(payload.model_dump(mode="json"), "目标已注册")


@router.get("/api/targets/{target_id}")
def get_target(request: Request, target_id: str) -> dict:
    storage = request.app.state.storage
    target = storage.load_target(target_id)
    if target is None:
        raise APIError("TARGET_NOT_FOUND", f"目标不存在: {target_id}")
    return ok(target.model_dump(mode="json"))
