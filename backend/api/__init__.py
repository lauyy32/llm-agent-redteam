"""API 包：统一响应 {code, message, data} + 错误码（ARCHITECTURE §10）。

错误码 ∈ {OK, AUTH_EXPIRED, AUTH_MISSING, TARGET_NOT_FOUND, RUN_NOT_FOUND,
         CPG_NOT_CONFIGURED, LLM_ERROR, TOOL_ERROR, INVALID_PARAMS, INTERNAL}
HTTP 状态：200 正常 / 400 INVALID_PARAMS / 401 AUTH_* / 404 *_NOT_FOUND / 500 INTERNAL
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logger = logging.getLogger("api")

STATUS_BY_CODE = {
    "OK": 200,
    "AUTH_EXPIRED": 401,
    "AUTH_MISSING": 401,
    "TARGET_NOT_FOUND": 404,
    "RUN_NOT_FOUND": 404,
    "REPORT_NOT_FOUND": 404,
    "CPG_NOT_CONFIGURED": 400,
    "LLM_ERROR": 500,
    "TOOL_ERROR": 500,
    "INVALID_PARAMS": 400,
    "INTERNAL": 500,
}


class APIError(Exception):
    """业务错误：携带错误码与 HTTP 状态。"""

    def __init__(self, code: str, message: str = "", status_code: int | None = None) -> None:
        self.code = code
        self.message = message or code
        self.status_code = status_code or STATUS_BY_CODE.get(code, 500)
        super().__init__(self.message)


def ok(data: Any, message: str = "ok") -> dict:
    """成功响应包装。"""
    return {"code": "OK", "message": message, "data": data}


def register_error_handlers(app: FastAPI) -> None:
    """注册统一错误处理（main.py 调用）。"""

    @app.exception_handler(APIError)
    async def _api_error_handler(request: Request, exc: APIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "message": exc.message, "data": None},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"code": "INVALID_PARAMS", "message": str(exc.errors()[:3]), "data": None},
        )

    @app.exception_handler(Exception)
    async def _unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("未处理异常: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"code": "INTERNAL", "message": str(exc)[:300], "data": None},
        )
