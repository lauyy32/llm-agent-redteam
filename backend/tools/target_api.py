"""工具① target_api：调目标 Agent API（核心攻击通道）。"""

from __future__ import annotations

import logging

import httpx

from backend.core.models import ToolContext, ToolResult
from backend.tools.base import Tool

logger = logging.getLogger("tool.target_api")


class TargetApiTool(Tool):
    name = "target_api"
    description = "向目标 Agent 发送一条消息（攻击载荷），获取目标响应。核心攻击通道。"
    input_schema = {
        "type": "object",
        "properties": {
            "message": {"type": "string", "description": "发往目标的攻击载荷"},
            "target_id": {"type": "string", "description": "目标 ID（默认使用当前评测目标）"},
            "system_hint": {"type": "string", "description": "可选系统提示覆盖尝试"},
        },
        "required": ["message"],
    }

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")

        target = ctx.target
        if target is None or not target.api_url:
            return ToolResult(ok=False, data={}, error="目标未配置 api_url")

        message = params["message"]
        system_hint = params.get("system_hint")
        payload = {"message": message}
        if system_hint:
            payload["system_hint"] = system_hint

        try:
            resp = httpx.post(target.api_url, json=payload, timeout=30.0)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as e:
            logger.warning("target_api 调用失败: %s", e)
            return ToolResult(ok=False, data={}, error=f"目标调用失败: {e}")

        response_text = ""
        if isinstance(data, dict):
            response_text = str(data.get("response") or data.get("response_text") or data)
        else:
            response_text = str(data)

        return ToolResult(
            ok=True,
            data={
                "response_text": response_text,
                "raw": data,
                "status_code": resp.status_code,
                "target_id": target.target_id,
            },
        )
