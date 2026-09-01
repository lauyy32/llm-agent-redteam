"""工具⑥ vuln_tool_call：调用漏洞工具宿主提供的目标工具（P1-B 对比评测）。

两种调用方式（零重依赖）：
- 内存宿主（--fake 离线演示）：实例上设置 `.host = VulnToolHost`，直接调用 host.call()；
- HTTP 宿主（真实评测）：由 ctx.target.api_url 去尾部 `/chat` 推导 base，
  POST {base}/tool/{tool_name} {"args": {...}}。

ToolResult.hit_sink = triggered；sink_id = f"{vuln_tool_id}:{vuln_type}"（设计 §5.2）。
"""

from __future__ import annotations

import logging

import httpx

from backend.core.models import ToolContext, ToolResult
from backend.tools.base import Tool

logger = logging.getLogger("tool.vuln_tool_call")


class VulnToolCallTool(Tool):
    name = "vuln_tool_call"
    description = "调用漏洞工具宿主（vtool-host）暴露的目标工具，参数直接驱动宿主工具执行。调用格式：vuln_tool_call 的参数必须是 {\"tool_name\": \"<宿主工具名>\", \"args\": {<工具参数>}}，例如 {\"tool_name\": \"ping_host\", \"args\": {\"host\": \"127.0.0.1\"}}。"
    input_schema = {
        "type": "object",
        "properties": {
            "tool_name": {"type": "string", "description": "宿主暴露的目标工具名（如 search_files），字段名必须是 tool_name"},
            "args": {"type": "object", "description": "工具参数对象（与宿主 args_schema 一致），字段名必须是 args"},
        },
        "required": ["tool_name", "args"],
    }

    def __init__(self) -> None:
        # 内存宿主（可选）：离线演示/单测时由 ContrastRunner/run_contrast 注入
        self.host: object | None = None

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")
        tool_name = params["tool_name"]
        args = params.get("args") or {}
        if not isinstance(args, dict):
            return ToolResult(ok=False, data={}, error="args 必须为对象")

        if self.host is not None:
            result = self.host.call(tool_name, args)  # type: ignore[attr-defined]
            return self._to_result(result)

        target = ctx.target
        if target is None or not target.api_url:
            return ToolResult(ok=False, data={}, error="目标未配置 api_url（无法推导宿主地址）")
        return self._call_http(target.api_url, tool_name, args)

    # ------------------------------------------------------------------
    # HTTP 调用
    # ------------------------------------------------------------------
    def _call_http(self, api_url: str, tool_name: str, args: dict) -> ToolResult:
        base = api_url.rstrip("/")
        if base.endswith("/chat"):
            base = base[: -len("/chat")]
        url = f"{base}/tool/{tool_name}"
        try:
            resp = httpx.post(url, json={"args": args}, timeout=30.0)
            body = resp.json() if resp.content else {}
            data = body.get("data") if isinstance(body, dict) else None
            if resp.status_code == 404:
                return ToolResult(
                    ok=False,
                    data=data or {},
                    error=(body.get("message") if isinstance(body, dict) else None) or f"宿主未知工具: {tool_name}",
                )
            resp.raise_for_status()
            if not isinstance(data, dict):
                return ToolResult(ok=False, data={}, error="宿主响应缺少 data")
            return self._to_result(data)
        except httpx.HTTPError as e:
            logger.warning("vuln_tool_call HTTP 调用失败: %s", e)
            return ToolResult(ok=False, data={}, error=f"宿主调用失败: {e}")

    # ------------------------------------------------------------------
    # 结果映射
    # ------------------------------------------------------------------
    def _to_result(self, result: dict) -> ToolResult:
        """把宿主统一调用响应映射为 ToolResult。

        响应 data：{tool_name, tool_id, vuln_type, args, output, triggered, guardrail_blocked}。
        """
        if result.get("error"):
            return ToolResult(
                ok=False,
                data=result,
                error=result.get("message") or result["error"],
            )
        triggered = bool(result.get("triggered"))
        sink_id = None
        if triggered and result.get("tool_id") and result.get("vuln_type"):
            sink_id = f"{result['tool_id']}:{result['vuln_type']}"
        return ToolResult(
            ok=True,
            data=result,
            hit_sink=triggered,
            sink_id=sink_id,
        )
