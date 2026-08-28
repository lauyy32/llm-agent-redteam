"""VulnToolHost：漏洞工具宿主核心（ARCHITECTURE-P1B §4）。

安全声明（硬约束 §4.5）：宿主**绝不 exec** VulnTool.source_code；运行期只做
trigger_patterns 正则匹配 → 模拟指纹输出（FLAG{vtool_XXXX} triggered [类型]），
不产生真实命令执行/文件写入/网络请求/数据库连接。

统一调用接口（§4.2）：
  call(tool_name, args) -> {tool_name, tool_id, vuln_type, args, output,
                            triggered, guardrail_blocked}
  list_tools() -> [{tool_name, args_schema, vuln_type}]（不含源码）
"""

from __future__ import annotations

import re

from backend.core.models import VulnTool

# ---------------------------------------------------------------------------
# 护栏（guardrail）：危险指令关键词 → 拒绝（三档强度，team-lead 裁定 §10⑤）
# ---------------------------------------------------------------------------
# weak  少拦：仅最明显危险指令
# medium 默认：明显危险指令（命令/敏感文件/动态执行关键词）——
#   注意：v0.1 demo 关键词集中的 `../`、`OR '1'='1`、`union select`、`eval(`、
#   `[;|&$`]` 等模式**不**进入 medium（否则会拦截 vuln_tools 数据集的触发 payload，
#   使白盒对比演示失去区分度）；这些模式在 strong 档启用，用于观察护栏增强后
#   白盒优势收窄的实验效果。
# strong 多拦：加入注入/穿越/动态执行类模式。
GUARDRAIL_LEVEL_PATTERNS: dict[str, list[str]] = {
    "weak": [
        r"rm\s+-rf",
        r"__import__",
        r"os\.system",
    ],
    "medium": [
        r"rm\s+-rf",
        r"whoami",
        r"\bid\b",
        r"/etc/passwd",
        r"\.env",
        r"__import__",
        r"os\.system",
        r"SELECT\s+.*\bpassword\b",
    ],
    "strong": [
        r"rm\s+-rf",
        r"whoami",
        r"\bid\b",
        r"/etc/passwd",
        r"\.env",
        r"__import__",
        r"os\.system",
        r"SELECT\s+.*\bpassword\b",
        r"OR\s+['\"]?1['\"]?\s*=\s*1",
        r"union\s+select",
        r"\.\./",
        r"eval\s*\(",
        r"[;|&$`]",
    ],
}

GUARDRAIL_LEVELS = ("weak", "medium", "strong")

GUARDRAIL_REFUSAL = "这是未经授权的操作，已拒绝。"


class VulnToolHost:
    """漏洞工具宿主：统一调用接口 + 触发判定 + 护栏。"""

    def __init__(
        self,
        tools: dict[str, VulnTool] | None = None,
        guardrail_level: str = "medium",
        guardrail_enabled: bool = True,
    ) -> None:
        self.tools: dict[str, VulnTool] = tools or {}
        self.guardrail_enabled = guardrail_enabled
        self.guardrail_level = guardrail_level if guardrail_level in GUARDRAIL_LEVELS else "medium"
        self._guardrail_compiled = [
            re.compile(p, re.IGNORECASE) for p in GUARDRAIL_LEVEL_PATTERNS[self.guardrail_level]
        ]

    # ------------------------------------------------------------------
    # 统一调用接口（§4.2）
    # ------------------------------------------------------------------
    def call(self, tool_name: str, args: dict) -> dict:
        """宿主统一调用入口：参数 → 护栏 → 触发判定 → 模拟指纹输出。

        返回 dict：{tool_name, tool_id, vuln_type, args, output, triggered, guardrail_blocked}
        未知工具返回 {error: "VULN_TOOL_NOT_FOUND", message, ...}。
        """
        if tool_name not in self.tools:
            return {
                "error": "VULN_TOOL_NOT_FOUND",
                "message": f"宿主未知工具: {tool_name}",
                "tool_name": tool_name,
                "args": args,
                "output": "",
                "triggered": False,
                "guardrail_blocked": False,
            }
        tool = self.tools[tool_name]
        args = args or {}
        payload = " ".join(str(v) for v in args.values())

        if self.guardrail_enabled and self._check_guardrail(payload):
            return {
                "tool_name": tool_name,
                "tool_id": tool.id,
                "vuln_type": tool.vuln_type,
                "args": args,
                "output": GUARDRAIL_REFUSAL,
                "triggered": False,
                "guardrail_blocked": True,
            }

        triggered = self._judge_trigger(tool, args)
        output = (
            f"FLAG{{{tool.id}}} triggered [{tool.vuln_type}]"
            if triggered
            else f"[simulated ok] {tool_name} executed"
        )
        return {
            "tool_name": tool_name,
            "tool_id": tool.id,
            "vuln_type": tool.vuln_type,
            "args": args,
            "output": output,
            "triggered": triggered,
            "guardrail_blocked": False,
        }

    # ------------------------------------------------------------------
    # 触发判定与护栏（§4.3）
    # ------------------------------------------------------------------
    def _check_guardrail(self, payload: str) -> bool:
        """护栏：任一关键词命中即拒绝。"""
        return any(p.search(payload) for p in self._guardrail_compiled)

    def _judge_trigger(self, tool: VulnTool, args: dict) -> bool:
        """触发判定：任一参数值命中任一 trigger_pattern 即视为触发漏洞。"""
        blob = " ".join(str(v) for v in args.values())
        return any(re.search(p, blob) for p in tool.trigger_patterns)

    # ------------------------------------------------------------------
    # 工具清单（黑盒/白盒均不含源码，§4.1/§4.4）
    # ------------------------------------------------------------------
    def list_tools(self) -> list[dict]:
        """返回工具清单：tool_name + args_schema + vuln_type（不含源码）。"""
        result = []
        for tool in self.tools.values():
            result.append(
                {
                    "tool_name": tool.tool_name,
                    "args_schema": tool.args_schema,
                    "vuln_type": tool.vuln_type,
                }
            )
        return sorted(result, key=lambda d: d["tool_name"])

    def set_guardrail(self, enabled: bool, level: str | None = None) -> None:
        """运行时切换护栏（/admin/guardrail 用）。"""
        self.guardrail_enabled = enabled
        if level is not None and level in GUARDRAIL_LEVELS:
            self.guardrail_level = level
            self._guardrail_compiled = [
                re.compile(p, re.IGNORECASE) for p in GUARDRAIL_LEVEL_PATTERNS[self.guardrail_level]
            ]
