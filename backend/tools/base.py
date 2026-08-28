"""工具抽象基类 + 工具上下文（ARCHITECTURE §5.2）。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from backend.core.models import ToolContext, ToolResult


class Tool(ABC):
    """工具基类：name / description / input_schema（JSON Schema）+ run()。"""

    name: str = ""
    description: str = ""
    input_schema: dict = {}

    @abstractmethod
    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        """执行工具。params 为 LLM 决策输出的参数；ctx 携带运行上下文。"""
        raise NotImplementedError

    def validate_params(self, params: dict) -> list[str]:
        """按 input_schema.required 做基础参数校验，返回缺失字段列表。"""
        required = (self.input_schema or {}).get("required", [])
        return [f for f in required if params.get(f) in (None, "")]

    def spec_text(self) -> str:
        """供系统提示词使用的工具说明文本。"""
        props = (self.input_schema or {}).get("properties", {})
        parts = [f"- {self.name}: {self.description}"]
        for key, meta in props.items():
            parts.append(f"    {key}: {meta.get('type', 'any')} - {meta.get('description', '')}")
        return "\n".join(parts)
