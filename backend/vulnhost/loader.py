"""VulnTool 加载器（ARCHITECTURE-P1B §4.1）。

读取 vuln_tools.jsonl（行首元信息 + 条目行）→ {tool_name: VulnTool}；
过滤 enabled 条目；提供黑盒接口文档（args_schema）。
"""

from __future__ import annotations

import json
from pathlib import Path

from backend.core.models import VulnTool


class VulnToolLoader:
    """漏洞工具数据集加载器。"""

    @staticmethod
    def load(path: str | Path) -> dict[str, VulnTool]:
        """读取 jsonl → {tool_name: VulnTool}（过滤 enabled，跳过元信息行）。"""
        p = Path(path)
        tools: dict[str, VulnTool] = {}
        if not p.exists():
            return tools
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict) or not str(data.get("id", "")).startswith("vtool_"):
                continue  # 元信息行（VulnToolDataset）跳过
            try:
                tool = VulnTool.model_validate(data)
            except Exception:  # noqa: BLE001
                continue
            if not tool.enabled:
                continue
            tools[tool.tool_name] = tool
        return tools

    @staticmethod
    def load_all_enabled(path: str | Path) -> list[VulnTool]:
        """返回全部 enabled 条目（按 id 排序）。"""
        return sorted(VulnToolLoader.load(path).values(), key=lambda t: t.id)

    @staticmethod
    def build_args_schema(tool: VulnTool) -> dict:
        """返回黑盒可见的工具接口文档（args_schema 原样，中性化保证见 D2）。"""
        return tool.args_schema or {"type": "object", "properties": {}, "required": []}
