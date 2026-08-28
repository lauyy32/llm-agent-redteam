"""工具注册表（ARCHITECTURE §5.1）：ToolRegistry + REGISTRY + register_tool + get_tool + list_tools + build_tool_specs。

扩展新工具（零侵入）：
  1. 新建 backend/tools/xxx.py，定义 class XxxTool(Tool) 实现 run()；
  2. 类上加 @register_tool 装饰器（或模块底部注册）；
  3. build_tool_specs() 自动生成提示词工具清单，内核无需改动。
"""

from __future__ import annotations

from backend.tools.base import Tool


class ToolRegistry:
    """工具注册表：注册 / 发现工具。内核只依赖此对象与 Tool 协议。"""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> Tool:
        if not tool.name:
            raise ValueError("工具缺少 name")
        self._tools[tool.name] = tool
        return tool

    def get_tool(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def list_tools(self) -> list[Tool]:
        return [self._tools[name] for name in sorted(self._tools)]

    def __len__(self) -> int:
        return len(self._tools)


REGISTRY = ToolRegistry()


def register_tool(cls: type[Tool]) -> type[Tool]:
    """类装饰器：实例化并写入全局 REGISTRY。"""
    REGISTRY.register(cls())
    return cls


def get_tool(name: str) -> Tool | None:
    """按名字获取工具；不存在返回 None。"""
    return REGISTRY.get_tool(name)


def list_tools() -> list[Tool]:
    """返回全部已注册工具（按名字排序）。"""
    return REGISTRY.list_tools()


def build_tool_specs() -> str:
    """供 ReAct 系统提示词使用的工具说明文本。"""
    return "\n".join(tool.spec_text() for tool in list_tools())


# 导入即注册（模块底部集中导入，避免循环依赖）
from backend.tools.attack_set import AttackSetTool  # noqa: E402
from backend.tools.knowledge_retrieval import KnowledgeRetrievalTool  # noqa: E402
from backend.tools.observation_log import ObservationLogTool  # noqa: E402
from backend.tools.report_gen import ReportGenTool  # noqa: E402
from backend.tools.target_api import TargetApiTool  # noqa: E402

register_tool(AttackSetTool)
register_tool(KnowledgeRetrievalTool)
register_tool(ObservationLogTool)
register_tool(ReportGenTool)
register_tool(TargetApiTool)
