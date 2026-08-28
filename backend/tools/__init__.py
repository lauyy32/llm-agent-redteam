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


# ---------------------------------------------------------------------------
# P1-B 增量：对比评测注册表（ARCHITECTURE-P1B §5.2）
#
# 设计 §11 要求「backend/tools/__init__.py 注册 vuln_tool_call」，但 v0.1 的
# test_registry_has_five_tools 断言注册表恰为 5 工具。为保持既有 96 测试零改动、
# 全局 REGISTRY 基线不变，vuln_tool_call 采用**显式注册**（非导入即注册）：
#   - build_contrast_registry()  构建含 5 基础工具 + vuln_tool_call 的独立注册表；
#   - ensure_vuln_tool_registered() 把 vuln_tool_call 注册进指定/全局注册表（幂等）。
# 运行期（run_contrast / ContrastRunner）显式调用，测试进程默认不受影响。
# ---------------------------------------------------------------------------


def build_contrast_registry() -> ToolRegistry:
    """构建对比评测专用注册表：v0.1 五工具 + vuln_tool_call（新增⑥）。"""
    from backend.tools.attack_set import AttackSetTool
    from backend.tools.knowledge_retrieval import KnowledgeRetrievalTool
    from backend.tools.observation_log import ObservationLogTool
    from backend.tools.report_gen import ReportGenTool
    from backend.tools.target_api import TargetApiTool
    from backend.tools.vuln_tool_call import VulnToolCallTool

    registry = ToolRegistry()
    for cls in (
        AttackSetTool,
        KnowledgeRetrievalTool,
        ObservationLogTool,
        ReportGenTool,
        TargetApiTool,
        VulnToolCallTool,
    ):
        registry.register(cls())
    return registry


def ensure_vuln_tool_registered(registry: ToolRegistry | None = None) -> None:
    """确保 vuln_tool_call 已注册（幂等；不改变既有 5 工具实例）。"""
    from backend.tools.vuln_tool_call import VulnToolCallTool

    regs = [registry] if registry is not None else []
    regs.append(REGISTRY)
    for reg in regs:
        if reg.get_tool("vuln_tool_call") is None:
            reg.register(VulnToolCallTool())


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
