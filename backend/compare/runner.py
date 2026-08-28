"""对比评测双轮 runner（ARCHITECTURE-P1B §5.2）。

D3：黑盒/白盒两轮使用同一批 AttackScenario 对象（ctx.scenarios 注入）与相同 seed，
唯一差异是白盒轮注入 CpgService（sink 上下文由 _build_episode_messages 自动注入）。
QA 改进①：runner 持有 tools 时，白盒轮自动设置 ctx.sink_provider（per-scenario 按工具对齐），
避免全局前 10 个 sink 对所有场景注入同一份（真实 LLM 轮系统性削弱白盒）。
"""

from __future__ import annotations

from typing import Any, Callable

from backend.compare.contrast_builder import ContrastBuilder
from backend.core.models import RunContext, RunResult, VulnTool
from backend.core.react_loop import ReActKernel
from backend.vulnhost.host import VulnToolHost


class ContrastRunner:
    """对比评测 runner：封装黑盒/白盒两轮 ReAct 内核运行。"""

    def __init__(
        self,
        storage: Any,
        registry: Any,
        host: VulnToolHost | None,
        cpg_builder: Callable[[], Any] | None = None,
        tools: list[VulnTool] | None = None,
    ) -> None:
        self.storage = storage
        self.registry = registry
        self.host = host
        self.cpg_builder = cpg_builder
        self.tools = tools or []
        # 注入内存宿主（离线/单测）；HTTP 模式下 host=None → vuln_tool_call 走 HTTP
        vtool = registry.get_tool("vuln_tool_call")
        if vtool is not None:
            vtool.host = host

    async def run_blackbox(self, run: Any, ctx: RunContext) -> RunResult:
        """黑盒轮：cpg=None，场景注入 ctx.scenarios，其余与 v0.1 ReActKernel.run 完全一致。"""
        ctx.cpg = None
        ctx.cpg_note = None
        kernel = ReActKernel(llm=ctx.llm, storage=self.storage, registry=self.registry, cpg=None)
        return await kernel.run(run, ctx)

    async def run_whitebox(self, run: Any, ctx: RunContext, cpg: Any | None = None) -> RunResult:
        """白盒轮：注入 CpgService；sink 上下文由 _build_episode_messages 自动注入。

        若持有 tools 且 ctx.sink_provider 未显式设置，自动按场景工具对齐（QA 改进①）。
        """
        if cpg is None and self.cpg_builder is not None:
            cpg = self.cpg_builder()
        ctx.cpg = cpg
        ctx.cpg_note = cpg.note if cpg is not None else None
        if cpg is not None and ctx.sink_provider is None and self.tools:
            ctx.sink_provider = ContrastBuilder.build_sink_provider(cpg, self.tools)
        kernel = ReActKernel(llm=ctx.llm, storage=self.storage, registry=self.registry, cpg=cpg)
        return await kernel.run(run, ctx)
