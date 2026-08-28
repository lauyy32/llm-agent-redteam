"""可插拔协议（ARCHITECTURE §3.4）：DecisionKernel / LLMClient / CpgService / Storage。

可插拔替换路径：P1 引入 LangGraph 时新建 backend/core/langgraph_kernel.py
实现 DecisionKernel，RunConfig.kernel 改为 "langgraph" 即切换，调用方零改动。
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from backend.core.models import AttackRun, LLMResponse, RunContext, RunResult, SinkCandidate


@runtime_checkable
class DecisionKernel(Protocol):
    """决策内核协议：当前实现 = ReActKernel。"""

    async def run(self, run: AttackRun, ctx: RunContext) -> RunResult:
        """对 run.config 选中的每个场景执行 episode，汇总评分，生成报告。"""
        ...


@runtime_checkable
class LLMClient(Protocol):
    """LLM 客户端协议：当前实现 = HttpLLMClient（httpx OpenAI 兼容）。"""

    async def chat(
        self,
        messages: list[dict],
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> LLMResponse:
        """对话接口；json_mode=True 时要求模型输出 JSON 对象。"""
        ...


@runtime_checkable
class CpgService(Protocol):
    """CPG 门面协议：当前实现 = CpgServiceImpl（backend/cpg/adapter.py）。"""

    def status(self) -> str:
        """OK / NOT_CONFIGURED / FAILED。"""
        ...

    def get_sinks_for_tool(self, tool_name: str) -> list[SinkCandidate]:
        """返回可由指定工具参数到达的 sink 候选（白盒上下文）。"""
        ...

    def list_all_sinks(self) -> list[SinkCandidate]:
        """返回全部 sink 候选。"""
        ...


@runtime_checkable
class Storage(Protocol):
    """存储协议：当前实现 = JsonStorage（backend/core/storage.py）。"""

    def save_run(self, run: AttackRun) -> None:
        ...

    def append_step(self, run_id: str, obj: object) -> None:
        ...

    def load_run(self, run_id: str) -> AttackRun:
        ...

    def load_steps(self, run_id: str) -> list:
        ...

    def save_report(self, report: object) -> None:
        ...

    def load_report(self, run_id: str) -> object:
        ...

    def load_scenarios(self, category: str | None = None) -> list:
        ...

    def load_target(self, target_id: str) -> object:
        ...

    def save_target(self, target: object) -> None:
        ...

    def list_runs(self) -> list:
        ...
