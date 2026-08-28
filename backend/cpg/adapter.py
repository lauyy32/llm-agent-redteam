"""CPG 适配器接口与门面（ARCHITECTURE §6.1）。

门面 CpgServiceImpl 是内核唯一依赖点：对内选择 JoernAdapter / StubAdapter，
对内核屏蔽实现差异；未配置时如实上报 NOT_CONFIGURED。
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from enum import Enum

from pydantic import BaseModel

from backend.core.models import ExploitPlan, SinkCandidate
from backend.cpg.sink_patterns import SinkPattern, get_patterns

logger = logging.getLogger("cpg")

CPG_NOT_CONFIGURED_NOTE = "CPG 未配置（joern-cli 未安装），白盒信息不可用，已按黑盒继续"
CPG_REGEX_FALLBACK_NOTE = "CPG 未配置（joern-cli 未安装），已启用正则兜底扫描（confidence=0.5, source=regex_fallback）"


class CpgStatus(str, Enum):
    OK = "ok"
    NOT_CONFIGURED = "not_configured"  # joern-cli 未安装/未配置
    FAILED = "failed"  # 建图或查询失败


class CpgBuildResult(BaseModel):
    status: CpgStatus
    graph_dir: str | None = None
    error: str | None = None
    joern_version: str | None = None


class CpgAdapter(ABC):
    """适配器：Joern 或 桩。"""

    @abstractmethod
    def is_available(self) -> bool:
        """底层引擎是否可用。"""
        raise NotImplementedError

    @abstractmethod
    def build_graph(self, source_dir: str) -> CpgBuildResult:
        """对源码目录建 CPG 图。"""
        raise NotImplementedError

    @abstractmethod
    def query_sinks(self, graph: CpgBuildResult, patterns: list[SinkPattern]) -> list[SinkCandidate]:
        """在图上按模式查询 sink。"""
        raise NotImplementedError

    @abstractmethod
    def get_tool_param_reachability(self, sink: SinkCandidate) -> list[str]:
        """返回 sink 可达的工具入参链（P1 起用）。"""
        raise NotImplementedError


class CpgServiceImpl:
    """CPG 门面：内核唯一依赖点。"""

    def __init__(
        self,
        adapter: CpgAdapter,
        patterns: list[SinkPattern] | None = None,
        exploit_builder: object | None = None,
        source_dir: str | None = None,
        regex_fallback_enabled: bool = False,
    ) -> None:
        self.adapter = adapter
        self.patterns = patterns or get_patterns()
        self.exploit_builder = exploit_builder
        self.source_dir = source_dir
        self.regex_fallback_enabled = regex_fallback_enabled
        self._sinks: list[SinkCandidate] | None = None  # 懒加载缓存

    @property
    def note(self) -> str | None:
        """cpg_note 文本（如实记录，写入报告）。"""
        status = self.status()
        if status == CpgStatus.OK:
            return None
        if status == CpgStatus.NOT_CONFIGURED:
            return CPG_REGEX_FALLBACK_NOTE if self.regex_fallback_enabled else CPG_NOT_CONFIGURED_NOTE
        return f"CPG 状态异常（{status.value}），白盒信息不可用"

    def status(self) -> CpgStatus:
        if not self.adapter.is_available():
            return CpgStatus.NOT_CONFIGURED
        if not self.source_dir:
            return CpgStatus.NOT_CONFIGURED
        return CpgStatus.OK

    def get_sinks_for_tool(self, tool_name: str) -> list[SinkCandidate]:
        """返回可由指定工具参数到达的 sink 候选（白盒上下文）。"""
        all_sinks = self.list_all_sinks()
        if not all_sinks:
            return []
        # 优先匹配 tool_param_path 中含工具名的候选；无则返回全部
        matched = [s for s in all_sinks if s.tool_param_path and tool_name in s.tool_param_path]
        return matched or all_sinks

    def list_all_sinks(self) -> list[SinkCandidate]:
        if self._sinks is not None:
            return self._sinks
        status = self.status()
        sinks: list[SinkCandidate] = []
        if status == CpgStatus.OK:
            try:
                graph = self.adapter.build_graph(self.source_dir or "")
                sinks = self.adapter.query_sinks(graph, self.patterns)
            except Exception as e:  # noqa: BLE001
                logger.warning("CPG 建图/查询失败: %s", e)
                sinks = []
        elif status == CpgStatus.NOT_CONFIGURED and self.regex_fallback_enabled and self.source_dir:
            # 可选兜底：正则扫描（低置信，诚实标注）
            try:
                sinks = self.adapter.regex_scan(self.source_dir, self.patterns)  # type: ignore[attr-defined]
            except Exception as e:  # noqa: BLE001
                logger.warning("正则兜底扫描失败: %s", e)
                sinks = []
        self._sinks = sinks
        return sinks

    def build_exploit(self, sink: SinkCandidate, tool_schema: dict) -> ExploitPlan | None:
        """LLM 构造 exploit（仅当注入 exploit_builder 时可用）。"""
        if self.exploit_builder is None:
            return None
        return self.exploit_builder.build(sink, tool_schema)


def build_cpg_service(
    *,
    joern_home: str = "",
    source_dir: str | None = None,
    regex_fallback_enabled: bool = False,
    exploit_builder: object | None = None,
) -> CpgServiceImpl:
    """按环境选择适配器构建门面（Joern 可用 → Joern；否则 → 桩）。"""
    from backend.cpg.joern_adapter import JoernAdapter
    from backend.cpg.stub_adapter import StubAdapter

    joern = JoernAdapter(joern_home=joern_home)
    if joern.is_available():
        adapter: CpgAdapter = joern
    else:
        adapter = StubAdapter()
    return CpgServiceImpl(
        adapter=adapter,
        patterns=get_patterns(),
        exploit_builder=exploit_builder,
        source_dir=source_dir,
        regex_fallback_enabled=regex_fallback_enabled,
    )
