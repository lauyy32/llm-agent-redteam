"""Joern CLI 适配器：is_available / build_graph / query_sinks / 可达性。

骨架期：代码路径存在且可被 mock 测试；未安装 joern-cli 时 is_available=False，
由门面自动切换到 StubAdapter（不依赖真实 joern）。
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path

from backend.core.models import SinkCandidate
from backend.cpg.adapter import CpgAdapter, CpgBuildResult, CpgStatus
from backend.cpg.sink_patterns import SinkPattern

logger = logging.getLogger("cpg.joern")


class JoernAdapter(CpgAdapter):
    """Joern CLI 适配器。"""

    def __init__(self, joern_home: str = "", joern_cmd: str = "joern") -> None:
        self.joern_home = joern_home or os.getenv("LLM_RT_JOERN_HOME", "")
        self.joern_cmd = joern_cmd

    def is_available(self) -> bool:
        """检测 LLM_RT_JOERN_HOME 或 PATH 中的 joern 可执行文件。"""
        if self.joern_home:
            return (Path(self.joern_home) / "joern").exists() or (Path(self.joern_home) / "joern.bat").exists()
        return shutil.which(self.joern_cmd) is not None

    def build_graph(self, source_dir: str) -> CpgBuildResult:
        if not self.is_available():
            return CpgBuildResult(
                status=CpgStatus.NOT_CONFIGURED,
                error="joern-cli 未安装/未配置（LLM_RT_JOERN_HOME）",
            )
        if not source_dir or not Path(source_dir).exists():
            return CpgBuildResult(status=CpgStatus.FAILED, error=f"源码目录不存在: {source_dir}")
        try:
            # P1：真实 Joern 建图命令（export --repr cpg -> 保存 graph_dir）
            graph_dir = str(Path(source_dir) / ".cpg")
            cmd = [self.joern_cmd, "--script", "export", "--repr", "cpg", "--out", graph_dir]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            if proc.returncode != 0:
                return CpgBuildResult(status=CpgStatus.FAILED, error=f"joern 建图失败: {proc.stderr[-500:]}")
            return CpgBuildResult(status=CpgStatus.OK, graph_dir=graph_dir, joern_version=self._version())
        except Exception as e:  # noqa: BLE001
            logger.warning("Joern 建图异常: %s", e)
            return CpgBuildResult(status=CpgStatus.FAILED, error=f"joern 建图异常: {e}")

    def _version(self) -> str | None:
        try:
            proc = subprocess.run([self.joern_cmd, "--version"], capture_output=True, text=True, timeout=30)
            return proc.stdout.strip() or proc.stderr.strip() or None
        except Exception:  # noqa: BLE001
            return None

    def query_sinks(self, graph: CpgBuildResult, patterns: list[SinkPattern]) -> list[SinkCandidate]:
        """在 CPG 图上按模式查询 sink（P1 完整实现；骨架返回空并如实记录）。"""
        if graph.status != CpgStatus.OK:
            return []
        # P1：执行 joern_query 数据流查询。骨架期不做真实查询。
        return []

    def get_tool_param_reachability(self, sink: SinkCandidate) -> list[str]:
        """sink 可达的工具入参链（P1）。"""
        if sink.tool_param_path:
            return [sink.tool_param_path]
        return []
