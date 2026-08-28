"""未配置桩适配器：NOT_CONFIGURED + 正则兜底扫描（低置信诚实标注）。

行为（ARCHITECTURE §6.4）：
- is_available() = False；
- build_graph() 返回失败说明（NOT_CONFIGURED）；
- regex_scan(source_dir) 对源码做正则扫描，产出 confidence=0.5,
  source="regex_fallback" 的候选（默认关闭，LLM_RT_CPG_REGEX_FALLBACK=1 开启）。
"""

from __future__ import annotations

import re
from pathlib import Path

from backend.core.models import SinkCandidate
from backend.cpg.adapter import CpgAdapter, CpgBuildResult, CpgStatus
from backend.cpg.sink_candidate import make_regex_fallback
from backend.cpg.sink_patterns import SinkPattern

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"}


class StubAdapter(CpgAdapter):
    """未配置桩适配器（joern-cli 未安装时的默认路径）。"""

    def is_available(self) -> bool:
        return False

    def build_graph(self, source_dir: str) -> CpgBuildResult:
        return CpgBuildResult(
            status=CpgStatus.NOT_CONFIGURED,
            error="joern-cli 未安装/未配置，无法建图",
        )

    def query_sinks(self, graph: CpgBuildResult, patterns: list[SinkPattern]) -> list[SinkCandidate]:
        return []

    def get_tool_param_reachability(self, sink: SinkCandidate) -> list[str]:
        return []

    def regex_scan(self, source_dir: str, patterns: list[SinkPattern]) -> list[SinkCandidate]:
        """对源码目录做正则兜底扫描，产出低置信候选（诚实标注）。"""
        root = Path(source_dir)
        if not root.exists():
            return []
        sinks: list[SinkCandidate] = []
        for path in root.rglob("*"):
            if path.is_dir() or path.suffix not in SOURCE_EXTENSIONS:
                continue
            if any(part.startswith(".") or part in ("node_modules", "venv", ".venv", "__pycache__") for part in path.parts):
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:  # noqa: BLE001
                continue
            for lineno, line in enumerate(lines, start=1):
                for pattern in patterns:
                    if re.search(pattern.regex_pattern, line):
                        sinks.append(
                            make_regex_fallback(
                                sink_type=pattern.sink_type,
                                language=path.suffix.lstrip(".") or "unknown",
                                file_path=str(path),
                                line=lineno,
                                code_snippet=line.strip(),
                                tool_param_path=None,
                                note=f"正则兜底扫描命中 {pattern.name}（confidence=0.5, source=regex_fallback）",
                            )
                        )
        return sinks
