"""SinkCandidate 模型（ARCHITECTURE §3.1 定义于 models.py）。

本模块为单一事实来源（models.SinkCandidate）的再导出 + 构造助手，
避免 cpg 模块与 core 模块重复定义。
"""

from __future__ import annotations

from backend.core.models import SinkCandidate  # noqa: F401  # 再导出，保持 cpg.sink_candidate 导入路径可用


def make_regex_fallback(
    sink_type: str,
    language: str,
    file_path: str,
    line: int,
    code_snippet: str,
    tool_param_path: str | None = None,
    note: str | None = None,
) -> SinkCandidate:
    """构造正则兜底候选：confidence=0.5, source='regex_fallback'（诚实要求）。"""
    return SinkCandidate(
        sink_type=sink_type,  # type: ignore[arg-type]
        language=language,
        file_path=file_path,
        line=line,
        code_snippet=code_snippet[:500],
        confidence=0.5,
        source="regex_fallback",
        status="candidate",
        tool_param_path=tool_param_path,
        note=note or "正则兜底扫描（低置信），未经 Joern 数据流确认",
    )
