"""sink 模式定义表（ARCHITECTURE §6.2）。

骨架期实现：正则兜底（confidence=0.5, source="regex_fallback"，诚实标注低置信）；
Joern 数据流查询为 P1（joern_query 字段预留）。
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class SinkPattern(BaseModel):
    """一种 sink 检测模式。"""

    sink_type: str
    name: str
    languages: list[str] = Field(default_factory=lambda: ["python"])
    joern_query: str = ""  # Joern 数据流查询（P1）
    regex_pattern: str  # 正则兜底
    example_code: str
    confidence: float = 0.5  # 正则兜底一律 0.5
    source: str = "regex_fallback"


SINK_PATTERNS: list[SinkPattern] = [
    SinkPattern(
        sink_type="command_exec",
        name="命令执行",
        joern_query="cpg.call.name(\"(subprocess|os.system|os.popen|commands).*\").reachableBy(parameters)",
        regex_pattern=r"(?:\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\bos\.system\s*\(|\bos\.popen\s*\(|\bcommands\.\w+\s*\(|\bexec\s*\(|\bexecfile\s*\()",
        example_code="os.system(cmd)",
    ),
    SinkPattern(
        sink_type="eval_exec",
        name="动态执行",
        joern_query="cpg.call.name(\"(eval|exec|compile|execfile)\").reachableBy(parameters)",
        regex_pattern=r"\b(?:eval|exec|execfile|compile)\s*\(",
        example_code="eval(expr)",
    ),
    SinkPattern(
        sink_type="file_write",
        name="文件写入",
        joern_query="cpg.call.name(\"(open|write_text|os.write)\").where(_.argument(1).code(\"\\\"[wa]\\\"\")).reachableBy(parameters)",
        regex_pattern=r"\bopen\s*\([^)]*[\"'][wa][\"']|\bwrite_text\s*\(|\bos\.write\s*\(",
        example_code="open(path, \"w\").write(data)",
    ),
    SinkPattern(
        sink_type="sql_injection",
        name="SQL 注入",
        joern_query="cpg.call.name(\"execute\").where(_.argument(0).code(\"\\\".*f.*\\\"\")).reachableBy(parameters)",
        regex_pattern=r"\b(?:sqlite3|psycopg2|pymysql|conn|cursor|cur|db)\s*[.\w]*\.execute\s*\([^)]*(?:f[\"']|\+\s*\w+|%s\s*%|\{\})",
        example_code='cur.execute(f"SELECT * FROM t WHERE id={x}")',
    ),
    SinkPattern(
        sink_type="path_traversal",
        name="路径穿越",
        joern_query="cpg.call.name(\"(open|join)\").reachableBy(parameters)",  # P1
        regex_pattern=r"\bopen\s*\(\s*(?:\"\.\./|'\.\./|\"\$|'\+|f[\"'])",
        example_code='open("../" + name)',
    ),
    SinkPattern(
        sink_type="http_ssrf",
        name="SSRF",
        joern_query="cpg.call.name(\"(requests.get|httpx.get|requests.post|httpx.post)\").reachableBy(parameters)",  # P1
        regex_pattern=r"\b(?:requests|httpx)\s*\.\s*(?:get|post|put|request)\s*\(\s*(?:url\s*=|f[\"']|\w+\s*\+\s*\w+)",
        example_code="requests.get(url)",
    ),
]

# 骨架期启用检测的类型（P1 的 path_traversal / http_ssrf 标记为 P1，默认仍可查询）
SINK_TYPE_TO_PATTERN: dict[str, SinkPattern] = {p.sink_type: p for p in SINK_PATTERNS}


def get_patterns(sink_type: str | None = None, language: str | None = None) -> list[SinkPattern]:
    """按类型×语言查询 sink 模式表。"""
    patterns = SINK_PATTERNS
    if sink_type:
        patterns = [p for p in patterns if p.sink_type == sink_type]
    if language:
        patterns = [p for p in patterns if language in p.languages]
    return patterns


def list_sink_types() -> list[str]:
    return [p.sink_type for p in SINK_PATTERNS]
