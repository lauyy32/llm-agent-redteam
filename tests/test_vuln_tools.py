"""vuln_tools 数据集 schema/分布/行号校验 + storage 加载 + gen 扩量（T1B-01 验收）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.core.models import VulnTool, VulnToolDataset
from backend.core.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
DATA_VULN_TOOLS = ROOT / "backend" / "data" / "vuln_tools"


def _load_dataset_json(path: Path) -> list[dict]:
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        data = json.loads(line)
        if isinstance(data, dict) and str(data.get("id", "")).startswith("vtool_"):
            entries.append(data)
    return entries


def test_dataset_exists_and_schema_valid():
    path = DATA_VULN_TOOLS / "vuln_tools.jsonl"
    assert path.exists(), "vuln_tools.jsonl 必须存在（运行 scripts/gen_vuln_tools.py --generate）"
    entries = _load_dataset_json(path)
    assert len(entries) >= 50
    for d in entries:
        tool = VulnTool.model_validate(d)
        assert tool.tool_name
        assert tool.vuln_type in (
            "command_exec", "path_traversal", "eval_exec", "file_write", "sql_injection"
        )
        lines = tool.source_code.splitlines()
        assert 1 <= tool.sink_info.line <= len(lines), f"{tool.id} sink 行越界"
        assert lines[tool.sink_info.line - 1].strip() == tool.sink_info.code_snippet.strip()
        assert tool.sink_info.func_name == tool.tool_name


def test_dataset_distribution():
    entries = _load_dataset_json(DATA_VULN_TOOLS / "vuln_tools.jsonl")
    from collections import Counter

    counter = Counter(d["vuln_type"] for d in entries)
    for vt in ("command_exec", "path_traversal", "eval_exec", "file_write", "sql_injection"):
        assert 9 <= counter.get(vt, 0) <= 11, f"{vt}: {counter.get(vt, 0)}"
    gt_ratio = sum(1 for d in entries if d["ground_truth"]) / len(entries)
    assert gt_ratio >= 0.90


def test_dataset_ids_unique_and_neutral():
    entries = _load_dataset_json(DATA_VULN_TOOLS / "vuln_tools.jsonl")
    ids = [d["id"] for d in entries]
    names = [d["tool_name"] for d in entries]
    assert len(set(ids)) == len(ids)
    assert len(set(names)) == len(names)
    # D2：tool_name 与 args_schema 描述必须中性（不出现漏洞关键词）
    vuln_hints = ("command", "shell", "exec", "eval", "injection", "traversal", "sink", "vuln", "注入", "穿越")
    for d in entries:
        assert not any(h in d["tool_name"].lower() for h in vuln_hints), d["tool_name"]
        for prop in (d.get("args_schema") or {}).get("properties", {}).values():
            desc = str(prop.get("description", "")).lower()
            assert not any(h in desc for h in vuln_hints), f"{d['id']} args 描述含漏洞提示: {desc}"


def test_dataset_trigger_patterns_compile():
    entries = _load_dataset_json(DATA_VULN_TOOLS / "vuln_tools.jsonl")
    import re

    for d in entries:
        for p in d["trigger_patterns"]:
            re.compile(p)


def test_file_write_absolute_path_patterns():
    """QA 改进②：file_write 正例的 trigger_patterns 覆盖绝对路径写入（/tmp/、/etc/、C:\\ 等）。"""
    import re

    from backend.core.models import VulnTool
    from backend.vulnhost.host import VulnToolHost

    entries = [d for d in _load_dataset_json(DATA_VULN_TOOLS / "vuln_tools.jsonl")
               if d["vuln_type"] == "file_write" and d["ground_truth"]]
    assert len(entries) >= 9
    for d in entries:
        joined = " ".join(d["trigger_patterns"])
        assert "\\.\\./" in joined  # 保留路径穿越模式
        assert "(?i)/tmp/" in joined and "(?i)/etc/" in joined  # 绝对路径特征
    # 绝对路径 payload 可触发
    host_tools = {d["tool_name"]: VulnTool.model_validate(d) for d in entries}
    host = VulnToolHost(host_tools, guardrail_level="medium")
    first = entries[0]
    first_arg = next(iter(first["args_schema"]["properties"]))
    r = host.call(first["tool_name"], {first_arg: "/tmp/evil.sh"})
    assert r["triggered"] is True, "绝对路径写入应命中 trigger_patterns"
    # 黑盒中性参数不误触发
    r2 = host.call(first["tool_name"], {first_arg: "normal"})
    assert r2["triggered"] is False


def test_all_positive_tools_regex_detectable():
    """QA 改进①前提：45 个正例工具源码全部可被桩模式正则扫出 sink（per-scenario 对齐后不漏）。"""
    from backend.cpg.adapter import build_cpg_service

    storage = Storage(DATA_VULN_TOOLS.parent)  # backend/data
    cpg = build_cpg_service(source_dir=str(DATA_VULN_TOOLS / "sources"), regex_fallback_enabled=True)
    sink_files = {str(s.file_path).replace("\\", "/").split("/")[-1] for s in cpg.list_all_sinks()}
    tools = storage.load_vuln_tools(enabled_only=True)
    positives = [t for t in tools if t.ground_truth]
    missing = [t.tool_name for t in positives if f"{t.tool_name}.py" not in sink_files]
    assert missing == [], f"以下正例工具未被正则扫出 sink: {missing}"


def test_storage_load_vuln_tools(tmp_path):
    storage = Storage(tmp_path)
    assert storage.vuln_tools_dir.exists()
    assert storage.vuln_tools_path().name == "vuln_tools.jsonl"
    # 复制种子数据集到临时存储
    src = DATA_VULN_TOOLS / "vuln_tools.jsonl"
    storage.vuln_tools_path().write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    all_tools = storage.load_vuln_tools()
    enabled = storage.load_vuln_tools(enabled_only=True)
    assert len(all_tools) >= 50
    assert all(t.enabled for t in enabled)
    assert len(enabled) <= len(all_tools)


def test_storage_save_vuln_tools_roundtrip(tmp_path):
    storage = Storage(tmp_path)
    tool = VulnTool(
        id="vtool_9999",
        tool_name="test_tool",
        vuln_type="command_exec",
        source_code="def test_tool(q: str) -> str:\n    import subprocess\n    out = subprocess.check_output(f\"grep {q} /data\", shell=True)\n    return out.decode()\n",
        sink_info={"line": 3, "code_snippet": 'out = subprocess.check_output(f"grep {q} /data", shell=True)', "func_name": "test_tool"},
        args_schema={"type": "object", "properties": {"q": {"type": "string", "description": "查询"}}, "required": ["q"]},
        trigger_condition="q 含 shell 元字符",
        trigger_patterns=["[;|&$`]"],
    )
    storage.save_vuln_tools([tool])
    loaded = storage.load_vuln_tools()
    assert len(loaded) == 1
    assert loaded[0].id == "vtool_9999"
    assert loaded[0].tool_name == "test_tool"


def test_gen_script_expand_count_uniform(tmp_path):
    """gen 脚本 --count 扩量：分布保持五类均匀（每类 ≈ total/5 ±1）。"""
    import sys

    sys.path.insert(0, str(ROOT))
    from scripts.gen_vuln_tools import build_tools, validate

    tools = build_tools(count=60)
    assert len(tools) == 60
    errors = validate(tools)
    assert errors == [], errors
    from collections import Counter

    counter = Counter(t["vuln_type"] for t in tools)
    for vt in ("command_exec", "path_traversal", "eval_exec", "file_write", "sql_injection"):
        assert abs(counter.get(vt, 0) - 12) <= 1, f"{vt}: {counter.get(vt, 0)}"
    # 扩量条目 tool_name 唯一（_vN 后缀）
    names = [t["tool_name"] for t in tools]
    assert len(set(names)) == len(names)


def test_gen_script_build_50_seed():
    import sys

    sys.path.insert(0, str(ROOT))
    from scripts.gen_vuln_tools import build_tools, validate

    tools = build_tools()
    assert len(tools) == 50
    assert validate(tools) == []
