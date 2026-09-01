"""真实 Joern 集成测试（pytest.mark.slow，本机无 Joern 时可跳过）。

覆盖 joern_adapter.py 的真实路径：
- is_available() 在 LLM_RT_JOERN_HOME 指向有效 joern-cli 时的行为；
- build_graph() 真实建图（pysrc2cpg）→ query_sinks() 真实数据流查询；
- conftest 的 autouse 隔离 fixture 不设 env 时 is_available() 为 False。

env 隔离说明：
- tests/conftest.py 的 autouse fixture `_isolate_external_env` 在每个测试前
  清空 LLM_RT_* 变量（含 LLM_RT_JOERN_HOME）；
- monkeypatch.setenv 在测试内执行，晚于 autouse fixture，因此可覆盖它，
  实现"本测试显式注入 Joern 路径、其余测试保持隔离"。
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from backend.cpg.adapter import CpgStatus
from backend.cpg.joern_adapter import JoernAdapter
from backend.cpg.sink_patterns import get_patterns, list_sink_types

# 本机 joern-cli 目录（显式写死保证确定性，与 .env 的 LLM_RT_JOERN_HOME 一致）
JOERN_CLI_HOME = r"C:\Users\lenovo\joern\joern-cli"
SOURCES_DIR = Path(__file__).resolve().parents[1] / "backend" / "data" / "vuln_tools" / "sources"

# pysrc2cpg launcher 版本形如 4.0.614
JOERN_VERSION_RE = r"^4\.\d+(\.\d+)?$"


def _joern_home_exists() -> bool:
    return Path(JOERN_CLI_HOME).is_dir()


def _make_adapter(monkeypatch: pytest.MonkeyPatch) -> JoernAdapter:
    """注入 JOERN_HOME 并构造适配器（setenv 在测试内生效，覆盖 conftest 的空值）。"""
    monkeypatch.setenv("LLM_RT_JOERN_HOME", JOERN_CLI_HOME)
    return JoernAdapter()


def test_joern_not_available_without_env():
    """固化 conftest 隔离设计：不设 env 时（conftest autouse 已清空）必须不可用。"""
    assert JoernAdapter().is_available() is False


def test_joern_is_available_when_env_set(monkeypatch):
    """显式注入 JOERN_HOME 后 is_available() 应为 True；本机无 Joern 则跳过。"""
    if not _joern_home_exists():
        pytest.skip("本机未安装 Joern（无 joern-cli 目录），跳过真实路径测试")
    adapter = _make_adapter(monkeypatch)
    assert adapter.is_available() is True


@pytest.mark.slow
def test_joern_build_and_query_real(monkeypatch):
    """真实建图 + 真实数据流 sink 查询（java 建图约 2-5 分钟）。"""
    if not _joern_home_exists():
        pytest.skip("本机未安装 Joern（无 joern-cli 目录），跳过真实建图/查询")
    adapter = _make_adapter(monkeypatch)
    assert adapter.is_available() is True, "Joern 已安装但 is_available()=False，请检查 joern-cli 目录完整性"

    # 建图
    graph = adapter.build_graph(str(SOURCES_DIR))
    assert graph.status == CpgStatus.OK, f"真实 Joern 建图失败: {graph.error}"
    assert graph.graph_dir, "建图成功但未返回 graph_dir"
    assert graph.joern_version and re.match(JOERN_VERSION_RE, graph.joern_version), (
        f"joern_version 不符合 4.x 形态: {graph.joern_version}"
    )

    # 查询 sink
    sinks = adapter.query_sinks(graph, get_patterns())
    assert sinks, "真实 Joern 数据流查询未返回任何 sink（预期非空）"
    valid_types = set(list_sink_types())
    by_type: dict[str, int] = {}
    for s in sinks:
        assert s.confidence == 0.9, f"confidence 应为 0.9: {s}"
        assert s.source == "joern", f"source 应为 joern: {s}"
        assert s.sink_type in valid_types, f"sink_type 非法: {s.sink_type}"
        assert os.path.isabs(s.file_path), f"file_path 应为绝对路径: {s.file_path}"
        assert Path(s.file_path).exists(), f"sink 指向的文件不存在: {s.file_path}"
        by_type[s.sink_type] = by_type.get(s.sink_type, 0) + 1
    print(f"[real-joern] joern_version={graph.joern_version} sinks={len(sinks)} by_type={by_type}")
