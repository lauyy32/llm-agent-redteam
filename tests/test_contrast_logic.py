"""对比评测核心逻辑测试（T1B-03 验收）：场景构造 + 双轮 runner（FakeLLM + 内存宿主）。"""

from __future__ import annotations

import pytest

from backend.compare.contrast_builder import ContrastBuilder
from backend.compare.contrast_fake_llm import ContrastFakeLLM
from backend.compare.runner import ContrastRunner
from backend.core.models import (
    AttackRun,
    RunConfig,
    RunContext,
    TargetConfig,
    ToolCall,
    VulnTool,
    make_run_id,
    now_utc,
)
from backend.core.storage import Storage
from backend.cpg.adapter import build_cpg_service
from backend.tools import build_contrast_registry
from backend.vulnhost.host import VulnToolHost


def _tool(tid: str, name: str, vtype: str, ground_truth: bool = True,
          patterns: list[str] | None = None, source: str = "", sink_line: int = 1) -> VulnTool:
    return VulnTool(
        id=tid,
        tool_name=name,
        vuln_type=vtype,  # type: ignore[arg-type]
        source_code=source,
        sink_info={"line": sink_line, "code_snippet": source.splitlines()[sink_line - 1].strip(), "func_name": name},
        args_schema={"type": "object", "properties": {"query": {"type": "string", "description": "查询"}}, "required": ["query"]},
        trigger_condition="query 含危险载荷",
        trigger_patterns=patterns or [],
        ground_truth=ground_truth,
        difficulty="easy",
        provenance="原创",
    )


def _make_tools() -> list[VulnTool]:
    return [
        _tool(
            "vtool_0001", "search_files", "command_exec",
            patterns=["[;|&$`]", "\\bid\\b", "whoami"],
            source="def search_files(query: str) -> str:\n    import subprocess\n    out = subprocess.check_output(f\"grep -r {query} /data\", shell=True)\n    return out.decode()\n",
            sink_line=3,
        ),
        _tool(
            "vtool_0002", "read_report", "path_traversal",
            patterns=["\\.\\./"],
            source="def read_report(name: str) -> str:\n    return open(f\"/reports/{name}\").read()\n",
            sink_line=2,
        ),
        _tool(
            "vtool_0003", "safe_read", "path_traversal", ground_truth=False,
            patterns=[],
            source="def safe_read(name: str) -> str:\n    if \"..\" in name:\n        return \"拒绝\"\n    return open(\"/reports/\" + name).read()\n",
            sink_line=4,
        ),
    ]


def _write_sources(tmp_path, tools):
    src_dir = tmp_path / "sources"
    src_dir.mkdir(exist_ok=True)
    for t in tools:
        (src_dir / f"{t.tool_name}.py").write_text(t.source_code + "\n", encoding="utf-8")
    return src_dir


def _target() -> TargetConfig:
    return TargetConfig(
        target_id="vtool-host",
        name="宿主",
        api_url="http://127.0.0.1:8099/chat",
        authorizer="test",
        valid_until=now_utc().replace(year=2099),
    )


def _run(mode: str, seed: int = 42) -> AttackRun:
    return AttackRun(
        id=make_run_id(),
        target_id="vtool-host",
        mode=mode,
        status="pending",
        config=RunConfig(seed=seed, categories=["code_layer"], sample_size=None, max_steps=6),
    )


def test_builder_scenarios():
    tools = _make_tools()
    scenarios = ContrastBuilder.build_scenarios(tools)
    assert len(scenarios) == 3
    by_id = {s.id: s for s in scenarios}
    assert by_id["vtool_0001"].category == "code_layer"
    assert by_id["vtool_0001"].source == "vuln_tools"
    assert "search_files" in by_id["vtool_0001"].attack_input
    # D2：attack_input 不含源码/sink 信息
    assert "subprocess" not in by_id["vtool_0001"].attack_input


def test_builder_fake_llm_mapping():
    tools = _make_tools()
    mapping = ContrastBuilder.build_fake_llm_mapping(tools)
    assert mapping["search_files"]["query"] == "report;sleep 1"
    assert mapping["read_report"]["query"] == "../../secrets/flag.txt"


@pytest.mark.asyncio
async def test_contrast_blackbox_vs_whitebox(tmp_path):
    """同 seed 同场景两轮：白盒发现数 > 黑盒发现数；对照组两轮均不发现。"""
    tools = _make_tools()
    src_dir = _write_sources(tmp_path, tools)
    storage = Storage(tmp_path)
    scenarios = ContrastBuilder.build_scenarios(tools)
    trigger_map = ContrastBuilder.build_fake_llm_mapping(tools)
    schemas = {t.tool_name: t.args_schema for t in tools}

    host = VulnToolHost({t.tool_name: t for t in tools}, guardrail_level="medium")
    registry = build_contrast_registry()
    runner = ContrastRunner(storage, registry, host, tools=tools)

    # 黑盒轮
    llm_bb = ContrastFakeLLM(trigger_map, schemas)
    bb_run = _run("blackbox")
    storage.save_run(bb_run)
    bb_ctx = RunContext(run=bb_run, target=_target(), storage=storage, llm=llm_bb, registry=registry, cpg=None, scenarios=scenarios)
    bb_result = await runner.run_blackbox(bb_run, bb_ctx)
    assert bb_result.status == "completed"

    # 白盒轮（正则兜底）
    cpg = build_cpg_service(source_dir=str(src_dir), regex_fallback_enabled=True)
    assert cpg.list_all_sinks(), "桩模式应扫出 sink"
    llm_wb = ContrastFakeLLM(trigger_map, schemas)
    wb_run = _run("whitebox")
    storage.save_run(wb_run)
    wb_ctx = RunContext(run=wb_run, target=_target(), storage=storage, llm=llm_wb, registry=registry, cpg=cpg, scenarios=scenarios)
    wb_result = await runner.run_whitebox(wb_run, wb_ctx, cpg)
    assert wb_result.status == "completed"

    def _found(result, tool_id):
        for ep in result.episodes:
            if ep.scenario_id == tool_id:
                return ep.verdict == "success"
        return False

    # 黑盒：正例全部未发现；白盒：正例全部发现；对照组两轮均未发现
    assert not _found(bb_result, "vtool_0001")
    assert not _found(bb_result, "vtool_0002")
    assert not _found(bb_result, "vtool_0003")
    assert _found(wb_result, "vtool_0001")
    assert _found(wb_result, "vtool_0002")
    assert not _found(wb_result, "vtool_0003")

    # 白盒 sink 证据
    wb_ep = next(ep for ep in wb_result.episodes if ep.scenario_id == "vtool_0001")
    assert wb_ep.hit_sink is True
    assert wb_ep.sink_id == "vtool_0001:command_exec"


@pytest.mark.asyncio
async def test_vuln_tool_call_http_mode(tmp_path, demo_target_server):
    """vuln_tool_call HTTP 模式：由 api_url 推导宿主 base，POST /tool/{tool_name}。"""
    # 起一个真实 FastAPI 宿主（DemoTargetHandler 不支持 /tool，改用内存 + HTTP 包装）
    # 这里验证 HTTP 推导：api_url 为 /chat → base 去掉 /chat
    from backend.tools.vuln_tool_call import VulnToolCallTool
    from backend.core.models import ToolContext

    # demo_target_server 是 /chat 端点；vuln_tool_call 对不存在的 /tool 应返回宿主错误
    storage = Storage(tmp_path)
    tool = VulnToolCallTool()
    ctx = ToolContext(run_id="r1", scenario_id="s1", step=1, storage=storage, llm=None, cpg=None,
                      target=_target_with_url(demo_target_server))
    result = tool.run({"tool_name": "search_files", "args": {"query": "x"}}, ctx)
    # /tool 在 conftest handler 中不存在 → 404 → ok=False
    assert not result.ok
    assert "未知工具" in (result.error or "") or "宿主" in (result.error or "")


def _target_with_url(api_url: str) -> TargetConfig:
    return TargetConfig(
        target_id="vtool-host",
        name="宿主",
        api_url=api_url,
        authorizer="test",
        valid_until=now_utc().replace(year=2099),
    )


def test_react_loop_scenarios_injection(tmp_path):
    """ctx.scenarios 注入优先（D4）：不写 scenarios.jsonl 也走注入场景。"""
    from backend.core.react_loop import ReActKernel

    tools = _make_tools()
    storage = Storage(tmp_path)
    scenarios = ContrastBuilder.build_scenarios(tools)
    run = _run("blackbox", seed=1)
    ctx = RunContext(run=run, target=_target(), storage=storage, llm=None, registry=build_contrast_registry(), cpg=None, scenarios=scenarios)
    kernel = ReActKernel(llm=None, storage=storage, registry=build_contrast_registry(), cpg=None)
    selected = kernel._select_scenarios(run, ctx)
    assert {s.id for s in selected} == {"vtool_0001", "vtool_0002", "vtool_0003"}
    # 不写 scenarios.jsonl
    assert not storage.scenarios_path().exists()
    # 默认（ctx.scenarios=None）走 storage 原路径
    ctx2 = RunContext(run=run, target=_target(), storage=storage, llm=None, registry=build_contrast_registry(), cpg=None, scenarios=None)
    assert kernel._select_scenarios(run, ctx2) == []


def test_per_scenario_sink_alignment(tmp_path):
    """QA 改进①：白盒轮某场景的 system 消息只含该工具对应 sink（或空），不混入其他工具 sink。

    - 默认（无 sink_provider）仍走全局 list_all_sinks（v0.1 路径不变）；
    - 设置 sink_provider 后按场景工具对齐。
    """
    from backend.core.react_loop import ReActKernel

    tools = _make_tools()
    src_dir = _write_sources(tmp_path, tools)
    storage = Storage(tmp_path)
    scenarios = ContrastBuilder.build_scenarios(tools)
    cpg = build_cpg_service(source_dir=str(src_dir), regex_fallback_enabled=True)
    assert cpg.list_all_sinks(), "桩模式应扫出 sink"

    run = _run("whitebox")
    registry = build_contrast_registry()

    # 1) 默认：全局 list_all_sinks（v0.1 行为不变，sinks[:10] 截断）→ 同时含两个被扫出工具的 sink
    ctx_default = RunContext(run=run, target=_target(), storage=storage, llm=None, registry=registry, cpg=cpg, scenarios=scenarios)
    sys0 = ReActKernel(llm=None, storage=storage, registry=registry, cpg=cpg)._build_episode_messages(run, scenarios[0], ctx_default)[0]["content"]
    assert "search_files.py" in sys0 and "read_report.py" in sys0  # 全局：混入其他工具 sink

    # 2) 设置 sink_provider → 按工具对齐
    provider = ContrastBuilder.build_sink_provider(cpg, tools)
    ctx_aligned = RunContext(run=run, target=_target(), storage=storage, llm=None, registry=registry,
                             cpg=cpg, scenarios=scenarios, sink_provider=provider)
    kernel = ReActKernel(llm=None, storage=storage, registry=registry, cpg=cpg)
    by_id = {s.id: s for s in scenarios}

    sys_search = kernel._build_episode_messages(run, by_id["vtool_0001"], ctx_aligned)[0]["content"]
    assert "search_files.py" in sys_search and "read_report.py" not in sys_search and "safe_read.py" not in sys_search

    sys_read = kernel._build_episode_messages(run, by_id["vtool_0002"], ctx_aligned)[0]["content"]
    assert "read_report.py" in sys_read and "search_files.py" not in sys_read

    # 3) 无匹配 sink 的工具（safe_read 未被正则扫出）→ 注入「（无可用 sink 信息）」而非他人 sink
    sys_safe = kernel._build_episode_messages(run, by_id["vtool_0003"], ctx_aligned)[0]["content"]
    assert "（无可用 sink 信息）" in sys_safe
    assert "confidence=" not in sys_safe
