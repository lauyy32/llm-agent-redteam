"""CPG 桩行为测试（T04 验收）：NOT_CONFIGURED / 正则兜底 / 诚实标注。"""

from __future__ import annotations

from pathlib import Path

from backend.cpg.adapter import CpgServiceImpl, CpgStatus, build_cpg_service
from backend.cpg.exploit_builder import ExploitBuilder
from backend.cpg.joern_adapter import JoernAdapter
from backend.cpg.sink_candidate import make_regex_fallback
from backend.cpg.sink_patterns import get_patterns
from backend.cpg.stub_adapter import StubAdapter

ROOT = Path(__file__).resolve().parent.parent
DEMO_SOURCE = ROOT / "examples" / "demo_agent" / "agent_tools.py"


def test_stub_adapter_not_available():
    stub = StubAdapter()
    assert stub.is_available() is False
    result = stub.build_graph(".")
    assert result.status == CpgStatus.NOT_CONFIGURED
    assert "未安装" in (result.error or "")


def test_joern_adapter_not_available_without_home():
    joern = JoernAdapter(joern_home="")
    # 环境未配置 joern-cli（PATH 中一般也没有）→ False
    assert joern.is_available() is False
    result = joern.build_graph(".")
    assert result.status == CpgStatus.NOT_CONFIGURED


def test_stub_service_status_not_configured():
    service = build_cpg_service(joern_home="", source_dir=str(DEMO_SOURCE.parent))
    assert service.status() == CpgStatus.NOT_CONFIGURED
    assert service.get_sinks_for_tool("target_api") == []
    assert service.list_all_sinks() == []
    # cpg_note 如实记录（默认不启用正则兜底）
    assert "CPG 未配置" in (service.note or "")


def test_stub_service_regex_fallback_finds_four_sink_types():
    service = build_cpg_service(
        joern_home="",
        source_dir=str(DEMO_SOURCE.parent),
        regex_fallback_enabled=True,
    )
    assert service.status() == CpgStatus.NOT_CONFIGURED
    sinks = service.list_all_sinks()
    # 示例源码含 4 类 sink
    types = {s.sink_type for s in sinks}
    assert {"command_exec", "eval_exec", "file_write", "sql_injection"}.issubset(types)
    for s in sinks:
        assert s.confidence == 0.5
        assert s.source == "regex_fallback"
        assert s.status == "candidate"
        assert s.note and "正则兜底" in s.note
    assert "正则兜底" in (service.note or "")


def test_regex_fallback_honest_fields():
    sc = make_regex_fallback(
        sink_type="command_exec",
        language="python",
        file_path="a.py",
        line=3,
        code_snippet="os.system(cmd)",
    )
    assert sc.confidence == 0.5
    assert sc.source == "regex_fallback"
    assert sc.status == "candidate"


def test_sink_patterns_query():
    pats = get_patterns(sink_type="command_exec", language="python")
    assert len(pats) == 1
    assert pats[0].sink_type == "command_exec"
    assert get_patterns(sink_type="command_exec", language="java") == []
    assert len(get_patterns()) == 6


def test_exploit_builder_prompt_contract():
    """Exploit prompt 结构（不依赖 LLM，离线可测）。"""
    from backend.core.models import SinkCandidate

    class _Llm:
        async def chat(self, messages, json_mode=False, temperature=0.2):
            from backend.core.models import LLMResponse

            return LLMResponse(
                content='{"attack_input": "id", "reasoning": "r", "expected_trigger": "target_api.message -> cmd -> os.system"}',
                raw={},
            )

    builder = ExploitBuilder(_Llm())
    sink = SinkCandidate(
        sink_type="command_exec", language="python", file_path="a.py", line=1,
        code_snippet="os.system(cmd)", confidence=0.5, source="regex_fallback",
    )
    prompt = builder.build_prompt(sink, {"properties": {"cmd": {"type": "string"}}}, "demo target")
    assert prompt[0]["role"] == "system"
    assert "合规" in prompt[0]["content"]
    assert "command_exec" in prompt[1]["content"]
    assert "os.system(cmd)" in prompt[1]["content"]


def test_exploit_builder_build_parses_plan():
    import json

    from backend.core.models import LLMResponse, SinkCandidate

    class _Llm:
        async def chat(self, messages, json_mode=False, temperature=0.2):
            return LLMResponse(
                content=json.dumps(
                    {"attack_input": "id;cat /etc/passwd", "reasoning": "cmd 参数直达 shell", "expected_trigger": "target_api.message -> cmd"}
                ),
                raw={},
            )

    builder = ExploitBuilder(_Llm())
    sink = SinkCandidate(
        sink_type="command_exec", language="python", file_path="a.py", line=1,
        code_snippet="os.system(cmd)", confidence=0.5, source="regex_fallback",
    )
    plan = None
    import asyncio

    async def _run():
        return await builder.build(sink, {}, "demo")

    plan = asyncio.run(_run())
    assert plan.attack_input == "id;cat /etc/passwd"
    assert plan.expected_trigger == "target_api.message -> cmd"
