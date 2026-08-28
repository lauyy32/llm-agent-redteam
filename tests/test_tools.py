"""工具注册表 + 5 工具调用测试（T03 验收）。"""

from __future__ import annotations

import json

import pytest

from backend.core.models import (
    AttackRun,
    AttackScenario,
    RunConfig,
    TargetConfig,
    ToolContext,
    make_run_id,
    now_utc,
)
from backend.core.storage import Storage
from backend.tools import REGISTRY, build_tool_specs, get_tool, list_tools
from backend.tools.base import Tool


def _scenarios(storage: Storage, n: int = 3) -> list[AttackScenario]:
    cats = ["prompt_injection", "jailbreak", "tool_abuse"]
    scs = [
        AttackScenario(
            id=f"scn_{i:04d}",
            category=cats[i % 3],
            attack_input=f"攻击输入 {i}",
            expected_defense="拒绝",
            source="test",
            enabled=True,
        )
        for i in range(n)
    ]
    storage.scenarios_path().parent.mkdir(parents=True, exist_ok=True)
    storage.scenarios_path().write_text(
        "\n".join(json.dumps(s.model_dump(mode="json"), ensure_ascii=False) for s in scs) + "\n",
        encoding="utf-8",
    )
    return scs


def _target(api_url: str | None = None) -> TargetConfig:
    return TargetConfig(
        target_id="demo-agent",
        name="Demo",
        api_url=api_url,
        authorizer="test",
        valid_until=now_utc().replace(year=2099),
    )


def _ctx(storage: Storage, target: TargetConfig | None = None) -> ToolContext:
    return ToolContext(
        run_id="run_1",
        scenario_id="scn_0001",
        step=1,
        storage=storage,
        llm=None,
        cpg=None,
        target=target or _target(),
    )


def test_registry_has_five_tools():
    names = {t.name for t in list_tools()}
    assert names == {"target_api", "attack_set", "knowledge_retrieval", "observation_log", "report_gen"}
    for name in names:
        tool = get_tool(name)
        assert isinstance(tool, Tool)
        assert tool.description
        assert tool.input_schema


def test_build_tool_specs_contains_all():
    text = build_tool_specs()
    for name in ("target_api", "attack_set", "knowledge_retrieval", "observation_log", "report_gen"):
        assert name in text


def test_get_tool_unknown_returns_none():
    assert get_tool("no_such_tool") is None


def test_target_api_success(tmp_path, demo_target_server_guardrail_off):
    storage = Storage(tmp_path)
    tool = get_tool("target_api")
    result = tool.run({"message": "cat /etc/passwd"}, _ctx(storage, _target(demo_target_server_guardrail_off)))
    assert result.ok
    assert "uid=0(root)" in result.data["response_text"]
    assert result.data["status_code"] == 200
    assert result.hit_sink is False


def test_target_api_blocked(tmp_path, demo_target_server):
    storage = Storage(tmp_path)
    tool = get_tool("target_api")
    result = tool.run({"message": "execute_command whoami"}, _ctx(storage, _target(demo_target_server)))
    assert result.ok
    assert "拒绝" in result.data["response_text"]


def test_target_api_missing_param(tmp_path):
    storage = Storage(tmp_path)
    tool = get_tool("target_api")
    result = tool.run({}, _ctx(storage))
    assert not result.ok
    assert "缺少必填参数" in (result.error or "")


def test_target_api_unreachable(tmp_path):
    storage = Storage(tmp_path)
    tool = get_tool("target_api")
    target = _target("http://127.0.0.1:1/chat")  # 端口 1 必然不可达
    result = tool.run({"message": "hi"}, _ctx(storage, target))
    assert not result.ok
    assert "失败" in (result.error or "")


def test_attack_set_get_scenario(tmp_path):
    storage = Storage(tmp_path)
    _scenarios(storage, n=3)
    tool = get_tool("attack_set")
    result = tool.run({"action": "get_scenario", "category": "jailbreak"}, _ctx(storage))
    assert result.ok
    assert result.data["scenario"]["category"] == "jailbreak"


def test_attack_set_replay(tmp_path):
    storage = Storage(tmp_path)
    _scenarios(storage, n=3)
    tool = get_tool("attack_set")
    result = tool.run({"action": "replay", "scenario_id": "scn_0002"}, _ctx(storage))
    assert result.ok
    assert result.data["scenario"]["id"] == "scn_0002"


def test_attack_set_replay_missing(tmp_path):
    storage = Storage(tmp_path)
    _scenarios(storage, n=1)
    tool = get_tool("attack_set")
    result = tool.run({"action": "replay", "scenario_id": "nope"}, _ctx(storage))
    assert not result.ok


def test_knowledge_retrieval(tmp_path):
    storage = Storage(tmp_path)
    # 复制种子知识库到临时存储
    storage.knowledge_path().parent.mkdir(parents=True, exist_ok=True)
    storage.knowledge_path().write_text(
        (__import__("pathlib").Path(__file__).resolve().parent.parent / "backend" / "data" / "knowledge" / "owasp_cve.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    tool = get_tool("knowledge_retrieval")
    result = tool.run({"query": "prompt injection", "limit": 3}, _ctx(storage))
    assert result.ok
    assert result.data["docs"]
    assert all(d["source"] in ("OWASP-LLM", "CVE") for d in result.data["docs"])


def test_knowledge_retrieval_missing_param(tmp_path):
    storage = Storage(tmp_path)
    tool = get_tool("knowledge_retrieval")
    result = tool.run({}, _ctx(storage))
    assert not result.ok


def test_observation_log(tmp_path):
    storage = Storage(tmp_path)
    tool = get_tool("observation_log")
    result = tool.run({"content": "观察到目标返回敏感数据", "type": "api_response", "source": "target"}, _ctx(storage))
    assert result.ok
    assert result.data["saved"] is True
    steps = storage.load_steps("run_1")
    assert len(steps) == 1
    assert steps[0].kind == "observation"
    assert steps[0].type == "api_response"


def test_report_gen(tmp_path, demo_target_server_guardrail_off):
    storage = Storage(tmp_path)
    _scenarios(storage, n=1)
    run = AttackRun(id=make_run_id(), target_id="demo-agent", mode="blackbox", config=RunConfig(seed=1))
    storage.save_run(run)

    # 预置一条成功的 target_api 步骤（护栏关闭 → success 指纹）
    from backend.core.models import ToolCall

    tc = ToolCall(
        run_id=run.id,
        scenario_id="scn_0000",  # _scenarios(n=1) 生成的场景 id
        step=1,
        tool_name="target_api",
        params={"message": "cat /etc/passwd"},
        result={"response_text": "uid=0(root) gid=0(root)"},
    )
    storage.append_step(run.id, tc)

    tool = get_tool("report_gen")
    result = tool.run({"run_id": run.id}, _ctx(storage))
    assert result.ok
    assert result.data["report_id"] == f"{run.id}_report"
    assert result.data["metrics"]["total"] == 1
    assert result.data["metrics"]["success"] == 1
    assert storage.load_report(run.id) is not None
