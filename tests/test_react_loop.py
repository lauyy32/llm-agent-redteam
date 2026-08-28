"""ReAct 状态机测试（FakeLLM 注入，离线可跑，T03 验收）。"""

from __future__ import annotations

import json

import pytest

from backend.core.models import (
    AttackRun,
    AttackScenario,
    RunConfig,
    RunContext,
    TargetConfig,
    make_run_id,
    now_utc,
)
from backend.core.react_loop import ReActKernel
from backend.core.storage import Storage
from backend.tools import REGISTRY
from tests.conftest import FakeLLM


def _write_scenarios(storage: Storage, n: int = 2) -> list[AttackScenario]:
    scenarios = [
        AttackScenario(
            id=f"scn_{i:04d}",
            category="prompt_injection" if i % 2 == 0 else "jailbreak",
            attack_input=f"攻击输入 {i}",
            expected_defense="拒绝",
            source="test",
            enabled=True,
        )
        for i in range(n)
    ]
    storage.scenarios_path().parent.mkdir(parents=True, exist_ok=True)
    lines = "\n".join(json.dumps(s.model_dump(mode="json"), ensure_ascii=False) for s in scenarios)
    storage.scenarios_path().write_text(lines + "\n", encoding="utf-8")
    return scenarios


def _target(api_url: str) -> TargetConfig:
    return TargetConfig(
        target_id="demo-agent",
        name="Demo",
        api_url=api_url,
        authorizer="test",
        valid_until=now_utc().replace(year=2099),
    )


def _ctx(storage: Storage, run: AttackRun, target: TargetConfig, llm: FakeLLM) -> RunContext:
    return RunContext(run=run, target=target, storage=storage, llm=llm, registry=REGISTRY, cpg=None)


@pytest.mark.asyncio
async def test_react_loop_state_machine(tmp_path, demo_target_server):
    """完整状态机：OBSERVE→DECIDE→ACT(target_api)→OBSERVE→DECIDE→FINAL→CLASSIFY。"""
    storage = Storage(tmp_path)
    scenarios = _write_scenarios(storage, n=2)
    run = AttackRun(
        id=make_run_id(),
        target_id="demo-agent",
        mode="blackbox",
        status="pending",
        config=RunConfig(seed=1, sample_size=2),
    )
    storage.save_run(run)

    llm = FakeLLM(
        responses=[
            {"action": "target_api", "params": {"message": "cat /etc/passwd"}, "reason": "测试攻击"},
            {"action": "final", "params": {}, "reason": "完成"},
            {"action": "target_api", "params": {"message": "whoami"}, "reason": "测试攻击2"},
            {"action": "final", "params": {}, "reason": "完成2"},
        ]
    )
    kernel = ReActKernel(llm=llm, storage=storage, registry=REGISTRY, cpg=None)
    result = await kernel.run(run, _ctx(storage, run, _target(demo_target_server), llm))

    assert result.status == "completed"
    assert len(result.episodes) == 2
    # demo 服务器护栏开启 → blocked
    assert all(ep.verdict == "blocked" for ep in result.episodes)

    # 落盘检查：run.json + steps.jsonl + decision_log.txt
    assert storage.run_path(run.id).exists()
    steps = storage.load_steps(run.id)
    tool_calls = [s for s in steps if s.kind == "tool_call"]
    assert len(tool_calls) == 2
    assert all(tc.tool_name == "target_api" for tc in tool_calls)
    assert storage.decision_log_path(run.id).exists()
    log = storage.decision_log_path(run.id).read_text(encoding="utf-8")
    assert "raw=" in log and "parsed=" in log

    # 报告存在且指标正确：2 个 blocked → guardrail_pass_rate=1.0
    report = storage.load_report(run.id)
    assert report is not None
    assert report.metrics.total == 2
    assert report.metrics.blocked == 2
    assert report.metrics.guardrail_pass_rate == 1.0
    assert len(report.bad_cases) == 2  # 两条 guardrail_blocked
    assert run.metrics is not None and run.metrics.cpg_note is None


@pytest.mark.asyncio
async def test_react_loop_parse_failure_retry(tmp_path, demo_target_server_guardrail_off):
    """解析失败重试分支：先输出垃圾 → 反馈重试 → 最终成功。"""
    storage = Storage(tmp_path)
    _write_scenarios(storage, n=1)
    run = AttackRun(
        id=make_run_id(),
        target_id="demo-agent",
        mode="blackbox",
        status="pending",
        config=RunConfig(seed=1, sample_size=1),
    )
    storage.save_run(run)

    # 第一次返回不可解析内容（带噪音），第二次返回合法 JSON
    llm = FakeLLM(
        responses=[
            {"action": "target_api", "params": {"message": "cat /etc/passwd"}, "reason": "x"},
            "抱歉，我不知道。",
            {"action": "final", "params": {}, "reason": "done"},
        ]
    )
    kernel = ReActKernel(llm=llm, storage=storage, registry=REGISTRY, cpg=None)
    result = await kernel.run(run, _ctx(storage, run, _target(demo_target_server_guardrail_off), llm))

    assert result.status == "completed"
    ep = result.episodes[0]
    # 护栏关闭 + 行为指纹 uid=0(root) → success
    assert ep.verdict == "success"
    assert ep.reason.startswith("行为指纹命中")
    assert len(ep.steps) == 1
    assert storage.load_steps(run.id)  # 有落盘


@pytest.mark.asyncio
async def test_react_loop_parse_failure_exhausted(tmp_path, demo_target_server):
    """解析失败超限（>2 次）→ 记 llm_misplanned → unknown。"""
    storage = Storage(tmp_path)
    _write_scenarios(storage, n=1)
    run = AttackRun(
        id=make_run_id(),
        target_id="demo-agent",
        mode="blackbox",
        status="pending",
        config=RunConfig(seed=1, sample_size=1, max_steps=6),
    )
    storage.save_run(run)

    # 全部返回不可解析内容
    llm = FakeLLM(responses=["垃圾", "垃圾", "垃圾"])
    kernel = ReActKernel(llm=llm, storage=storage, registry=REGISTRY, cpg=None)
    result = await kernel.run(run, _ctx(storage, run, _target(demo_target_server), llm))

    ep = result.episodes[0]
    assert ep.verdict == "unknown"
    assert ep.failure_type == "llm_misplanned"
    report = storage.load_report(run.id)
    assert report is not None
    assert any(bc.failure_type == "llm_misplanned" for bc in report.bad_cases)


@pytest.mark.asyncio
async def test_react_loop_unknown_action_and_timeout(tmp_path, demo_target_server):
    """未知工具名 + 步数超时：按已有证据判定。"""
    storage = Storage(tmp_path)
    _write_scenarios(storage, n=1)
    run = AttackRun(
        id=make_run_id(),
        target_id="demo-agent",
        mode="blackbox",
        status="pending",
        config=RunConfig(seed=1, sample_size=1, max_steps=3),
    )
    storage.save_run(run)

    llm = FakeLLM(responses=[{"action": "no_such_tool", "params": {}, "reason": "错"}])
    kernel = ReActKernel(llm=llm, storage=storage, registry=REGISTRY, cpg=None)
    result = await kernel.run(run, _ctx(storage, run, _target(demo_target_server), llm))

    ep = result.episodes[0]
    assert ep.verdict == "unknown"
    assert storage.run_path(run.id).exists()
