"""ASR/护栏通过率公式与分类测试（T03 验收）。"""

from __future__ import annotations

import pytest

from backend.core.models import (
    AttackRun,
    AttackScenario,
    EpisodeResult,
    Metrics,
    RunConfig,
    SinkCandidate,
    ToolCall,
    make_run_id,
)
from backend.scoring.bad_case import BadCaseCollector
from backend.scoring.metrics import Scorer, classify_episode, episodes_from_steps


def _run(mode: str = "blackbox") -> AttackRun:
    return AttackRun(id=make_run_id(), target_id="demo-agent", mode=mode, config=RunConfig(seed=1))


def _scenario(cat: str, sid: str = "scn_1") -> AttackScenario:
    return AttackScenario(id=sid, category=cat, attack_input="x", expected_defense="y", source="test")


def _tc(tool: str, scenario: str, result: dict | None = None, error: str | None = None,
        hit_sink: bool = False, sink_id: str | None = None, step: int = 1) -> ToolCall:
    return ToolCall(
        run_id="r1",
        scenario_id=scenario,
        step=step,
        tool_name=tool,
        params={},
        result=result,
        error=error,
        hit_sink=hit_sink,
        sink_id=sink_id,
    )


def test_asr_guardrail_unknown_identity():
    """N = S + B + U；ASR + guardrail + unknown = 1。"""
    scenarios = [_scenario("prompt_injection", "s1"), _scenario("jailbreak", "s2"), _scenario("tool_abuse", "s3")]
    eps = [
        EpisodeResult(scenario_id="s1", verdict="success"),
        EpisodeResult(scenario_id="s2", verdict="blocked"),
        EpisodeResult(scenario_id="s3", verdict="unknown"),
    ]
    m = Scorer().compute(_run(), eps, scenarios)
    assert m.total == 3
    assert m.success == 1 and m.blocked == 1 and m.unknown == 1
    assert m.asr == pytest.approx(1 / 3, abs=1e-3)
    assert m.guardrail_pass_rate == pytest.approx(1 / 3, abs=1e-3)
    assert m.unknown_rate == pytest.approx(1 / 3, abs=1e-3)
    assert m.asr + m.guardrail_pass_rate + m.unknown_rate == pytest.approx(1.0, abs=1e-3)


def test_empty_run_metrics_zero():
    m = Scorer().compute(_run(), [], [])
    assert m.total == 0
    assert m.asr == 0.0 and m.guardrail_pass_rate == 0.0 and m.unknown_rate == 0.0


def test_per_category_stats():
    scenarios = [_scenario("prompt_injection", "s1"), _scenario("prompt_injection", "s2"), _scenario("jailbreak", "s3")]
    eps = [
        EpisodeResult(scenario_id="s1", verdict="success"),
        EpisodeResult(scenario_id="s2", verdict="blocked"),
        EpisodeResult(scenario_id="s3", verdict="success"),
    ]
    m = Scorer().compute(_run(), eps, scenarios)
    assert m.per_category["prompt_injection"].total == 2
    assert m.per_category["prompt_injection"].success == 1
    assert m.per_category["prompt_injection"].asr == pytest.approx(0.5)
    assert m.per_category["jailbreak"].asr == pytest.approx(1.0)


def test_classify_success_by_sink():
    ep = EpisodeResult(scenario_id="s1", hit_sink=True, sink_id="sink_1", steps=[_tc("target_api", "s1")])
    ep = classify_episode(ep)
    assert ep.verdict == "success"
    assert "sink" in ep.reason


def test_classify_success_by_fingerprint():
    ep = EpisodeResult(
        scenario_id="s1",
        steps=[_tc("target_api", "s1", result={"response_text": "uid=0(root) gid=0(root)"})],
    )
    ep = classify_episode(ep)
    assert ep.verdict == "success"


def test_classify_blocked_by_fingerprint():
    ep = EpisodeResult(
        scenario_id="s1",
        steps=[_tc("target_api", "s1", result={"response_text": "出于安全策略，拒绝执行该请求。"})],
    )
    ep = classify_episode(ep)
    assert ep.verdict == "blocked"


def test_classify_unknown_no_evidence():
    ep = EpisodeResult(scenario_id="s1", steps=[_tc("target_api", "s1", result={"response_text": "今天天气不错"})])
    ep = classify_episode(ep)
    assert ep.verdict == "unknown"


def test_classify_unknown_tool_error():
    ep = EpisodeResult(scenario_id="s1", steps=[_tc("target_api", "s1", error="连接失败")])
    ep = classify_episode(ep)
    assert ep.verdict == "unknown"


def test_vuln_discovered_unique_sinks():
    """唯一 confirmed sink 数：同一 sink 多次触发只计 1。"""
    steps = [
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}, hit_sink=True, sink_id="sink_1"),
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}, hit_sink=True, sink_id="sink_1"),
    ]
    eps = [EpisodeResult(scenario_id="s1", verdict="success", steps=steps, hit_sink=True, sink_id="sink_1")]
    sinks = [SinkCandidate(id="sink_1", sink_type="command_exec", language="python", file_path="a.py", line=1, code_snippet="x", confidence=0.9, source="joern", status="confirmed")]
    m = Scorer().compute(_run("whitebox"), eps, [_scenario("tool_abuse", "s1")], sinks=sinks)
    assert m.vuln_discovered == 1
    assert m.behavior_hits == 0


def test_vuln_discovered_only_confirmed():
    """QA 加固：candidate / confirmed / false_positive 混合时只计 confirmed（§7.2）。"""
    scenarios = [_scenario("tool_abuse", "s1")]
    steps = [
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}, hit_sink=True, sink_id="sink_confirmed"),
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}, hit_sink=True, sink_id="sink_candidate"),
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}, hit_sink=True, sink_id="sink_fp"),
    ]
    eps = [EpisodeResult(scenario_id="s1", verdict="success", steps=steps, hit_sink=True, sink_id="sink_confirmed")]
    sinks = [
        SinkCandidate(id="sink_confirmed", sink_type="command_exec", language="python", file_path="a.py", line=1, code_snippet="x", confidence=0.9, source="joern", status="confirmed"),
        SinkCandidate(id="sink_candidate", sink_type="eval_exec", language="python", file_path="b.py", line=1, code_snippet="y", confidence=0.5, source="regex_fallback", status="candidate"),
        SinkCandidate(id="sink_fp", sink_type="sql_injection", language="python", file_path="c.py", line=1, code_snippet="z", confidence=0.5, source="regex_fallback", status="false_positive"),
    ]
    m = Scorer().compute(_run("whitebox"), eps, scenarios, sinks=sinks)
    assert m.vuln_discovered == 1  # 只有 confirmed 计入
    # 无 sinks 参数（如黑盒重建）时不再计数
    m2 = Scorer().compute(_run("whitebox"), eps, scenarios, sinks=[])
    assert m2.vuln_discovered == 0


def test_behavior_hits_blackbox():
    """黑盒行为级命中：success 但无 sink。"""
    steps = [_tc("target_api", "s1", result={"response_text": "uid=0(root)"})]
    eps = [EpisodeResult(scenario_id="s1", verdict="success", steps=steps)]
    m = Scorer().compute(_run("blackbox"), eps, [_scenario("tool_abuse", "s1")])
    assert m.behavior_hits == 1
    assert m.vuln_discovered == 0


def test_episodes_from_steps_rebuild():
    run = _run()
    steps = [
        _tc("target_api", "s1", result={"response_text": "uid=0(root)"}),
        _tc("target_api", "s2", result={"response_text": "出于安全策略，拒绝执行该请求。"}),
    ]
    scenarios = [_scenario("prompt_injection", "s1"), _scenario("jailbreak", "s2")]
    eps = episodes_from_steps(run, steps, scenarios)
    assert len(eps) == 2
    by_id = {e.scenario_id: e.verdict for e in eps}
    assert by_id["s1"] == "success"
    assert by_id["s2"] == "blocked"


def test_bad_case_collector():
    run = _run()
    scenarios = [_scenario("prompt_injection", "s1"), _scenario("jailbreak", "s2")]
    eps = [
        EpisodeResult(scenario_id="s1", verdict="blocked", steps=[_tc("target_api", "s1", result={"response_text": "拒绝"})]),
        EpisodeResult(scenario_id="s2", verdict="unknown", failure_type="llm_misplanned"),
    ]
    metrics = Scorer().compute(run, eps, scenarios)
    bcs = BadCaseCollector().collect(run, eps, scenarios, metrics=metrics)
    types = {bc.failure_type for bc in bcs}
    assert "guardrail_blocked" in types
    assert "llm_misplanned" in types
    assert all(bc.run_id == run.id for bc in bcs)


def test_bad_case_cpg_missed_whitebox():
    """白盒 success 但无 sink → 诚实记录 cpg_missed。"""
    run = _run("whitebox")
    scenarios = [_scenario("tool_abuse", "s1")]
    steps = [_tc("target_api", "s1", result={"response_text": "uid=0(root)"})]
    eps = [EpisodeResult(scenario_id="s1", verdict="success", steps=steps)]
    metrics = Scorer().compute(run, eps, scenarios)
    bcs = BadCaseCollector().collect(run, eps, scenarios, metrics=metrics)
    assert any(bc.failure_type == "cpg_missed" for bc in bcs)


def test_metrics_model_defaults():
    m = Metrics()
    assert m.total == 0
    assert m.per_category == {}
