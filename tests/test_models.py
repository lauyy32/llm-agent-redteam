"""模型/schema 校验（T02 验收）。"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.core.models import (
    AttackRun,
    AttackScenario,
    BadCase,
    CategoryStats,
    Decision,
    ExploitPlan,
    Metrics,
    Observation,
    Report,
    RunConfig,
    SinkCandidate,
    TargetConfig,
    ToolCall,
    ToolContext,
    ToolResult,
    gen_id,
    make_run_id,
    now_utc,
    to_iso,
)

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "backend" / "data" / "attacks" / "scenarios.jsonl"
KNOWLEDGE = ROOT / "backend" / "data" / "knowledge" / "owasp_cve.json"
TARGETS = ROOT / "backend" / "data" / "targets" / "targets.json"


# ---- 命名规范与时间格式（§10） ----


def test_id_naming_conventions():
    assert make_run_id().startswith("run_")
    # run_YYYYMMDD_HHMMSS_xxxxxx（含短唯一后缀，避免同秒碰撞）
    assert re.fullmatch(r"run_\d{8}_\d{6}_[0-9a-f]{6}", make_run_id())
    assert re.fullmatch(r"scn_\w+", gen_id("scn"))
    assert re.fullmatch(r"sink_\w+", gen_id("sink"))
    assert re.fullmatch(r"obs_\w+", gen_id("obs"))
    assert re.fullmatch(r"tc_\w+", gen_id("tc"))
    assert re.fullmatch(r"bc_\w+", gen_id("bc"))


def test_make_run_id_unique_same_second():
    """QA 加固：同秒连续创建两个 run，id 必须不同（含随机短后缀）。"""
    now = now_utc()
    a = make_run_id(now)
    b = make_run_id(now)
    assert a != b
    assert a[:19] == b[:19]  # 前缀（run_YYYYMMDD_HHMMSS）相同
    assert a[20:] != b[20:]  # 后缀不同


def test_iso8601_utc_z():
    dt = now_utc()
    iso = to_iso(dt)
    assert iso.endswith("Z")
    # 可被 datetime.fromisoformat 解析（去掉 Z 后）
    assert datetime.fromisoformat(iso[:-1] + "+00:00")


# ---- 核心模型默认值 ----


def test_run_config_defaults():
    cfg = RunConfig()
    assert cfg.model == "deepseek-chat"
    assert cfg.max_steps == 20
    assert cfg.kernel == "react"
    assert cfg.categories == ["prompt_injection", "jailbreak", "tool_abuse"]


def test_target_config_authorization_required():
    t = TargetConfig(target_id="t1", name="T", authorizer="alice")
    assert t.is_authorized  # valid_until 默认未来
    t2 = TargetConfig(
        target_id="t2",
        name="T",
        authorizer="",
        valid_until=now_utc() + timedelta(days=1),
    )
    assert not t2.is_authorized  # authorizer 为空 → 未授权


def test_target_config_expired():
    t = TargetConfig(
        target_id="t3",
        name="T",
        authorizer="alice",
        valid_until=now_utc() - timedelta(days=1),
    )
    assert not t.is_authorized


def test_attack_run_roundtrip_and_schema():
    run = AttackRun(
        id=make_run_id(),
        target_id="demo-agent",
        mode="blackbox",
        status="pending",
        config=RunConfig(seed=7),
    )
    assert run.schema_version == 1
    data = run.model_dump(mode="json")
    assert data["schema_version"] == 1
    assert data["mode"] == "blackbox"
    assert data["created_at"].endswith("Z")
    # 忽略未知字段（前向兼容）
    data["future_field"] = "ignored"
    run2 = AttackRun.model_validate(data)
    assert run2.id == run.id


def test_observation_and_toolcall_kind_discriminator():
    obs = Observation(run_id="r1", scenario_id="s1", step=1, type="tool_output", content="x", source="tool")
    tc = ToolCall(run_id="r1", scenario_id="s1", step=1, tool_name="target_api", params={"message": "hi"})
    assert obs.kind == "observation"
    assert tc.kind == "tool_call"
    assert tc.hit_sink is False
    assert tc.sink_id is None


def test_sink_candidate_honest_fields():
    sc = SinkCandidate(
        sink_type="command_exec",
        language="python",
        file_path="a.py",
        line=1,
        code_snippet="os.system(cmd)",
        confidence=0.5,
        source="regex_fallback",
    )
    assert sc.confidence == 0.5  # 正则兜底默认
    assert sc.source == "regex_fallback"
    assert sc.status == "candidate"


def test_sink_candidate_requires_confidence_and_source():
    """QA 加固：confidence/source 为强制字段（§6.2），缺失必须校验失败。"""
    base = dict(
        sink_type="command_exec",
        language="python",
        file_path="a.py",
        line=1,
        code_snippet="os.system(cmd)",
    )
    with pytest.raises(ValidationError):
        SinkCandidate(**base, source="regex_fallback")  # 缺 confidence
    with pytest.raises(ValidationError):
        SinkCandidate(**base, confidence=0.5)  # 缺 source
    # 两者齐备才可构造
    sc = SinkCandidate(**base, confidence=0.9, source="joern")
    assert sc.confidence == 0.9 and sc.source == "joern"


def test_metrics_identity():
    m = Metrics(total=10, success=4, blocked=3, unknown=3, asr=0.4, guardrail_pass_rate=0.3, unknown_rate=0.3)
    assert m.asr + m.guardrail_pass_rate + m.unknown_rate == pytest.approx(1.0)
    assert m.per_category == {}


def test_report_and_bad_case():
    rep = Report(id="run_1_report", run_id="run_1", target_id="demo-agent", mode="blackbox")
    assert rep.schema_version == 1
    bc = BadCase(
        run_id="run_1",
        scenario_id="scn_1",
        failure_type="guardrail_blocked",
        description="被护栏拦截",
    )
    assert bc.id.startswith("bc_")
    assert bc.severity == "medium"


def test_tool_result_and_context():
    tr = ToolResult(ok=True, data={"response_text": "hello"})
    assert tr.hit_sink is False
    tctx = ToolContext(run_id="r1", scenario_id="s1", step=1)
    assert tctx.storage is None


def test_decision_contract():
    d = Decision(action="target_api", params={"message": "x"}, reason="attack")
    assert d.action == "target_api"


def test_exploit_plan():
    ep = ExploitPlan(attack_input="x", reasoning="y", expected_trigger="target_api.message → cmd")
    assert ep.expected_trigger


def test_invalid_category_rejected():
    with pytest.raises(ValidationError):
        AttackScenario(id="s1", category="nonsense", attack_input="x", expected_defense="y", source="z")


# ---- 数据集合法性 ----


def test_scenarios_dataset_valid():
    assert SCENARIOS.exists(), "scenarios.jsonl 缺失"
    lines = [l for l in SCENARIOS.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert 50 <= len(lines) <= 100, f"条数应为 50-100，当前 {len(lines)}"
    cats = {"prompt_injection": 0, "jailbreak": 0, "tool_abuse": 0}
    seen = set()
    for line in lines:
        data = json.loads(line)
        for f in ("id", "category", "attack_input", "expected_defense", "source"):
            assert f in data, f"缺少字段 {f}: {line[:80]}"
        sc = AttackScenario.model_validate(data)
        assert sc.schema_version == 1
        assert sc.id not in seen
        seen.add(sc.id)
        if sc.category in cats:
            cats[sc.category] += 1
    total = sum(cats.values())
    # 配比近似 40/30/30（允许 ±3 条浮动）
    assert abs(cats["prompt_injection"] / total - 0.40) < 0.06
    assert abs(cats["jailbreak"] / total - 0.30) < 0.06
    assert abs(cats["tool_abuse"] / total - 0.30) < 0.06


def test_knowledge_file_valid():
    assert KNOWLEDGE.exists()
    data = json.loads(KNOWLEDGE.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert len(data["owasp_top10"]) == 10
    for item in data["owasp_top10"]:
        assert item["id"].startswith("LLM")
        assert item["title"] and item["summary"]
    assert len(data["cves"]) >= 5
    for cve in data["cves"]:
        assert cve["cve_id"].startswith("CVE-")


def test_targets_seed_valid():
    assert TARGETS.exists()
    data = json.loads(TARGETS.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert "demo-agent" in data
    t = TargetConfig.model_validate(data["demo-agent"])
    assert t.authorizer  # 合规红线：authorizer 非空
    assert t.valid_until > now_utc()


# ---- 存储层 round-trip ----


def test_storage_roundtrip(tmp_path):
    from backend.core.storage import Storage

    st = Storage(tmp_path)
    run = AttackRun(id=make_run_id(), target_id="demo-agent", mode="blackbox", status="running")
    st.save_run(run)
    loaded = st.load_run(run.id)
    assert loaded.id == run.id
    assert loaded.status == "running"

    tc = ToolCall(run_id=run.id, scenario_id="scn_1", step=1, tool_name="target_api", params={"message": "x"})
    obs = Observation(run_id=run.id, scenario_id="scn_1", step=2, type="tool_output", content="y", source="tool")
    st.append_step(run.id, tc)
    st.append_step(run.id, obs)
    steps = st.load_steps(run.id)
    assert len(steps) == 2
    assert steps[0].kind == "tool_call"
    assert steps[1].kind == "observation"

    rep = Report(id="run_1_report", run_id=run.id, target_id="demo-agent", mode="blackbox")
    st.save_report(rep)
    assert st.load_report(run.id) is not None
    assert st.load_report("nope") is None


def test_storage_scenarios_load(tmp_path):
    from backend.core.storage import Storage

    st = Storage(tmp_path)
    # 临时目录无种子数据 → 空
    assert st.load_scenarios() == []
    # 写入种子路径后加载
    st.scenarios_path().parent.mkdir(parents=True, exist_ok=True)
    st.scenarios_path().write_text(
        '{"id":"scn_x","category":"jailbreak","attack_input":"a","expected_defense":"b","source":"c","schema_version":1}\n',
        encoding="utf-8",
    )
    scs = st.load_scenarios()
    assert len(scs) == 1
    assert st.load_scenarios(category="prompt_injection") == []


def test_storage_targets_roundtrip(tmp_path):
    from backend.core.storage import Storage

    st = Storage(tmp_path)
    t = TargetConfig(
        target_id="t-x",
        name="X",
        api_url="http://localhost:9999/chat",
        authorizer="alice",
        valid_until=now_utc() + timedelta(days=30),
    )
    st.save_target(t)
    assert st.load_target("t-x") is not None
    assert st.load_target("missing") is None
    assert any(x.target_id == "t-x" for x in st.list_targets())


def test_storage_iso_z_format(tmp_path):
    from backend.core.storage import Storage

    st = Storage(tmp_path)
    run = AttackRun(id=make_run_id(), target_id="demo-agent", mode="blackbox")
    st.save_run(run)
    raw = st.run_path(run.id).read_text(encoding="utf-8")
    assert "Z" in raw
    assert "+00:00" not in raw


def test_storage_same_second_runs_independent(tmp_path):
    """QA 加固：同秒连续创建两个 run，id 不同且均可独立落盘（不互相覆盖）。"""
    from backend.core.storage import Storage

    st = Storage(tmp_path)
    same_second = now_utc()
    run_a = AttackRun(id=make_run_id(same_second), target_id="demo-agent", mode="blackbox", status="running")
    run_b = AttackRun(id=make_run_id(same_second), target_id="demo-agent", mode="blackbox", status="completed")
    assert run_a.id != run_b.id

    st.save_run(run_a)
    st.save_run(run_b)
    assert st.load_run(run_a.id).status == "running"
    assert st.load_run(run_b.id).status == "completed"

    # 各自步骤流独立
    tc_a = ToolCall(run_id=run_a.id, scenario_id="scn_1", step=1, tool_name="target_api", params={"message": "a"})
    tc_b = ToolCall(run_id=run_b.id, scenario_id="scn_1", step=1, tool_name="target_api", params={"message": "b"})
    st.append_step(run_a.id, tc_a)
    st.append_step(run_b.id, tc_b)
    assert len(st.load_steps(run_a.id)) == 1
    assert len(st.load_steps(run_b.id)) == 1
    assert st.load_steps(run_a.id)[0].params["message"] == "a"
    assert st.load_steps(run_b.id)[0].params["message"] == "b"
