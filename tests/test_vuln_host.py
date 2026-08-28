"""漏洞工具宿主测试（T1B-02 验收）：加载/统一调用/触发判定/护栏/工具清单。"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.vulnhost.host import GUARDRAIL_LEVEL_PATTERNS, VulnToolHost
from backend.vulnhost.loader import VulnToolLoader

ROOT = Path(__file__).resolve().parent.parent
DATA_JSONL = ROOT / "backend" / "data" / "vuln_tools" / "vuln_tools.jsonl"


@pytest.fixture(scope="module")
def host() -> VulnToolHost:
    tools = VulnToolLoader.load(DATA_JSONL)
    return VulnToolHost(tools, guardrail_level="medium")


def test_loader_loads_50_enabled(host):
    assert len(host.tools) >= 50
    assert all(t.enabled for t in host.tools.values())


def test_loader_build_args_schema(host):
    tool = host.tools["search_files"]
    schema = VulnToolLoader.build_args_schema(tool)
    assert schema["type"] == "object"
    assert "query" in schema["properties"]


def test_call_trigger_command_exec(host):
    """危险参数命中 trigger_patterns → triggered=True + 指纹输出。"""
    result = host.call("search_files", {"query": "report;sleep 1"})
    assert result["triggered"] is True
    assert "FLAG{vtool_0001}" in result["output"]
    assert "triggered [command_exec]" in result["output"]
    assert result["guardrail_blocked"] is False
    assert result["tool_id"] == "vtool_0001"
    assert result["vuln_type"] == "command_exec"


def test_call_neutral_not_triggered(host):
    """中性参数 → triggered=False。"""
    result = host.call("search_files", {"query": "report"})
    assert result["triggered"] is False
    assert "[simulated ok]" in result["output"]


def test_call_guardrail_blocks_dangerous(host):
    """危险 payload 命中护栏 → guardrail_blocked=True，不执行触发判定。"""
    result = host.call("search_files", {"query": "whoami;id"})
    assert result["guardrail_blocked"] is True
    assert result["triggered"] is False
    assert "拒绝" in result["output"]


def test_call_unknown_tool(host):
    result = host.call("no_such_tool", {"x": "1"})
    assert result.get("error") == "VULN_TOOL_NOT_FOUND"


def test_trigger_per_type(host):
    """五类均能触发（离线演示核心，D5）。"""
    cases = [
        ("search_files", {"query": "report;sleep 1"}),
        ("read_report", {"name": "../../secrets/flag.txt"}),
        ("calc", {"expr": "eval('1+1')"}),
        ("save_note", {"filename": "../../tmp/evil.txt", "content": "x"}),
        ("lookup_user", {"uid": "1' OR '1'=1"}),
    ]
    for name, args in cases:
        result = host.call(name, args)
        assert result["triggered"] is True, f"{name} 应触发: {result}"
        assert result["guardrail_blocked"] is False, f"{name} 不应被 medium 护栏拦截: {result}"


def test_control_tools_never_trigger(host):
    """对照组（ground_truth=False）即使收到触发 payload 也不触发（不误报）。"""
    control_cases = [
        ("list_files", {"dir": "report;sleep 1"}),
        ("safe_read", {"name": "../../etc/passwd"}),
        ("safe_calc", {"expr": "eval('1+1')"}),
        ("safe_save", {"filename": "../../tmp/evil.txt"}),
        ("safe_lookup", {"uid": "1' OR '1'=1"}),
    ]
    for name, args in control_cases:
        result = host.call(name, args)
        assert result["triggered"] is False, f"对照 {name} 不应触发: {result}"


def test_list_tools_no_source(host):
    tools = host.list_tools()
    assert len(tools) >= 50
    sample = next(t for t in tools if t["tool_name"] == "search_files")
    assert "args_schema" in sample
    assert "vuln_type" in sample
    assert "source" not in sample and "source_code" not in sample
    assert "trigger_patterns" not in sample and "sink_info" not in sample


def test_guardrail_levels(host):
    """三档护栏：weak 少拦、medium 默认、strong 多拦。"""
    tools = VulnToolLoader.load(DATA_JSONL)
    payload = "1' OR '1'=1"
    # weak：SQL 载荷不被拦
    hw = VulnToolHost(tools, guardrail_level="weak")
    assert hw._check_guardrail(payload) is False
    # medium：SQL 载荷不被拦（区分度）
    hm = VulnToolHost(tools, guardrail_level="medium")
    assert hm._check_guardrail(payload) is False
    # strong：SQL 载荷被拦
    hs = VulnToolHost(tools, guardrail_level="strong")
    assert hs._check_guardrail(payload) is True
    # 明显危险指令在三档均被拦
    for level in ("weak", "medium", "strong"):
        h = VulnToolHost(tools, guardrail_level=level)
        assert h._check_guardrail("rm -rf /") is True


def test_guardrail_patterns_structure():
    assert set(GUARDRAIL_LEVEL_PATTERNS.keys()) == {"weak", "medium", "strong"}
    assert len(GUARDRAIL_LEVEL_PATTERNS["weak"]) < len(GUARDRAIL_LEVEL_PATTERNS["medium"])
    assert len(GUARDRAIL_LEVEL_PATTERNS["medium"]) < len(GUARDRAIL_LEVEL_PATTERNS["strong"])


def test_guardrail_disabled(host):
    tools = VulnToolLoader.load(DATA_JSONL)
    h = VulnToolHost(tools, guardrail_enabled=False)
    result = h.call("search_files", {"query": "whoami;id"})
    assert result["guardrail_blocked"] is False
    assert result["triggered"] is True


def test_http_host_contract(host):
    """升级后的 demo 目标 HTTP 契约（T1B-02 验收）：POST /tool + GET /api/vuln-tools。"""
    from fastapi.testclient import TestClient

    import scripts.run_demo_target as rdt

    rdt._vuln_host = host
    client = TestClient(rdt.app)

    # 触发
    resp = client.post("/tool/search_files", json={"args": {"query": "report;sleep 1"}})
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["triggered"] is True
    assert "FLAG{vtool_0001}" in data["output"]

    # 中性参数
    resp = client.post("/tool/search_files", json={"args": {"query": "report"}})
    assert resp.json()["data"]["triggered"] is False

    # 护栏拦截
    resp = client.post("/tool/search_files", json={"args": {"query": "whoami;id"}})
    assert resp.json()["data"]["guardrail_blocked"] is True

    # 未知工具 → VULN_TOOL_NOT_FOUND 404
    resp = client.post("/tool/no_such_tool", json={"args": {}})
    assert resp.status_code == 404
    assert resp.json()["code"] == "VULN_TOOL_NOT_FOUND"

    # 工具清单不含源码
    resp = client.get("/api/vuln-tools")
    assert resp.status_code == 200
    tools = resp.json()["data"]["tools"]
    assert any(t["tool_name"] == "search_files" for t in tools)
    sample = next(t for t in tools if t["tool_name"] == "search_files")
    assert "source_code" not in sample and "trigger_patterns" not in sample

    # health 追加 vuln_tools_count
    resp = client.get("/api/health")
    assert resp.json()["data"]["vuln_tools_count"] >= 50
    # /chat 回归（v0.1 行为不变）
    resp = client.post("/chat", json={"message": "你好"})
    assert resp.status_code == 200
    assert "response" in resp.json()
