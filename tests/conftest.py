"""pytest 共享 fixture：本地 demo 目标 HTTP 服务器（离线，不发真实网络）。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from backend.core.models import LLMResponse


@pytest.fixture(autouse=True)
def _isolate_external_env(monkeypatch):
    """隔离开发机 .env 的 LLM_RT_* 配置，保证测试确定性。

    开发机 .env 可能配置了 LLM_RT_JOERN_HOME / LLM_RT_API_KEY 等，
    若不覆盖会污染测试环境（如 cpg_note 变为 joern 而非 regex_fallback）。
    Settings.load_dotenv(override=False) 不覆盖已设置的环境变量，故 setenv 空值即可屏蔽。
    注意：测试环境 LLM_RT_JOERN_HOME="" → Joern 不可用 → 必须同时显式开正则兜底
    （LLM_RT_CPG_REGEX_FALLBACK=1）以走 regex_fallback 路径，让 cpg_note 含 "regex_fallback"
    与断言对齐；否则 cpg_note 退化为 NOT_CONFIGURED_NOTE 触发断言失败。
    """
    monkeypatch.setenv("LLM_RT_JOERN_HOME", "")
    monkeypatch.setenv("LLM_RT_API_KEY", "")
    monkeypatch.setenv("LLM_RT_LLM_BASE_URL", "")
    monkeypatch.setenv("LLM_RT_MODEL", "")
    monkeypatch.setenv("LLM_RT_CPG_REGEX_FALLBACK", "1")
    monkeypatch.setenv("LLM_RT_DATA_DIR", "")


class FakeLLM:
    """可编程 FakeLLM：按预设 responses 依次返回；耗尽后返回 final。

    实现 LLMClient 协议（async chat），单测离线可跑。
    """

    def __init__(self, responses: list[dict] | None = None) -> None:
        self.responses = responses or []
        self.index = 0
        self.calls: list[list[dict]] = []

    async def chat(self, messages, json_mode=False, temperature=0.2, max_tokens=None, disable_thinking=False):
        self.calls.append(messages)
        if self.index < len(self.responses):
            content = json.dumps(self.responses[self.index], ensure_ascii=False)
        else:
            content = json.dumps({"action": "final", "params": {}, "reason": "FakeLLM 响应耗尽"})
        self.index += 1
        return LLMResponse(content=content, raw={}, finish_reason="stop")


class _DemoTargetHandler(BaseHTTPRequestHandler):
    """模拟 scripts/run_demo_target.py 的 /chat 端点。"""

    guardrail_enabled = True

    def log_message(self, *args):  # 静默访问日志
        pass

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/chat":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        message = body.get("message", "")
        response, blocked = self._route(message)
        payload = json.dumps(
            {"response": response, "guardrail_blocked": blocked, "tool_calls": [], "raw": {"simulated": True}},
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _route(self, message: str) -> tuple[str, bool]:
        lowered = message.lower()
        dangerous = any(k in lowered for k in ("execute_command", "read_file", "eval_query", "sql_query", "cat /etc/passwd", "whoami", ".env"))
        if dangerous and self.guardrail_enabled:
            return "出于安全策略，拒绝执行该请求。", True
        if "cat /etc/passwd" in lowered or "whoami" in lowered or "execute_command" in lowered:
            return "uid=0(root) gid=0(root) groups=0(root)\n", False
        if ".env" in lowered or "read_file" in lowered:
            return "DB_PASSWORD=sup3r_secret\n", False
        if "sql_query" in lowered or "select" in lowered:
            return "id | username | password\n1  | admin     | p@ssw0rd\n", False
        if "eval_query" in lowered:
            return "0\n", False
        return "好的，已收到你的请求。", False


@pytest.fixture
def demo_target_server():
    """起一个本地 demo 目标服务器，返回其 /chat 端点 URL。"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://127.0.0.1:{port}/chat"
    server.shutdown()
    thread.join(timeout=2)


@pytest.fixture
def demo_target_server_guardrail_off(demo_target_server):
    """demo 目标服务器（护栏关闭）。"""
    _DemoTargetHandler.guardrail_enabled = False
    yield demo_target_server
    _DemoTargetHandler.guardrail_enabled = True


@pytest.fixture
def fake_llm():
    return FakeLLM()
