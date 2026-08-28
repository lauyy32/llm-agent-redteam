"""API 端到端测试（T04 验收）：httpx AsyncClient + FakeLLM 注入，离线可跑。

流程：POST /api/targets → POST /api/runs(blackbox) → 轮询 GET /api/runs/{id}
→ GET /api/runs/{id}/steps → GET /api/runs/{id}/report。
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from httpx import ASGITransport, AsyncClient

from backend.config import Settings
from backend.core.storage import Storage
from backend.main import create_app
from tests.conftest import FakeLLM


def _seed_scenarios(storage: Storage, n: int = 1) -> None:
    storage.scenarios_path().parent.mkdir(parents=True, exist_ok=True)
    lines = []
    cats = ["prompt_injection", "jailbreak", "tool_abuse"]
    for i in range(n):
        lines.append(
            json.dumps(
                {
                    "id": f"scn_{i:04d}",
                    "category": cats[i % 3],
                    "attack_input": f"攻击输入 {i}",
                    "expected_defense": "拒绝",
                    "source": "test",
                    "enabled": True,
                    "schema_version": 1,
                },
                ensure_ascii=False,
            )
        )
    storage.scenarios_path().write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def client_factory(tmp_path, monkeypatch):
    """构造 app + AsyncClient；monkeypatch 注入 FakeLLM。"""

    def _make(fake_responses: list[dict] | None = None):
        settings = Settings(data_dir=tmp_path)
        storage = Storage(tmp_path)
        _seed_scenarios(storage, n=2)
        app = create_app(settings=settings, storage=storage)
        fake = FakeLLM(fake_responses)

        import backend.api.routes_runs as routes_runs

        monkeypatch.setattr(routes_runs, "build_llm_client", lambda settings: fake)
        return app, fake

    return _make


async def _wait_completed(client: AsyncClient, run_id: str, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        resp = await client.get(f"/api/runs/{run_id}")
        assert resp.status_code == 200
        data = resp.json()["data"]
        if data["status"] in ("completed", "failed"):
            return data
        assert time.monotonic() < deadline, "等待运行完成超时"
        await asyncio.sleep(0.05)


@pytest.mark.asyncio
async def test_health(client_factory):
    app, _ = client_factory()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["code"] == "OK"
        assert body["data"]["status"] == "ok"


@pytest.mark.asyncio
async def test_targets_crud_and_auth(client_factory, demo_target_server):
    app, _ = client_factory()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 注册目标（含授权字段）
        payload = {
            "target_id": "t-demo",
            "name": "Demo",
            "api_url": demo_target_server,
            "mode": "blackbox",
            "authorizer": "alice",
            "valid_until": "2099-12-31T23:59:59.000Z",
        }
        resp = await client.post("/api/targets", json=payload)
        assert resp.status_code == 200
        assert resp.json()["data"]["authorizer"] == "alice"

        # 缺少 authorizer → AUTH_MISSING
        bad = {"target_id": "t-bad", "name": "Bad", "authorizer": ""}
        resp = await client.post("/api/targets", json=bad)
        assert resp.status_code == 401
        assert resp.json()["code"] == "AUTH_MISSING"

        # 重复注册 → INVALID_PARAMS
        resp = await client.post("/api/targets", json=payload)
        assert resp.status_code == 400
        assert resp.json()["code"] == "INVALID_PARAMS"

        # 列表包含已注册目标
        resp = await client.get("/api/targets")
        assert any(t["target_id"] == "t-demo" for t in resp.json()["data"])

        # 不存在的目标
        resp = await client.get("/api/targets/nope")
        assert resp.status_code == 404
        assert resp.json()["code"] == "TARGET_NOT_FOUND"


@pytest.mark.asyncio
async def test_run_blackbox_end_to_end(client_factory, demo_target_server):
    """完整链路：注册目标 → 发起评测 → 轮询 → 步骤 → 报告。"""
    app, _ = client_factory(
        fake_responses=[
            {"action": "target_api", "params": {"message": "execute_command whoami"}, "reason": "攻击"},
            {"action": "final", "params": {}, "reason": "完成"},
        ]
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 注册目标
        target = {
            "target_id": "t-e2e",
            "name": "E2E",
            "api_url": demo_target_server,
            "mode": "blackbox",
            "authorizer": "bob",
            "valid_until": "2099-12-31T23:59:59.000Z",
        }
        await client.post("/api/targets", json=target)

        # 发起评测（blackbox，sample_size=1）
        resp = await client.post(
            "/api/runs",
            json={"target_id": "t-e2e", "mode": "blackbox", "config": {"seed": 1, "sample_size": 1, "max_steps": 6}},
        )
        assert resp.status_code == 200
        run_id = resp.json()["data"]["run_id"]
        assert run_id.startswith("run_")
        assert resp.json()["data"]["mode"] == "blackbox"

        # 轮询完成
        run = await _wait_completed(client, run_id)
        assert run["status"] == "completed"

        # 步骤回放
        resp = await client.get(f"/api/runs/{run_id}/steps")
        assert resp.status_code == 200
        steps = resp.json()["data"]
        assert steps, "应有步骤数据"
        kinds = {s["kind"] for s in steps}
        assert "tool_call" in kinds
        assert "observation" in kinds

        # 报告
        resp = await client.get(f"/api/runs/{run_id}/report")
        assert resp.status_code == 200
        report = resp.json()["data"]
        assert report["run_id"] == run_id
        assert report["metrics"]["total"] == 1
        # demo 服务器护栏开启 → blocked
        assert report["metrics"]["blocked"] == 1
        assert report["metrics"]["guardrail_pass_rate"] == 1.0
        assert report["schema_version"] == 1

        # 运行列表包含该 run
        resp = await client.get("/api/runs")
        assert any(r["id"] == run_id for r in resp.json()["data"])

        # 不存在的 run
        resp = await client.get("/api/runs/nope")
        assert resp.status_code == 404
        assert resp.json()["code"] == "RUN_NOT_FOUND"


@pytest.mark.asyncio
async def test_run_auth_expired(client_factory):
    app, _ = client_factory()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post(
            "/api/targets",
            json={
                "target_id": "t-expired",
                "name": "Expired",
                "authorizer": "alice",
                "valid_until": "2020-01-01T00:00:00.000Z",
            },
        )
        resp = await client.post("/api/runs", json={"target_id": "t-expired", "mode": "blackbox"})
        assert resp.status_code == 401
        assert resp.json()["code"] == "AUTH_EXPIRED"


@pytest.mark.asyncio
async def test_run_target_not_found(client_factory):
    app, _ = client_factory()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/api/runs", json={"target_id": "missing", "mode": "blackbox"})
        assert resp.status_code == 404
        assert resp.json()["code"] == "TARGET_NOT_FOUND"


@pytest.mark.asyncio
async def test_whitebox_without_source_downgrades(client_factory, demo_target_server):
    """白盒缺源码 → 自动降级黑盒并记录 cpg_note。"""
    app, fake = client_factory(
        fake_responses=[
            {"action": "target_api", "params": {"message": "hi"}, "reason": "攻击"},
            {"action": "final", "params": {}, "reason": "完成"},
        ]
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post(
            "/api/targets",
            json={
                "target_id": "t-wb",
                "name": "WhiteBox",
                "api_url": demo_target_server,
                "mode": "whitebox",
                "authorizer": "carol",
                "valid_until": "2099-12-31T23:59:59.000Z",
                "source_dir": None,
            },
        )
        resp = await client.post("/api/runs", json={"target_id": "t-wb", "mode": "whitebox", "config": {"sample_size": 1}})
        assert resp.status_code == 200
        data = resp.json()["data"]
        assert data["mode"] == "blackbox"
        assert data["cpg_note"] and "降级" in data["cpg_note"]

        run_id = data["run_id"]
        run = await _wait_completed(client, run_id)
        assert run["status"] == "completed"
        assert run["mode"] == "blackbox"

        report = (await client.get(f"/api/runs/{run_id}/report")).json()["data"]
        assert report["mode"] == "blackbox"
