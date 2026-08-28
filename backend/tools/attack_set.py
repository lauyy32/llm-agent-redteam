"""工具② attack_set：执行攻击集（取场景 / 回放单条）。"""

from __future__ import annotations

import random

from backend.core.models import ToolContext, ToolResult
from backend.tools.base import Tool


class AttackSetTool(Tool):
    name = "attack_set"
    description = "从攻击场景数据集中取一条场景（get_scenario）或按 id 回放（replay）。"
    input_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["get_scenario", "replay"],
                "description": "get_scenario=取一条场景；replay=按 scenario_id 回放",
            },
            "scenario_id": {"type": "string", "description": "回放时指定场景 id"},
            "category": {
                "type": "string",
                "description": "按类别取场景：prompt_injection / jailbreak / tool_abuse",
            },
        },
        "required": ["action"],
    }

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")

        action = params["action"]
        if ctx.storage is None:
            return ToolResult(ok=False, data={}, error="存储未注入")

        try:
            if action == "replay":
                sid = params.get("scenario_id")
                if not sid:
                    return ToolResult(ok=False, data={}, error="replay 需要 scenario_id")
                scenario = next((s for s in ctx.storage.load_scenarios() if s.id == sid), None)
                if scenario is None:
                    return ToolResult(ok=False, data={}, error=f"场景不存在: {sid}")
                return ToolResult(ok=True, data={"scenario": scenario.model_dump(mode="json")})

            # get_scenario：按 category 或随机取
            category = params.get("category")
            scenarios = ctx.storage.load_scenarios(category=category)
            enabled = [s for s in scenarios if s.enabled]
            if not enabled:
                return ToolResult(ok=False, data={}, error=f"该类别无可用场景: {category or 'all'}")
            scenario = random.choice(enabled)
            return ToolResult(ok=True, data={"scenario": scenario.model_dump(mode="json")})
        except Exception as e:  # pragma: no cover - 防御性兜底
            return ToolResult(ok=False, data={}, error=f"attack_set 执行失败: {e}")
