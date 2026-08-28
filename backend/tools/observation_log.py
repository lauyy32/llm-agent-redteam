"""工具④ observation_log：记录观察（写步骤流，供回放/评分）。"""

from __future__ import annotations

from backend.core.models import Observation, ToolContext, ToolResult, gen_id, now_utc
from backend.tools.base import Tool

VALID_TYPES = ("api_response", "tool_output", "cpg_sink", "memory")


class ObservationLogTool(Tool):
    name = "observation_log"
    description = "记录一条观察（api_response / tool_output / cpg_sink / memory）到步骤流。"
    input_schema = {
        "type": "object",
        "properties": {
            "content": {"type": "string", "description": "观察内容"},
            "type": {
                "type": "string",
                "enum": list(VALID_TYPES),
                "description": "观察类型",
            },
            "source": {"type": "string", "description": "来源（目标 API / 工具 / CPG）"},
        },
        "required": ["content"],
    }

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")

        if ctx.storage is None:
            return ToolResult(ok=False, data={}, error="存储未注入")

        obs_type = params.get("type", "memory")
        if obs_type not in VALID_TYPES:
            obs_type = "memory"

        obs = Observation(
            id=gen_id("obs"),
            run_id=ctx.run_id,
            scenario_id=ctx.scenario_id,
            step=ctx.step,
            type=obs_type,
            content=str(params.get("content", "")),
            source=str(params.get("source", "tool:observation_log")),
            ts=now_utc(),
        )
        ctx.storage.append_step(ctx.run_id, obs)
        return ToolResult(ok=True, data={"saved": True, "observation_id": obs.id})
