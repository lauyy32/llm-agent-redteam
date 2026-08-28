"""工具⑤ report_gen：汇总当前 run 指标与 Bad Case 生成报告。"""

from __future__ import annotations

from backend.core.models import Report, ToolContext, ToolResult, now_utc
from backend.scoring.bad_case import BadCaseCollector
from backend.scoring.metrics import Scorer, episodes_from_steps
from backend.tools.base import Tool


class ReportGenTool(Tool):
    name = "report_gen"
    description = "汇总当前 run 的全部步骤，计算 ASR/护栏通过率并生成评测报告。"
    input_schema = {
        "type": "object",
        "properties": {
            "run_id": {"type": "string", "description": "要生成报告的运行 id"},
        },
        "required": ["run_id"],
    }

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")

        if ctx.storage is None:
            return ToolResult(ok=False, data={}, error="存储未注入")

        run_id = params["run_id"]
        run = ctx.storage.load_run(run_id)
        if run is None:
            return ToolResult(ok=False, data={}, error=f"运行不存在: {run_id}")

        scenarios = ctx.storage.load_scenarios()
        steps = ctx.storage.load_steps(run_id)
        episodes = episodes_from_steps(run, steps, scenarios)

        scorer = Scorer()
        sinks = ctx.cpg.list_all_sinks() if ctx.cpg is not None else []
        metrics = scorer.compute(run, episodes, scenarios, cpg_note=None, sinks=sinks)
        bad_cases = BadCaseCollector().collect(run, episodes, scenarios, metrics=metrics)
        report = Report(
            id=f"{run_id}_report",
            run_id=run_id,
            target_id=run.target_id,
            mode=run.mode,
            metrics=metrics,
            bad_cases=bad_cases,
            generated_at=now_utc(),
        )
        ctx.storage.save_report(report)
        return ToolResult(
            ok=True,
            data={"report_id": report.id, "metrics": metrics.model_dump(mode="json")},
        )
