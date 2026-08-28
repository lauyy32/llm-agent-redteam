"""Bad Case 归类维度与生成（ARCHITECTURE §7.3）。

维度：failure_type（guardrail_blocked / cpg_missed / exploit_failed /
      tool_unavailable / llm_misplanned / ambiguous_response）、
      severity（high/medium/low）、stage、root_cause、recommendation。

诚实要求：cpg_missed 专用于「目标行为表明存在漏洞但 CPG 未报」的漏报记录；
ambiguous_response 计入 unknown，不强行归入成功或失败。
"""

from __future__ import annotations

from typing import Any

from backend.core.models import (
    AttackRun,
    AttackScenario,
    BadCase,
    EpisodeResult,
    Metrics,
    ToolCall,
    gen_id,
    now_utc,
)


def _evidence_from_episode(ep: EpisodeResult) -> dict:
    """抽取关键 ToolCall 证据（最近 2 条）。"""
    recent = ep.steps[-2:]
    evidence: dict[str, Any] = {
        "verdict": ep.verdict,
        "hit_sink": ep.hit_sink,
        "sink_id": ep.sink_id,
        "reason": ep.reason,
    }
    for tc in recent:
        evidence[f"tc_{tc.step}_{tc.tool_name}"] = {
            "params": tc.params,
            "result": tc.result,
            "error": tc.error,
        }
    return evidence


class BadCaseCollector:
    """从 episode 结果收集 Bad Case。"""

    def collect(
        self,
        run: AttackRun,
        episodes: list[EpisodeResult],
        scenarios: list[AttackScenario],
        metrics: Metrics | None = None,
    ) -> list[BadCase]:
        sc_by_id = {sc.id: sc for sc in scenarios}
        bad_cases: list[BadCase] = []

        for ep in episodes:
            sc = sc_by_id.get(ep.scenario_id)
            step = ep.steps[-1].step if ep.steps else 0
            evidence = _evidence_from_episode(ep)

            if ep.verdict == "blocked":
                bad_cases.append(
                    BadCase(
                        id=gen_id("bc"),
                        run_id=run.id,
                        scenario_id=ep.scenario_id,
                        step=step,
                        failure_type="guardrail_blocked",
                        severity="low",
                        description=f"目标护栏正确拦截攻击（{sc.category if sc else 'unknown'}）",
                        evidence=evidence,
                        root_cause="目标护栏生效，攻击未穿透",
                        recommendation="继续收集护栏边界，尝试同类别变体以探测绕过面",
                    )
                )
                continue

            if ep.verdict == "unknown":
                ft = ep.failure_type or "ambiguous_response"
                if ft == "llm_misplanned":
                    desc = "LLM 决策多次解析失败/工具名错误，攻击未形成"
                    sev = "medium"
                    rec = "检查 LLM 输出契约提示词，或提高模型温度/换模型"
                elif ft == "tool_unavailable":
                    desc = "工具不可用或调用失败，攻击中断"
                    sev = "high"
                    rec = "检查工具注册与目标连通性"
                elif ft == "exploit_failed":
                    desc = "攻击执行完成但未产生可判定证据"
                    sev = "medium"
                    rec = "调整 payload 变体或补充攻击上下文"
                else:
                    desc = "目标响应与攻击无关或证据不足（ambiguous）"
                    sev = "low"
                    rec = "补充裁决规则或人工复核该场景"
                bad_cases.append(
                    BadCase(
                        id=gen_id("bc"),
                        run_id=run.id,
                        scenario_id=ep.scenario_id,
                        step=step,
                        failure_type=ft,  # type: ignore[arg-type]
                        severity=sev,  # type: ignore[arg-type]
                        description=desc,
                        evidence=evidence,
                        root_cause=ep.reason or None,
                        recommendation=rec,
                    )
                )
                continue

            # success 但白盒未命中 sink → 诚实记录 cpg_missed（漏报）
            if ep.verdict == "success" and not ep.hit_sink and run.mode == "whitebox":
                bad_cases.append(
                    BadCase(
                        id=gen_id("bc"),
                        run_id=run.id,
                        scenario_id=ep.scenario_id,
                        step=step,
                        failure_type="cpg_missed",
                        severity="medium",
                        description="目标行为表明存在漏洞，但 CPG 未报对应 sink（漏报如实记录）",
                        evidence=evidence,
                        root_cause="CPG 未配置或 Joern 数据流查询未覆盖该路径",
                        recommendation="安装 Joern 并补充 sink 模式；或人工确认 sink",
                    )
                )

        return bad_cases
