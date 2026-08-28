"""JSON/JSONL 存储层：原子写、schema_version、加载/追加（ARCHITECTURE §3.2）。

目录结构（backend/data/）：
  attacks/scenarios.jsonl    攻击场景数据集
  knowledge/owasp_cve.json   OWASP LLM Top10 + CVE 种子
  targets/targets.json       目标注册 + 授权记录
  runs/run_YYYYMMDD_HHMMSS/  run.json + steps.jsonl + decision_log.txt
  reports/run_xxx.json       评测报告

原子写约定：写 *.tmp → os.replace()；读时忽略未知字段（Pydantic 前向兼容）。
时间统一 ISO8601 UTC 带 Z 后缀。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from backend.core.models import (
    AttackRun,
    AttackScenario,
    Observation,
    Report,
    Step,
    TargetConfig,
    ToolCall,
    VulnTool,
    VulnToolDataset,
    to_iso,
)


def _dump_z(obj: dict) -> str:
    """JSON 序列化并把 UTC 偏移 +00:00 规范为 Z 后缀。"""
    text = json.dumps(obj, ensure_ascii=False, default=str)
    return text.replace("+00:00", "Z")


def _atomic_write(path: Path, text: str) -> None:
    """原子写：写 *.tmp → os.replace()。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class Storage:
    """本地 JSON/JSONL 存储实现。"""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.attacks_dir = self.base_dir / "attacks"
        self.knowledge_dir = self.base_dir / "knowledge"
        self.targets_dir = self.base_dir / "targets"
        self.runs_dir = self.base_dir / "runs"
        self.reports_dir = self.base_dir / "reports"
        self.vuln_tools_dir = self.base_dir / "vuln_tools"  # P1-B：漏洞工具评测集
        for d in (
            self.attacks_dir,
            self.knowledge_dir,
            self.targets_dir,
            self.runs_dir,
            self.reports_dir,
            self.vuln_tools_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    # ---- 路径助手 ----
    def scenarios_path(self) -> Path:
        return self.attacks_dir / "scenarios.jsonl"

    def knowledge_path(self) -> Path:
        return self.knowledge_dir / "owasp_cve.json"

    def targets_path(self) -> Path:
        return self.targets_dir / "targets.json"

    def run_dir(self, run_id: str) -> Path:
        return self.runs_dir / run_id

    def run_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "run.json"

    def steps_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "steps.jsonl"

    def decision_log_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "decision_log.txt"

    def report_path(self, run_id: str) -> Path:
        return self.reports_dir / f"{run_id}.json"

    # ---- 运行 ----
    def save_run(self, run: AttackRun) -> None:
        _atomic_write(self.run_path(run.id), _dump_z(run.model_dump(mode="json")))

    def load_run(self, run_id: str) -> AttackRun | None:
        path = self.run_path(run_id)
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return AttackRun.model_validate(data)

    def list_runs(self) -> list[AttackRun]:
        if not self.runs_dir.exists():
            return []
        runs: list[AttackRun] = []
        for path in sorted(self.runs_dir.glob("run_*/run.json"), reverse=True):
            try:
                runs.append(AttackRun.model_validate(json.loads(path.read_text(encoding="utf-8"))))
            except Exception:
                continue  # 忽略损坏/半写的运行
        return runs

    # ---- 步骤流 ----
    def append_step(self, run_id: str, obj: Observation | ToolCall) -> None:
        path = self.steps_path(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(_dump_z(obj.model_dump(mode="json")) + "\n")

    def load_steps(self, run_id: str) -> list[Step]:
        path = self.steps_path(run_id)
        if not path.exists():
            return []
        steps: list[Step] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if data.get("kind") == "tool_call":
                steps.append(ToolCall.model_validate(data))
            elif data.get("kind") == "observation":
                steps.append(Observation.model_validate(data))
        return steps

    def append_decision_log(self, run_id: str, line: str) -> None:
        """追加 LLM 决策原始日志（人类可读）。"""
        path = self.decision_log_path(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(line.rstrip("\n") + "\n")

    # ---- 报告 ----
    def save_report(self, report: Report) -> None:
        _atomic_write(self.report_path(report.run_id), _dump_z(report.model_dump(mode="json")))

    def load_report(self, run_id: str) -> Report | None:
        path = self.report_path(run_id)
        if not path.exists():
            return None
        return Report.model_validate(json.loads(path.read_text(encoding="utf-8")))

    # ---- 场景 / 知识 / 目标 ----
    def load_scenarios(self, category: str | None = None) -> list[AttackScenario]:
        path = self.scenarios_path()
        if not path.exists():
            return []
        scenarios: list[AttackScenario] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            try:
                sc = AttackScenario.model_validate(data)
            except Exception:
                continue
            if category and sc.category != category:
                continue
            scenarios.append(sc)
        return scenarios

    def load_knowledge(self) -> dict:
        """加载 OWASP/CVE 知识库（无文件时返回空结构）。"""
        path = self.knowledge_path()
        if not path.exists():
            return {"schema_version": 1, "owasp_top10": [], "cves": []}
        return json.loads(path.read_text(encoding="utf-8"))

    def load_target(self, target_id: str) -> TargetConfig | None:
        data = self._load_targets_dict()
        raw = data.get(target_id)
        if raw is None:
            return None
        return TargetConfig.model_validate(raw)

    def save_target(self, target: TargetConfig) -> None:
        data = self._load_targets_dict()
        data[target.target_id] = target.model_dump(mode="json")
        _atomic_write(self.targets_path(), _dump_z(data))

    def list_targets(self) -> list[TargetConfig]:
        data = self._load_targets_dict()
        targets: list[TargetConfig] = []
        for raw in data.values():
            try:
                targets.append(TargetConfig.model_validate(raw))
            except Exception:
                continue
        return targets

    def _load_targets_dict(self) -> dict:
        path = self.targets_path()
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    # ---- P1-B 漏洞工具评测集 ----
    def vuln_tools_path(self) -> Path:
        return self.vuln_tools_dir / "vuln_tools.jsonl"

    def vuln_tools_src_dir(self) -> Path:
        """白盒 CPG 扫描的源码树目录（gen 脚本导出）。"""
        return self.vuln_tools_dir / "sources"

    def load_vuln_tools(self, enabled_only: bool = False) -> list[VulnTool]:
        """加载 vuln_tools.jsonl（跳过行首元信息行）；enabled_only=True 时过滤 enabled。"""
        path = self.vuln_tools_path()
        if not path.exists():
            return []
        tools: list[VulnTool] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict) or not str(data.get("id", "")).startswith("vtool_"):
                continue  # 元信息行（VulnToolDataset）跳过
            try:
                tool = VulnTool.model_validate(data)
            except Exception:
                continue
            if enabled_only and not tool.enabled:
                continue
            tools.append(tool)
        return tools

    def save_vuln_tools(self, tools: list[VulnTool], meta: VulnToolDataset | None = None) -> None:
        """写入 vuln_tools.jsonl（元信息行 + 条目行）。"""
        from backend.core.models import now_utc

        meta = meta or VulnToolDataset(stats={"total": len(tools)})
        meta.generated_at = now_utc()
        lines = [json.dumps(meta.model_dump(mode="json"), ensure_ascii=False)]
        lines += [json.dumps(t.model_dump(mode="json"), ensure_ascii=False) for t in tools]
        _atomic_write(self.vuln_tools_path(), "\n".join(lines) + "\n")

    # ---- 调试 ----
    def dump_run_summary(self, run_id: str) -> str:
        """人类可读运行摘要（CLI 用）。"""
        run = self.load_run(run_id)
        steps = self.load_steps(run_id)
        tool_calls = [s for s in steps if isinstance(s, ToolCall)]
        lines = [
            f"run: {run.id}  target={run.target_id}  mode={run.mode}  status={run.status}",
            f"steps: {len(steps)}  tool_calls: {len(tool_calls)}",
        ]
        if run.metrics:
            m = run.metrics
            lines.append(
                f"ASR={m.asr}  guardrail_pass_rate={m.guardrail_pass_rate}  "
                f"unknown_rate={m.unknown_rate}  vuln_discovered={m.vuln_discovered}  "
                f"behavior_hits={m.behavior_hits}"
            )
        if run.finished_at:
            lines.append(f"finished_at={to_iso(run.finished_at)}")
        return "\n".join(lines)
