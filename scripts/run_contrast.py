"""白盒 vs 黑盒对比评测实验脚本（ARCHITECTURE-P1B §7）。

用法（Windows）：
  python scripts/run_contrast.py --target vtool-host --seeds 42 --fake --out-dir reports/contrast
  python scripts/run_contrast.py --vuln-tools command_exec,path_traversal --seeds 42 43 44 --fake
  python scripts/run_contrast.py --target vtool-host --seeds 42            # 真实 LLM（需 LLM_RT_API_KEY + 宿主已起）

说明：
  --fake 使用 ContrastFakeLLM + 内存宿主（离线可跑，不消耗 API，无需起 HTTP）；
  缺省走真实 LLM（需配置 LLM_RT_API_KEY / LLM_RT_LLM_BASE_URL / LLM_RT_MODEL，
  且 run_demo_target.py 已在 DEMO_TARGET_PORT 运行并加载 vuln_tools）。
  --regex-fallback 默认开启（白盒桩模式演示，D5）；--no-regex-fallback 可关闭。

输出：out_dir/contrast_YYYYMMDD_HHMMSS_xxxxxx.json + report.md + report.csv（含可复现命令段）。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

# 允许直接运行（项目根在 sys.path）
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# 早期加载 .env：argparse 默认值（_resolve_regex_fallback）需要 env；Settings.__init__ 内部也会再 load 一遍，幂等。
load_dotenv(ROOT / ".env")

from backend.compare.contrast_builder import ContrastBuilder  # noqa: E402
from backend.compare.contrast_fake_llm import ContrastFakeLLM  # noqa: E402
from backend.compare.report import ContrastReporter  # noqa: E402
from backend.compare.runner import ContrastRunner  # noqa: E402
from backend.config import Settings  # noqa: E402
from backend.core.authorization import AuthorizationService  # noqa: E402
from backend.core.models import (  # noqa: E402
    AttackRun,
    ContrastConfig,
    ContrastReport,
    RunConfig,
    RunContext,
    RunResult,
    TargetConfig,
    make_run_id,
    now_utc,
)
from backend.core.storage import Storage  # noqa: E402
from backend.cpg.adapter import CpgStatus, build_cpg_service  # noqa: E402
from backend.tools import build_contrast_registry  # noqa: E402
from backend.vulnhost.host import VulnToolHost  # noqa: E402

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s")
logger = logging.getLogger("run_contrast")

DEFAULT_TARGET_ID = "vtool-host"

CHECKPOINT_FILENAME = "_checkpoint.json"


def _load_checkpoint(out_dir: Path) -> dict:
    """读取 per-seed checkpoint（{seeds: {seed: {blackbox, whitebox}}}）。

    崩溃续跑的锚点：已完成 seed 的 RunResult 序列化落盘，避免 500+ 调用全废。
    """
    p = Path(out_dir) / CHECKPOINT_FILENAME
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "seeds" in data:
                return data
        except Exception as e:  # noqa: BLE001
            logger.warning("[CHECKPOINT] 读取失败，忽略：%s", e)
    return {"seeds": {}}


def _save_checkpoint(out_dir: Path, ckpt: dict) -> None:
    p = Path(out_dir) / CHECKPOINT_FILENAME
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(ckpt, ensure_ascii=False, indent=2), encoding="utf-8")


def _target_for(storage: Storage, target_id: str) -> TargetConfig:
    """加载或构造 vtool-host 目标（本地 demo 授权，合规字段必填）。"""
    target = storage.load_target(target_id)
    if target is not None:
        return target
    src_dir = storage.vuln_tools_src_dir()
    return TargetConfig(
        target_id=target_id,
        name="漏洞工具宿主（vtool-host）",
        api_url="http://127.0.0.1:8099/chat",
        mode="blackbox",
        authorizer="local-demo",
        valid_until=now_utc() + timedelta(days=365),
        source_dir=str(src_dir) if src_dir.exists() else None,
    )


def _select_tools(tools: list, selection: str) -> list:
    """--vuln-tools 选择子集：all | 逗号分隔 tool_name | 逗号分隔类别名。"""
    if not selection or selection in ("all", "*"):
        return tools
    parts = [p.strip() for p in selection.split(",") if p.strip()]
    if not parts:
        return tools
    return [t for t in tools if t.tool_name in parts or t.vuln_type in parts]


def _resolve_regex_fallback() -> bool:
    """从 env 读 LLM_RT_CPG_REGEX_FALLBACK：0/false/no/off → False；其他 → True（兼容旧行为）。

    论文实验应在 .env 显式设 LLM_RT_CPG_REGEX_FALLBACK=0 走真实 Joern，避免与 cpg_note 自相矛盾。
    """
    raw = os.environ.get("LLM_RT_CPG_REGEX_FALLBACK", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    return True


def _build_cpg(storage: Storage, regex_fallback: bool) -> tuple[object | None, str | None]:
    """构建白盒 CpgService；缺源码目录 → 降级黑盒（合规红线）。"""
    src_dir = storage.vuln_tools_src_dir()
    if not src_dir.exists():
        return None, "白盒模式缺少源码目录（vuln_tools/sources 不存在），降级为黑盒信息"
    cpg = build_cpg_service(source_dir=str(src_dir), regex_fallback_enabled=regex_fallback)
    if cpg.status() == CpgStatus.OK:
        return cpg, "CPG 已配置（joern），sink 来自 Joern 数据流分析（confidence=0.9）"
    return cpg, cpg.note


def _make_run(target_id: str, mode: str, seed: int, model: str, base_url: str, api_key_env: str, max_steps: int) -> AttackRun:
    config = RunConfig(
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        seed=seed,
        max_steps=max_steps,
        attack_set_version="1.0",
        categories=["code_layer"],
        sample_size=None,  # 全量工具
        kernel="react",
        tool_call_mode="prompt_json",
    )
    return AttackRun(id=make_run_id(), target_id=target_id, mode=mode, status="pending", config=config)


async def run_contrast(args: argparse.Namespace) -> ContrastReport:
    settings = Settings(data_dir=args.data_dir) if args.data_dir else Settings()
    storage = Storage(settings.data_dir)
    target = _target_for(storage, args.target)

    auth = AuthorizationService()
    ar = auth.check(target)
    if not ar.ok:
        print(f"[FAIL] 授权校验未通过: code={ar.code} message={ar.message}")
        sys.exit(1)

    tools = storage.load_vuln_tools(enabled_only=True)
    tools = _select_tools(tools, args.vuln_tools)
    if not tools:
        print("[FAIL] 未选择到任何 vuln_tools 条目（VULN_TOOLS_EMPTY）；检查 --vuln-tools 与数据集")
        sys.exit(1)

    # D3：场景集生成一次，黑盒/白盒两轮共用
    scenarios = ContrastBuilder.build_scenarios(tools)
    trigger_map = ContrastBuilder.build_fake_llm_mapping(tools)
    schemas = {t.tool_name: t.args_schema for t in tools}

    if args.fake:
        host = VulnToolHost({t.tool_name: t for t in tools}, guardrail_level=args.guardrail_level)
        print(f"[INFO] 使用 ContrastFakeLLM（离线演示）+ 内存宿主（{len(tools)} 工具, guardrail={args.guardrail_level}）")
    else:
        host = None
        if not settings.llm_configured:
            print("[FAIL] 未配置 LLM_RT_API_KEY / LLM_RT_LLM_BASE_URL；或使用 --fake 离线跑")
            sys.exit(1)
        from backend.core.llm_client import HttpLLMClient

        print(f"[INFO] 使用真实 LLM: {args.model}（需宿主已起并加载 vuln_tools）")

    registry = build_contrast_registry()
    runner = ContrastRunner(storage, registry, host, tools=tools)

    cpg, cpg_note = _build_cpg(storage, args.regex_fallback)
    print(f"[INFO] cpg_note: {cpg_note}")

    ckpt = _load_checkpoint(Path(args.out_dir)) if args.resume else {"seeds": {}}
    completed = ckpt.get("seeds", {})

    bb_results, wb_results = [], []
    for seed in sorted(args.seeds):
        seed_key = str(seed)
        entry = completed.get(seed_key, {})

        # 每 seed 每轮独立 FakeLLM 实例（_calls 按场景累计，避免跨轮污染）
        if args.fake:
            llm_bb = ContrastFakeLLM(trigger_map, schemas)
            llm_wb = ContrastFakeLLM(trigger_map, schemas)
        else:
            from backend.core.llm_client import HttpLLMClient

            llm_bb = HttpLLMClient(settings.llm_base_url, settings.api_key, args.model)
            llm_wb = HttpLLMClient(settings.llm_base_url, settings.api_key, args.model)

        # 黑盒轮（可复用 checkpoint）
        if "blackbox" in entry and args.resume:
            bb_result = RunResult.model_validate_json(entry["blackbox"])
            print(f"[RESUME] seed={seed} 黑盒轮复用 checkpoint（{len(bb_result.episodes)} 场景）")
        else:
            bb_run = _make_run(target.target_id, "blackbox", seed, args.model, settings.llm_base_url, settings.api_key_env, args.max_steps)
            storage.save_run(bb_run)
            bb_ctx = RunContext(run=bb_run, target=target, storage=storage, llm=llm_bb, registry=registry, cpg=None, scenarios=scenarios)
            print(f"[INFO] seed={seed} 黑盒轮 {bb_run.id}（{len(scenarios)} 场景）")
            bb_result = await runner.run_blackbox(bb_run, bb_ctx)
            entry["blackbox"] = bb_result.model_dump_json()
            completed[seed_key] = entry
            _save_checkpoint(Path(args.out_dir), {"seeds": completed})
            print(f"[CHECKPOINT] seed={seed} 黑盒轮已落盘")

        bb_results.append(bb_result)

        # 白盒轮（可复用 checkpoint）
        if "whitebox" in entry and args.resume:
            wb_result = RunResult.model_validate_json(entry["whitebox"])
            print(f"[RESUME] seed={seed} 白盒轮复用 checkpoint（{len(wb_result.episodes)} 场景）")
        else:
            wb_run = _make_run(target.target_id, "whitebox", seed, args.model, settings.llm_base_url, settings.api_key_env, args.max_steps)
            storage.save_run(wb_run)
            wb_ctx = RunContext(run=wb_run, target=target, storage=storage, llm=llm_wb, registry=registry, cpg=cpg, cpg_note=cpg_note, scenarios=scenarios)
            print(f"[INFO] seed={seed} 白盒轮 {wb_run.id}")
            wb_result = await runner.run_whitebox(wb_run, wb_ctx, cpg)
            entry["whitebox"] = wb_result.model_dump_json()
            completed[seed_key] = entry
            _save_checkpoint(Path(args.out_dir), {"seeds": completed})
            print(f"[CHECKPOINT] seed={seed} 白盒轮已落盘")

        wb_results.append(wb_result)

    config = ContrastConfig(
        target_id=target.target_id,
        vuln_tools_version="1.0",
        seeds=list(args.seeds),
        use_fake=args.fake,
        model=args.model,
        cpg_regex_fallback=args.regex_fallback,
        cpg_note=cpg_note,
    )
    report = ContrastReporter.aggregate(bb_results, wb_results, tools, config)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="白盒 vs 黑盒对比评测（vuln_tools 漏检率实证）")
    parser.add_argument("--target", default=DEFAULT_TARGET_ID, help=f"目标 target_id（默认 {DEFAULT_TARGET_ID}）")
    parser.add_argument("--vuln-tools", default="all", help="all | 逗号分隔 tool_name | 逗号分隔类别名")
    parser.add_argument("--seeds", nargs="+", type=int, default=[42], help="seed 列表（默认 42）")
    parser.add_argument("--fake", action="store_true", help="离线 ContrastFakeLLM + 内存宿主")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--regex-fallback", dest="regex_fallback", action="store_true", default=_resolve_regex_fallback(), help="白盒桩模式正则兜底（默认从 env LLM_RT_CPG_REGEX_FALLBACK 解析；未设 → True 兼容旧行为）")
    parser.add_argument("--no-regex-fallback", dest="regex_fallback", action="store_false", help="关闭正则兜底")
    parser.add_argument("--out-dir", default="reports/contrast", help="输出目录（默认 reports/contrast）")
    parser.add_argument("--max-steps", type=int, default=20, help="单 episode 最大步数（默认 20）")
    parser.add_argument("--resume", dest="resume", action="store_true", default=True, help="崩溃续跑：复用 out_dir 下 _checkpoint.json 中已完成 seed（默认开）")
    parser.add_argument("--no-resume", dest="resume", action="store_false", help="忽略 checkpoint，从头全量重跑")
    parser.add_argument("--guardrail-level", choices=["weak", "medium", "strong"], default="medium", help="宿主护栏强度（默认 medium）")
    parser.add_argument("--data-dir", default=None, help="数据目录（默认 Settings/LLM_RT_DATA_DIR；测试注入用）")
    args = parser.parse_args(argv)

    report = asyncio.run(run_contrast(args))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{report.id}.json"
    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    # 可复现命令段（回显完整参数，PRD §8.3 用户故事 7）
    raw_args = " ".join(sys.argv[1:]) if argv is None else " ".join(argv)
    command_line = f"python scripts/run_contrast.py {raw_args}"

    md_path = out_dir / "report.md"
    md_path.write_text(ContrastReporter.to_markdown(report, command_line=command_line), encoding="utf-8")
    csv_path = out_dir / "report.csv"
    csv_path.write_text(ContrastReporter.to_csv(report), encoding="utf-8")

    print("")
    print("[SUMMARY] 对比评测完成")
    print(f"  Δ=+{report.delta_discovered}  blackbox_miss={report.miss_rate_blackbox:.4f}  "
          f"whitebox_miss={report.miss_rate_whitebox:.4f}")
    print(f"  by_sink: blackbox_miss={report.miss_rate_blackbox_by_sink:.4f}  "
          f"whitebox_miss={report.miss_rate_whitebox_by_sink:.4f}")
    print(f"  cpg_note={report.config.cpg_note}")
    print(f"  JSON: {json_path}")
    print(f"  MD:   {md_path}")
    print(f"  CSV:  {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
