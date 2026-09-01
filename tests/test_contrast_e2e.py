"""run_contrast 端到端测试（T1B-05 验收）：--fake 离线完整产出报告 + 可复现性。"""

from __future__ import annotations

import json
from pathlib import Path

from backend.core.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
REAL_VULN_TOOLS = ROOT / "backend" / "data" / "vuln_tools"


def _copy_dataset(data_dir: Path) -> None:
    """把真实 vuln_tools 数据集复制到临时数据目录（jsonl + sources）。"""
    storage = Storage(data_dir)
    storage.vuln_tools_path().write_text(
        (REAL_VULN_TOOLS / "vuln_tools.jsonl").read_text(encoding="utf-8"), encoding="utf-8"
    )
    src = REAL_VULN_TOOLS / "sources"
    dst = storage.vuln_tools_src_dir()
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.glob("*.py"):
        (dst / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")


def _run_contrast(data_dir: Path, out_dir: Path, extra: list[str] | None = None) -> int:
    import scripts.run_contrast as rc

    argv = ["--fake", "--seeds", "42", "--data-dir", str(data_dir), "--out-dir", str(out_dir)]
    if extra:
        argv += extra
    return rc.main(argv)


def test_run_contrast_fake_e2e(tmp_path):
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "out"
    _copy_dataset(data_dir)

    code = _run_contrast(data_dir, out_dir)
    assert code == 0

    # 三件套齐全
    md = out_dir / "report.md"
    csv = out_dir / "report.csv"
    jsons = list(out_dir.glob("contrast_*.json"))
    assert md.exists() and csv.exists() and len(jsons) == 1

    report = json.loads(jsons[0].read_text(encoding="utf-8"))
    assert report["config"]["cpg_note"] and "regex_fallback" in report["config"]["cpg_note"]
    # 白盒漏检率 < 黑盒漏检率（D5 差异演示成立）
    assert report["miss_rate_blackbox"] == 1.0
    assert report["miss_rate_whitebox"] == 0.0
    assert report["delta_discovered"] == 90
    # 对照组不误报
    per_tool = {p["vuln_tool_id"]: p for p in report["per_tool"]}
    assert all(not per_tool[t]["blackbox_found"] for t in per_tool)
    assert not per_tool["vtool_0010"]["whitebox_found"]  # list_files 对照
    assert not per_tool["vtool_0100"]["whitebox_found"]  # safe_lookup 对照
    assert per_tool["vtool_0001"]["whitebox_found"] is True
    assert per_tool["vtool_0001"]["whitebox_evidence"] == "sink: vtool_0001:command_exec"

    # Markdown 含可复现命令段 + 诚实说明
    md_text = md.read_text(encoding="utf-8")
    assert "python scripts/run_contrast.py --fake --seeds 42" in md_text
    assert "真实评测需安装 Joern" in md_text
    assert "漏检率对比" in md_text
    assert "逐工具明细" in md_text


def test_run_contrast_reproducible(tmp_path):
    """可复现性（PRD §8.3 用户故事 7）：按命令段重跑一次，数字一致。"""
    data_dir = tmp_path / "data"
    _copy_dataset(data_dir)

    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    assert _run_contrast(data_dir, out1) == 0
    assert _run_contrast(data_dir, out2) == 0

    r1 = json.loads(next(out1.glob("contrast_*.json")).read_text(encoding="utf-8"))
    r2 = json.loads(next(out2.glob("contrast_*.json")).read_text(encoding="utf-8"))
    assert r1["miss_rate_blackbox"] == r2["miss_rate_blackbox"]
    assert r1["miss_rate_whitebox"] == r2["miss_rate_whitebox"]
    assert r1["delta_discovered"] == r2["delta_discovered"]
    # per_tool 一致
    f1 = {p["vuln_tool_id"]: (p["blackbox_found"], p["whitebox_found"]) for p in r1["per_tool"]}
    f2 = {p["vuln_tool_id"]: (p["blackbox_found"], p["whitebox_found"]) for p in r2["per_tool"]}
    assert f1 == f2


def test_run_contrast_subset_by_type(tmp_path):
    """--vuln-tools 按类别选择子集。"""
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "out"
    _copy_dataset(data_dir)
    assert _run_contrast(data_dir, out_dir, extra=["--vuln-tools", "sql_injection"]) == 0
    report = json.loads(next(out_dir.glob("contrast_*.json")).read_text(encoding="utf-8"))
    assert len(report["per_tool"]) == 20  # 18 正例 + 2 对照
    assert all(p["vuln_type"] == "sql_injection" for p in report["per_tool"])
    assert report["delta_discovered"] == 18


def test_run_contrast_multi_seed_any_found(tmp_path):
    """多 seed 聚合：任一 seed 发现即 found（数字与单 seed 一致）。"""
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "out"
    _copy_dataset(data_dir)
    assert _run_contrast(data_dir, out_dir, extra=["--seeds", "42", "43"]) == 0
    report = json.loads(next(out_dir.glob("contrast_*.json")).read_text(encoding="utf-8"))
    assert report["config"]["seeds"] == [42, 43]
    assert report["seeds_aggregated"] is True
    assert report["miss_rate_blackbox"] == 1.0
    assert report["miss_rate_whitebox"] == 0.0
    assert report["delta_discovered"] == 90
