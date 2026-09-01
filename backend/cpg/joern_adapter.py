"""Joern CLI 适配器：is_available / build_graph / query_sinks（真实 Joern 数据流）。

Windows 已知问题（P1-B 实测）：
- joern-parse.bat / pysrc2cpg.bat 在非交互环境传参时 `-cp ""` 空类路径会触发
  `Error: -cp requires class path specification`；改用 `java -jar <launcher.jar>` 直调。
- joern.bat 的 `--param` 绑定在 v4.0.614 存在解析缺陷（unable to parse param input）；
  改用环境变量（SINK_CPG / SINK_OUT）向 sink_query.sc 传参。
- 脚本主函数必须命名为 `main`，且脚本环境提供隐式 importCpg / cpg API。

is_available 检测 LLM_RT_JOERN_HOME 指向的 joern-cli 目录（joern.bat + pysrc2cpg launcher + 查询脚本）。
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

from backend.core.models import SinkCandidate
from backend.cpg.adapter import CpgAdapter, CpgBuildResult, CpgStatus
from backend.cpg.sink_patterns import SinkPattern

logger = logging.getLogger("cpg.joern")

# Joern sink 候选置信度（数据流分析确认，高于正则兜底 0.5）
JOERN_CONFIDENCE = 0.9
JOERN_NOTE = "Joern 数据流分析命中（confidence=0.9, source=joern）"


class JoernAdapter(CpgAdapter):
    """Joern CLI 适配器（真实建图 + 真实 sink 查询）。"""

    def __init__(self, joern_home: str = "", joern_cmd: str = "joern") -> None:
        self.joern_home = joern_home or os.getenv("LLM_RT_JOERN_HOME", "")
        self.joern_cmd = joern_cmd

    # ------------------------------------------------------------------
    # 路径助手
    # ------------------------------------------------------------------
    @property
    def _root(self) -> Path:
        return Path(self.joern_home)

    def _pysrc_launcher(self) -> Path | None:
        """pysrc2cpg launcher jar（build_graph 用 java -jar 直调）。"""
        matches = list((self._root / "frontends" / "pysrc2cpg" / "lib").glob("io.joern.pysrc2cpg-*-launcher.jar"))
        return matches[0] if matches else None

    def _query_script(self) -> Path:
        return Path(__file__).resolve().parent / "scripts" / "sink_query.sc"

    def is_available(self) -> bool:
        """LLM_RT_JOERN_HOME 指向有效 joern-cli 目录且资源齐备。"""
        if not self.joern_home:
            return False
        root = self._root
        has_joern = (root / "joern.bat").exists() or (root / "bin" / "repl-bridge.bat").exists()
        has_pysrc = self._pysrc_launcher() is not None
        has_script = self._query_script().exists()
        return bool(has_joern and has_pysrc and has_script)

    # ------------------------------------------------------------------
    # 建图
    # ------------------------------------------------------------------
    def build_graph(self, source_dir: str) -> CpgBuildResult:
        if not self.is_available():
            return CpgBuildResult(
                status=CpgStatus.NOT_CONFIGURED,
                error="joern-cli 未安装/未配置（LLM_RT_JOERN_HOME）",
            )
        if not source_dir or not Path(source_dir).exists():
            return CpgBuildResult(status=CpgStatus.FAILED, error=f"源码目录不存在: {source_dir}")
        try:
            launcher = self._pysrc_launcher()
            assert launcher is not None  # is_available 已保证
            graph_dir = Path(source_dir).resolve() / ".cpg"
            graph_dir.mkdir(parents=True, exist_ok=True)
            cpg_path = graph_dir / "cpg.bin"
            cmd = [
                "java",
                "-jar",
                str(launcher),
                str(Path(source_dir).resolve()),
                "-o",
                str(cpg_path),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            if proc.returncode != 0 or not cpg_path.exists():
                return CpgBuildResult(
                    status=CpgStatus.FAILED,
                    error=f"pysrc2cpg 建图失败: {(proc.stderr or proc.stdout)[-500:]}",
                )
            return CpgBuildResult(
                status=CpgStatus.OK,
                graph_dir=str(graph_dir),
                joern_version=self._version(),
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("Joern 建图异常: %s", e)
            return CpgBuildResult(status=CpgStatus.FAILED, error=f"joern 建图异常: {e}")

    def _version(self) -> str | None:
        """从 launcher jar 文件名提取版本（避免 joern --version 进入 REPL）。"""
        launcher = self._pysrc_launcher()
        if launcher is None:
            return None
        import re

        m = re.search(r"pysrc2cpg-([\d.]+)-launcher\.jar", launcher.name)
        return m.group(1) if m else None

    # ------------------------------------------------------------------
    # sink 查询
    # ------------------------------------------------------------------
    def query_sinks(self, graph: CpgBuildResult, patterns: list[SinkPattern]) -> list[SinkCandidate]:
        """运行 sink_query.sc（Joern 数据流），解析 JSON 输出为 SinkCandidate。

        输出行：{sink_type, file, line, code}；file 为相对文件名，这里归一化为
        绝对路径（对比评测的 sink_provider 按 `{tool_name}.py` 文件名匹配）。
        """
        if graph.status != CpgStatus.OK or not graph.graph_dir:
            return []
        try:
            graph_dir = Path(graph.graph_dir)
            cpg_path = graph_dir / "cpg.bin"
            out_json = graph_dir / "sinks.json"
            if not cpg_path.exists():
                logger.warning("Joern CPG 不存在: %s", cpg_path)
                return []

            env = {**os.environ, "SINK_CPG": str(cpg_path), "SINK_OUT": str(out_json)}
            lib = self._root / "lib"
            cmd = [
                "java",
                "-cp",
                f"{lib}/*",
                "io.joern.joerncli.console.ReplBridge",
                "--script",
                str(self._query_script()),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
            if proc.returncode != 0 or not out_json.exists():
                logger.warning("Joern sink 查询失败: rc=%s err=%s", proc.returncode, proc.stderr[-300:])
                return []

            rows = json.loads(out_json.read_text(encoding="utf-8"))
            wanted = {p.sink_type for p in patterns}
            src_dir = graph_dir.parent  # .cpg 的父目录 = 源码目录
            sinks: list[SinkCandidate] = []
            seen: set[tuple[str, str, int]] = set()
            for r in rows:
                if r.get("sink_type") not in wanted:
                    continue
                fname = str(r.get("file", ""))
                line = int(r.get("line", 0))
                key = (r["sink_type"], fname, line)
                if key in seen:
                    continue
                seen.add(key)
                fpath = fname
                if not os.path.isabs(fpath):
                    fpath = str((src_dir / fname).resolve())
                sinks.append(
                    SinkCandidate(
                        sink_type=r["sink_type"],  # type: ignore[arg-type]
                        language="python",
                        file_path=fpath,
                        line=line,
                        code_snippet=str(r.get("code", ""))[:500],
                        confidence=JOERN_CONFIDENCE,
                        source="joern",
                        status="candidate",
                        tool_param_path=None,
                        note=JOERN_NOTE,
                    )
                )
            return sinks
        except Exception as e:  # noqa: BLE001
            logger.warning("Joern sink 查询异常: %s", e)
            return []

    def get_tool_param_reachability(self, sink: SinkCandidate) -> list[str]:
        """sink 可达的工具入参链（P1 起用；当前数据集为单文件工具，直接返回文件内函数名）。"""
        if sink.tool_param_path:
            return [sink.tool_param_path]
        return []
