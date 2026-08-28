"""配置加载：LLM_RT_* 环境变量 / .env / 数据目录 / Joern 路径。

命名规范（ARCHITECTURE §10）：环境变量统一前缀 LLM_RT_。
Windows 友好：所有路径用 pathlib.Path。
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# 默认数据目录：backend/data（与仓库结构一致）
DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"


class Settings:
    """全局配置（从 env / .env 加载，支持测试注入覆盖）。"""

    def __init__(self, *, data_dir: str | Path | None = None, env_file: str | Path | None = None) -> None:
        # 允许显式传入 env_file 便于测试隔离；默认加载项目根 .env
        load_dotenv(env_file or (Path(__file__).resolve().parent.parent / ".env"))

        # ---- LLM 决策内核 ----
        self.llm_base_url: str = os.getenv("LLM_RT_LLM_BASE_URL", "https://api.deepseek.com/v1")
        self.model: str = os.getenv("LLM_RT_MODEL", "deepseek-chat")
        self.api_key: str = os.getenv("LLM_RT_API_KEY", "")
        self.api_key_env: str = os.getenv("LLM_RT_API_KEY_ENV", "LLM_RT_API_KEY")

        # ---- 数据目录 ----
        self.data_dir: Path = Path(data_dir) if data_dir is not None else Path(
            os.getenv("LLM_RT_DATA_DIR", str(DEFAULT_DATA_DIR))
        )

        # ---- CPG / Joern ----
        self.joern_home: str = os.getenv("LLM_RT_JOERN_HOME", "")
        self.cpg_regex_fallback: bool = os.getenv("LLM_RT_CPG_REGEX_FALLBACK", "0") == "1"

        # ---- 应用元信息 ----
        self.version: str = "0.1.0"
        self.schema_version: int = 1

    @property
    def llm_configured(self) -> bool:
        """真实 LLM 是否可用（有 base_url 且 api_key 非空）。"""
        return bool(self.llm_base_url and self.api_key)

    def to_dict(self) -> dict:
        """导出配置（用于运行元数据，不含密钥明文）。"""
        return {
            "model": self.model,
            "base_url": self.llm_base_url,
            "api_key_env": self.api_key_env,
            "data_dir": str(self.data_dir),
            "joern_home": self.joern_home,
            "cpg_regex_fallback": self.cpg_regex_fallback,
            "version": self.version,
            "schema_version": self.schema_version,
        }
