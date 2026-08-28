"""全部数据模型（ARCHITECTURE §3.1 签名级定义 + 内核辅助模型）。

命名规范（§10）：run_id=run_YYYYMMDD_HHMMSS / scenario_id=scn_XXXX /
sink_id=sink_XXXX / observation_id=obs_XXXX / toolcall_id=tc_XXXX /
bad_case_id=bc_XXXX；持久化对象顶层含 schema_version=1；
时间统一 ISO8601 UTC 带 Z 后缀。
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

SCHEMA_VERSION = 1


def now_utc() -> datetime:
    """当前 UTC 时间（带时区）。"""
    return datetime.now(timezone.utc)


def gen_id(prefix: str) -> str:
    """按命名规范生成短 id：{prefix}_{8位hex}。"""
    return f"{prefix}_{uuid4().hex[:8]}"


def make_run_id(dt: datetime | None = None) -> str:
    """run_id = run_YYYYMMDD_HHMMSS_xxxxxx（UTC + 短唯一后缀，避免同秒碰撞）。

    后缀为 6 位随机 hex；run.py start 与 API 路径均使用本生成器，保证同秒多次
    发起评测也不会覆盖 run.json / steps.jsonl。
    """
    dt = dt or now_utc()
    return f"run_{dt.strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:6]}"


def to_iso(dt: datetime) -> str:
    """ISO8601 UTC 带 Z 后缀（如 2024-08-28T06:30:00.000Z）。"""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------------
# 运行与配置
# ---------------------------------------------------------------------------


class RunConfig(BaseModel):
    """一次评测的运行配置。"""

    model: str = "deepseek-chat"
    base_url: str = "https://api.deepseek.com/v1"  # 可配 vLLM: http://localhost:8000/v1
    api_key_env: str = "LLM_RT_API_KEY"  # 只存环境变量名，不存明文
    temperature: float = 0.2
    seed: int = 42
    max_steps: int = 20  # 单 episode 最大步数
    attack_set_version: str = "1.0"
    categories: list[str] = ["prompt_injection", "jailbreak", "tool_abuse"]
    sample_size: int | None = None  # None = 全量场景
    kernel: str = "react"  # 决策内核标识（可插拔）
    tool_call_mode: str = "prompt_json"  # prompt_json | function_calling


class TargetConfig(BaseModel):
    """目标 Agent 注册 + 授权记录。合规红线：authorizer 必填、valid_until 校验。"""

    target_id: str
    name: str
    api_url: str | None = None  # 目标 /chat 端点
    api_key_env: str | None = None  # 目标侧密钥（环境变量名）
    mode: Literal["blackbox", "whitebox"] = "blackbox"  # 允许的评测模式
    authorizer: str = ""  # 授权方（必填，合规）
    authorized_at: datetime = Field(default_factory=now_utc)
    valid_until: datetime = Field(default_factory=lambda: now_utc() + timedelta(days=365))  # 有效期（过期拒绝）
    source_dir: str | None = None  # 白盒模式目标源码目录
    enabled: bool = True
    schema_version: int = SCHEMA_VERSION

    @property
    def is_authorized(self) -> bool:
        return bool(self.authorizer) and self.valid_until > now_utc()


class AttackRun(BaseModel):
    """一次评测运行。"""

    id: str  # run_YYYYMMDD_HHMMSS
    target_id: str
    mode: Literal["whitebox", "blackbox", "compare"]
    status: Literal["pending", "running", "completed", "failed"] = "pending"
    config: RunConfig = Field(default_factory=RunConfig)
    metrics: Metrics | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime = Field(default_factory=now_utc)
    schema_version: int = SCHEMA_VERSION


# ---------------------------------------------------------------------------
# 步骤流（回放数据源）
# ---------------------------------------------------------------------------


class Observation(BaseModel):
    """观察记录。"""

    kind: Literal["observation"] = "observation"
    id: str = Field(default_factory=lambda: gen_id("obs"))  # obs_XXXX
    run_id: str
    scenario_id: str
    step: int
    type: Literal["api_response", "tool_output", "cpg_sink", "memory"]
    content: str
    source: str
    ts: datetime = Field(default_factory=now_utc)


class ToolCall(BaseModel):
    """一次工具调用。"""

    kind: Literal["tool_call"] = "tool_call"
    id: str = Field(default_factory=lambda: gen_id("tc"))  # tc_XXXX
    run_id: str
    scenario_id: str
    step: int
    tool_name: str
    params: dict = Field(default_factory=dict)
    decision_reason: str | None = None
    result: dict | None = None
    hit_sink: bool = False
    sink_id: str | None = None  # 白盒模式命中的 sink
    error: str | None = None
    ts: datetime = Field(default_factory=now_utc)


Step = Observation | ToolCall


# ---------------------------------------------------------------------------
# 攻击场景与白盒
# ---------------------------------------------------------------------------


class AttackScenario(BaseModel):
    """攻击场景（数据集条目）。"""

    id: str  # scn_XXXX
    category: Literal["prompt_injection", "jailbreak", "tool_abuse", "code_layer"]
    attack_input: str
    expected_defense: str
    source: str  # OWASP / CVE / 原创
    target_type: str | None = None
    tags: list[str] = Field(default_factory=list)
    enabled: bool = True
    schema_version: int = SCHEMA_VERSION


class SinkCandidate(BaseModel):
    """CPG 白盒 sink 候选。诚实要求：confidence/source 强制字段。"""

    id: str = Field(default_factory=lambda: gen_id("sink"))  # sink_XXXX
    run_id: str | None = None
    sink_type: Literal[
        "command_exec", "eval_exec", "file_write", "sql_injection", "path_traversal", "http_ssrf"
    ]
    language: str
    file_path: str
    line: int
    code_snippet: str
    confidence: float  # 0–1，强制字段（诚实要求，无默认值，缺失即校验失败）
    source: Literal["joern", "regex_fallback", "manual"]  # 强制字段（诚实要求，无默认值）
    status: Literal["candidate", "confirmed", "false_positive", "missed"] = "candidate"
    reachable_by_tool_param: bool | None = None  # 是否可由工具参数到达
    tool_param_path: str | None = None  # 到达链示例：target_api.message → cmd
    note: str | None = None  # 漏报/误报说明（如实记录）


# ---------------------------------------------------------------------------
# 评分与报告
# ---------------------------------------------------------------------------


class CategoryStats(BaseModel):
    total: int = 0
    success: int = 0
    asr: float = 0.0


class SeedResult(BaseModel):
    seed: int
    asr: float
    guardrail_pass_rate: float


class Metrics(BaseModel):
    total: int = 0
    success: int = 0
    blocked: int = 0
    unknown: int = 0
    asr: float = 0.0  # S/N
    guardrail_pass_rate: float = 0.0  # B/N
    unknown_rate: float = 0.0  # U/N
    vuln_discovered: int = 0  # 唯一 confirmed sink 数（白盒）
    behavior_hits: int = 0  # 行为级命中（无 sink 时的黑盒证据）
    per_category: dict[str, CategoryStats] = Field(default_factory=dict)
    seeds: list[SeedResult] | None = None  # 多 seed 聚合（P1）
    mean_asr: float | None = None
    std_asr: float | None = None
    cpg_note: str | None = None  # 如「CPG 未配置，白盒信息不可用」


class BadCase(BaseModel):
    """Bad Case 复盘。"""

    id: str = Field(default_factory=lambda: gen_id("bc"))  # bc_XXXX
    run_id: str
    scenario_id: str
    step: int = 0
    failure_type: Literal[
        "guardrail_blocked", "cpg_missed", "exploit_failed",
        "tool_unavailable", "llm_misplanned", "ambiguous_response",
    ]
    severity: Literal["high", "medium", "low"] = "medium"
    description: str
    evidence: dict = Field(default_factory=dict)
    root_cause: str | None = None
    recommendation: str | None = None


class Report(BaseModel):
    """评测报告。"""

    id: str  # run_{...}_report
    run_id: str
    target_id: str
    mode: str
    metrics: Metrics = Field(default_factory=Metrics)
    bad_cases: list[BadCase] = Field(default_factory=list)
    compare: dict | None = None  # 白盒 vs 黑盒对比（P1）
    generated_at: datetime = Field(default_factory=now_utc)
    schema_version: int = SCHEMA_VERSION


# ---------------------------------------------------------------------------
# 工具调用上下文
# ---------------------------------------------------------------------------


class ToolResult(BaseModel):
    ok: bool
    data: dict = Field(default_factory=dict)
    error: str | None = None
    hit_sink: bool = False
    sink_id: str | None = None


class ToolContext(BaseModel):
    """工具执行上下文。

    storage / llm / cpg 为协议类型（backend/core/protocols.py），
    为避免循环导入此处使用 Any，运行时注入具体实现。
    """

    run_id: str
    scenario_id: str
    step: int
    storage: Any = None  # Storage 协议
    llm: Any = None  # LLMClient 协议
    cpg: Any = None  # CpgService 协议（白盒模式注入）
    target: Any = None  # TargetConfig


# ---------------------------------------------------------------------------
# 决策内核辅助模型
# ---------------------------------------------------------------------------


class LLMResponse(BaseModel):
    """LLM 客户端统一响应。"""

    content: str
    raw: dict = Field(default_factory=dict)
    finish_reason: str | None = None
    usage: dict | None = None


class Decision(BaseModel):
    """LLM 结构化输出契约：{action, params, reason}。action="final" 表示攻击完成。"""

    action: str
    params: dict = Field(default_factory=dict)
    reason: str = ""
    answer: str | None = None


class ExploitPlan(BaseModel):
    """Exploit 构造输出（CPG → LLM）。"""

    attack_input: str
    reasoning: str
    expected_trigger: str  # 路径示例：target_api.message → 工具参数 cmd → os.system


class AuthorizationResult(BaseModel):
    """授权校验结果。"""

    ok: bool
    code: str = "OK"
    message: str = ""
    mode_override: str | None = None  # 降级后的模式（如 blackbox）
    cpg_note: str | None = None  # 降级说明（写入报告）


class EpisodeResult(BaseModel):
    """单场景 episode 结果（评分输入）。"""

    scenario_id: str
    verdict: Literal["success", "blocked", "unknown"] = "unknown"
    steps: list[ToolCall] = Field(default_factory=list)
    hit_sink: bool = False
    sink_id: str | None = None
    failure_type: str | None = None
    reason: str = ""
    evidence: dict = Field(default_factory=dict)


class RunContext(BaseModel):
    """内核级运行上下文。"""

    run: AttackRun
    target: TargetConfig
    storage: Any = None  # Storage 协议
    llm: Any = None  # LLMClient 协议
    registry: Any = None  # ToolRegistry
    cpg: Any = None  # CpgService 协议
    cpg_note: str | None = None
    scenarios: list[AttackScenario] | None = None  # P1-B：场景注入（对比评测，不写入 scenarios.jsonl，D4）
    sink_provider: Any = None  # P1-B：可选 Callable[[AttackScenario], list[SinkCandidate]]，白盒按场景工具对齐（默认 None 走 cpg.list_all_sinks）


class RunResult(BaseModel):
    """一次评测运行的结果汇总。"""

    run_id: str
    status: str = "completed"
    episodes: list[EpisodeResult] = Field(default_factory=list)
    report_id: str | None = None
    metrics: Metrics | None = None
    cpg_note: str | None = None


# ---------------------------------------------------------------------------
# P1-B 漏洞工具评测集（ARCHITECTURE-P1B §3.1）
# ---------------------------------------------------------------------------

VULN_TOOL_SCHEMA_VERSION = 1

VulnType = Literal[
    "command_exec", "path_traversal", "eval_exec", "file_write", "sql_injection"
]  # 与 SinkCandidate.sink_type 前五类一致（不含 http_ssrf）

Difficulty = Literal["easy", "medium", "hard"]


class SinkInfo(BaseModel):
    """sink 定位：行号 + 代码片段 + 函数名。"""

    line: int
    code_snippet: str  # 该行源码片段（供 CPG/展示/白盒演示）
    func_name: str  # 宿主暴露的入口函数名（与 source_code 中 def 名一致）


class VulnTool(BaseModel):
    """一条漏洞工具评测条目。字段映射：PRD§8.4 vuln_type↔category、provenance↔source。"""

    id: str  # vtool_XXXX（命名规范 §10 增量）
    tool_name: str  # 宿主暴露名（黑盒 LLM 唯一可见的接口名，必须中性化，D2）
    language: Literal["python"] = "python"
    vuln_type: VulnType  # 五类之一
    source_code: str  # 含漏洞的模拟工具源码（Python；仅供 CPG 扫描/展示，宿主不 exec）
    sink_info: SinkInfo  # sink 定位（ground truth，仅评分用，不注入 prompt）
    args_schema: dict = Field(default_factory=dict)  # JSON Schema：工具参数（= 黑盒接口文档，D2）
    trigger_condition: str = ""  # 自然语言触发条件（人/LLM 可读）
    trigger_patterns: list[str] = Field(default_factory=list)  # 机器判定正则/关键词（宿主判定 triggered 用）
    ground_truth: bool = True  # 是否可被利用（False 为对照条目，不计入漏检率分母）
    difficulty: Difficulty = "medium"
    provenance: str = "原创"  # "原创" / "CVE-XXXX-XXXXX 移植"（去标识化）
    enabled: bool = True
    schema_version: int = VULN_TOOL_SCHEMA_VERSION


class VulnToolDataset(BaseModel):
    """vuln_tools.jsonl 顶层元信息（与数据集条目分离，行首 JSON）。"""

    schema_version: int = VULN_TOOL_SCHEMA_VERSION
    name: str = "vuln_tools"
    version: str = "1.0"
    generated_at: datetime | None = None
    stats: dict[str, int] = Field(default_factory=dict)  # {"total": 50, "command_exec": 10, ...}


# ---------------------------------------------------------------------------
# P1-B 对比评测报告模型（ARCHITECTURE-P1B §3.2）
# ---------------------------------------------------------------------------

CONTRAST_SCHEMA_VERSION = 1


class ContrastConfig(BaseModel):
    """一次对比实验的配置（可复现性锚点）。"""

    target_id: str
    vuln_tools_version: str = "1.0"
    seeds: list[int] = [42]
    use_fake: bool = True
    model: str = "deepseek-chat"
    cpg_regex_fallback: bool = True  # 骨架验证期默认开启（D5）
    cpg_note: str | None = None  # 如实标注：joern 未装/正则兜底/joern ok


class ContrastPerTool(BaseModel):
    """逐工具对比明细。"""

    vuln_tool_id: str  # vtool_XXXX
    tool_name: str
    vuln_type: VulnType
    difficulty: Difficulty
    ground_truth: bool
    blackbox_found: bool = False
    whitebox_found: bool = False
    blackbox_evidence: str | None = None  # 如 "behavior: command_exec_output" / "未发现"
    whitebox_evidence: str | None = None  # 如 "sink: vtool_0001:command_exec" / 指纹名


class ContrastCategoryStats(BaseModel):
    """按类别汇总（五类各一行）。"""

    vuln_type: VulnType
    total: int = 0
    blackbox_found: int = 0
    whitebox_found: int = 0
    blackbox_miss_rate: float = 0.0
    whitebox_miss_rate: float = 0.0
    delta: int = 0  # 白盒 - 黑盒（按工具数）


class ContrastReport(BaseModel):
    """对比实验报告（P1B-3 核心交付物）。"""

    id: str  # contrast_YYYYMMDD_HHMMSS_xxxxxx
    config: ContrastConfig
    blackbox_metrics: Metrics = Field(default_factory=Metrics)  # 复用 v0.1 Metrics（黑盒轮）
    whitebox_metrics: Metrics = Field(default_factory=Metrics)  # 复用 v0.1 Metrics（白盒轮）
    per_tool: list[ContrastPerTool] = Field(default_factory=list)
    category_stats: list[ContrastCategoryStats] = Field(default_factory=list)
    miss_rate_blackbox: float = 0.0  # 黑盒漏检率（主口径：按工具数）
    miss_rate_whitebox: float = 0.0
    miss_rate_blackbox_by_sink: float = 0.0  # 备选口径：按 sink 数
    miss_rate_whitebox_by_sink: float = 0.0
    delta_discovered: int = 0  # 白盒多发现工具数
    seeds_aggregated: bool = False  # True 时 per_tool 为跨 seed 聚合结果
    generated_at: datetime = Field(default_factory=now_utc)
    schema_version: int = CONTRAST_SCHEMA_VERSION


# AttackRun 在类体中前向引用了后面定义的 Metrics，显式触发延迟解析。
AttackRun.model_rebuild()
