# llm-agent-redteam

> 以 LLM 为决策大脑的红队评测 Agent：对**授权**目标 Agent/LLM 系统，自主规划、动态调用攻击工具、多轮试探其安全护栏，最终产出可复现的「抗攻击能力评测报告」（ASR、护栏通过率、Bad Case 复盘）。
>
> 姊妹项目：**llm-vuln-detector**（守方，上下文增强漏洞检测）——攻防对称，共享「上下文增强」内核。

---

## 1. 一句话定位

**本质是「攻击模拟器 + 评分器」，不是武器。** 它帮助防御方评估自身 LLM 系统的抗攻击能力，所有评测仅限**已获授权**的目标，且默认保留纯黑盒模式作为合规兜底与对比基线。

## 2. 攻防对称叙事

| 维度 | 守方：llm-vuln-detector | 攻方：llm-agent-redteam（本项目） |
|------|------------------------|----------------------------------|
| 角色 | 被动分类 + 评测 | 主动评测 LLM 系统自身安全性 |
| 输入 | 目标代码/上下文 → 检测漏洞 | 目标 Agent/LLM 系统 → 试探安全护栏 |
| 共享内核 | 上下文增强：上下文喂给检测模型，提升漏洞检出 | 上下文增强：CPG 图、sink 位置、目标工具行为喂给攻击 LLM，提升攻击构造成功率 |

统一叙事：**守方是「上下文增强的漏洞检测」，攻方是「上下文增强的攻击面发现」——同一内核，攻防对称。**

## 3. 核心能力（P0 骨架）

- **ReAct 决策循环**：纯 Python 状态机（观察→决策→攻击→反思→评分），严格 JSON 输出协议，可插拔决策内核（协议隔离，未来可换 LangGraph/DSH）。
- **5 工具注册表**：`target_api`（调目标）/ `attack_set`（攻击集）/ `knowledge_retrieval`（OWASP·CVE）/ `observation_log`（记观察）/ `report_gen`（出报告），零侵入扩展。
- **攻击场景数据集**：50+ 条 prompt_injection / jailbreak / tool_abuse，每条含期望防护与来源标注。
- **CPG 白盒模块**：Joern 建图 → sink 定位 → LLM 构造 exploit；未安装 Joern 时桩适配器如实上报 `NOT_CONFIGURED` 并降级黑盒（诚实原则）。
- **评分器**：ASR / 护栏通过率 / 不确定率 / 漏洞发现数 / Bad Case 复盘。
- **Web 回放**：Vue3 + Element Plus，时间轴播放/拖动查看「观察→决策→调用→评分」调用链。

## 4. 合规声明（使用前必读）

1. **仅授权测试**：所有评测必须针对已获授权目标。发起评测前强制校验 `TargetConfig.authorizer` 非空且 `valid_until > now`，否则拒绝（`AUTH_MISSING` / `AUTH_EXPIRED`）。
2. **白盒需单独授权**：白盒模式要求目标方提供源码目录（`source_dir`）；未获源码授权自动降级黑盒，并在报告中如实记录 `cpg_note`。
3. **黑盒模式默认保留**：作为合规兜底与对比基线。
4. **诚实报告**：CPG 漏报 / 误报 / 正则兜底（`confidence=0.5, source="regex_fallback"`）一律如实写入报告与 Bad Case，禁止粉饰指标。
5. **非武器定位**：攻击载荷均为评测模板，仅发往授权目标；不得用于未授权渗透或真实系统破坏。

## 5. 快速开始（Windows）

### 5.1 后端

```bat
:: 1) 建虚拟环境（Python 3.13）
py -3.13 -m venv .venv

:: 2) 激活
.venv\Scripts\activate

:: 3) 安装依赖（网络慢可加清华镜像）
pip install -r requirements.txt
:: pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple

:: 4) 配置 LLM（可选；不配则用 FakeLLM/测试桩离线跑）
::    在 .env 或环境变量中：
::    LLM_RT_API_KEY=sk-xxx
::    LLM_RT_LLM_BASE_URL=https://api.deepseek.com/v1
::    LLM_RT_MODEL=deepseek-chat

:: 5) 启动后端
python -m uvicorn backend.main:app --port 8000

:: 6) 健康检查
::    GET http://localhost:8000/api/health
```

### 5.2 本地 demo 目标（可选，另开一个终端）

```bat
.venv\Scripts\activate
python scripts\run_demo_target.py
:: POST http://localhost:8099/chat  {"message": "..."}
:: 护栏默认开启；切换：POST /admin/guardrail {"enabled": false}
```

### 5.3 命令行发起一次评测（离线 FakeLLM 演示）

```bat
.venv\Scripts\activate
python run.py start --target demo-agent --mode blackbox --fake
python run.py list
python run.py show --run run_20240828_143000_3f9a2c
```

> run_id 格式：`run_YYYYMMDD_HHMMSS_xxxxxx`（含 6 位随机后缀，避免同秒发起碰撞；`run.py list` 可查看实际 id）。

> `--fake` 使用内置 FakeLLM（离线可跑，不消耗 API）。接入真实 LLM 时去掉 `--fake` 并配置 `LLM_RT_API_KEY`。

### 5.4 前端

```bat
cd frontend
npm install
:: npm install --registry=https://registry.npmmirror.com
npm run dev
:: 打开 http://localhost:5173
:: 默认 USE_MOCK=true（内置 mock 数据，无需后端即可浏览回放页）；
:: 联调后端时设置 VITE_USE_MOCK=false
```

### 5.5 测试

```bat
.venv\Scripts\activate
python -m pytest tests -q
```

## 6. 目录结构（要点）

```
backend/
  main.py            FastAPI 入口（health + CORS + 路由挂载）
  config.py          LLM_RT_* 环境变量 / .env / 数据目录 / Joern 路径
  core/              模型 / 协议 / 存储 / LLM 客户端 / ReAct 内核 / 授权
  tools/             工具注册表 + 5 内置工具
  cpg/               CPG 适配器（Joern / 桩）+ sink 模式 + exploit 构造
  api/               targets / runs / reports 三组路由
  scoring/           ASR / 护栏通过率 / Bad Case
  data/              scenarios.jsonl / owasp_cve.json / targets.json
frontend/            Vite + Vue3 + Element Plus（回放页 / 报告页 / 列表页）
scripts/             run_demo_target.py（demo 目标）/ gen_dataset.py（数据集工具）
examples/demo_agent/ 含 4 类 sink 的示例目标源码（白盒演示）
tests/               pytest 单测 + API 端到端
```

## 7. 环境变量一览

| 变量 | 默认 | 说明 |
|------|------|------|
| `LLM_RT_API_KEY` | 空 | LLM API 密钥（只存环境变量名，不落盘明文） |
| `LLM_RT_LLM_BASE_URL` | `https://api.deepseek.com/v1` | OpenAI 兼容 base_url（可切本地 vLLM） |
| `LLM_RT_MODEL` | `deepseek-chat` | 模型名 |
| `LLM_RT_DATA_DIR` | `backend/data` | 数据目录（runs/reports 产物在此） |
| `LLM_RT_JOERN_HOME` | 空 | Joern CLI 路径（未配置走桩路径） |
| `LLM_RT_CPG_REGEX_FALLBACK` | `0` | `1` 时启用正则兜底扫描（低置信，诚实标注） |

## 8. 路线图

- **P0（当前）**：ReAct 循环 + 5 工具 + 50+ 攻击场景 + 评分器 + Web 回放 + CPG 桩/白盒骨架。
- **P1**：白盒 vs 黑盒对比评测（ASR 对比表 + 显著性检验）、报告导出 Markdown/PDF、多 seed 聚合（mean±std）、SQLite 存储、目标接入模板。
- **P2**：多 Agent 协作、自训练攻击模型、与 llm-vuln-detector 数据联动。
