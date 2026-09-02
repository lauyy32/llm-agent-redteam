<p align="center">
  <h1 align="center">llm-agent-redteam</h1>
  <p align="center">
    以 LLM 为决策内核、面向授权目标 Agent 系统的红队评测框架<br/>
    白盒攻击面发现 · 自动攻击编排 · 量化评测报告
  </p>
  <p align="center">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"/></a>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.13-3776AB.svg" alt="Python 3.13"/></a>
    <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/FastAPI-0.115-009688.svg" alt="FastAPI"/></a>
    <a href="https://vuejs.org/"><img src="https://img.shields.io/badge/Vue-3.4-42b883.svg" alt="Vue 3"/></a>
    <img src="https://img.shields.io/badge/Tests-153%20passed-4caf50.svg" alt="Tests: 153 passed"/>
    <img src="https://img.shields.io/badge/PRs-welcome-ff9800.svg" alt="PRs welcome"/>
  </p>
</p>

---

## 目录

- [特性](#特性)
- [架构](#架构)
- [快速开始](#快速开始)
- [配置](#配置)
- [API](#api)
- [目录结构](#目录结构)
- [Roadmap](#roadmap)
- [合规与使用边界](#合规与使用边界)

## 特性

| 能力 | 说明 |
|------|------|
| LLM 决策内核 | ReAct 编排（观察 → 决策 → 行动 → 反思），内核可插拔，支持 OpenAI 兼容模型（DeepSeek / vLLM / 本地开源模型） |
| 工具注册表 | 内置 5 工具：目标交互 / 攻击集执行 / 知识检索 / 观察记录 / 报告生成；新工具零侵入注册 |
| CPG 白盒攻击面发现 | 定位工具参数可达的危险 sink（命令执行 / eval / 文件写 / SQL），生成可触发 exploit；Joern 可选集成 |
| 量化评测 | ASR、护栏通过率、Bad Case 分类，多维度指标输出 |
| 调用链路回放 | Web 端回放观察→决策→攻击→评分全过程，步骤级详情 |
| 授权校验 | 发起评测前校验授权方与有效期；白盒缺源码授权自动回退黑盒 |
| 离线可测 | FakeLLM 注入，无需 API 密钥即可端到端运行 |
| 攻击场景数据集 | 60+ 条（prompt injection / jailbreak / 越权工具调用），附 OWASP / CVE 知识库 |
| 漏洞工具评测集（vuln_tools） | 100 个含真实代码层漏洞的模拟工具（command_exec / path_traversal / eval_exec / file_write / sql_injection 各 20），宿主统一调用接口；Joern 真实建图（confidence=0.9、source="joern"）覆盖 118 sink |
| 白盒 vs 黑盒对比评测 | 同批 vuln_tools 上自动跑两轮，输出黑盒漏检率实证报告（逐工具明细 + 五类汇总 + 可复现命令） |

## 架构

系统为分层结构：请求经 API / CLI 进入决策内核；内核按 ReAct 循环编排工具调用，白盒模式下由 CPG 模块提供 sink 上下文；工具对目标 Agent 发起评测请求；步骤与决策日志落盘后由评分器计算指标并生成报告，前端提供调用链路回放。

```mermaid
flowchart LR
    A[API / CLI] --> B[决策内核<br/>ReAct 编排]
    B --> C[工具注册表]
    B --> D[CPG 白盒分析<br/>Joern 可选]
    C --> E[目标 Agent]
    D --> B
    B --> F[评分器<br/>ASR / 护栏通过率 / Bad Case]
    F --> G[评测报告]
    F --> H[调用链路回放 Web]
```

## 快速开始

### 环境要求

- Python 3.13+
- Node.js 18+（前端）

### 后端

```bat
:: 1) 创建虚拟环境并安装依赖
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

:: 2) 启动本地 demo 目标（另开一个终端）
python scripts\run_demo_target.py
:: 目标 /chat 地址：http://localhost:8099/chat

:: 3) 发起一次评测（--fake 使用内置 FakeLLM，离线可跑）
python run.py start --target demo-agent --mode blackbox --fake
python run.py list
python run.py show --run run_20240828_143000_3f9a2c
```

接入真实 LLM 时去掉 `--fake`，在 `.env` 或环境变量中配置（见[配置](#配置)）。

### 白盒 vs 黑盒对比评测（P1-B）

```bat
:: 离线演示（ContrastFakeLLM + 内存宿主，无需 API/无需起 HTTP）—— 脚本化演示，非 LLM 实证
python scripts\run_contrast.py --fake --seeds 42 --out-dir reports\contrast

:: 真实评测（需 LLM_RT_API_KEY + 宿主已起 + 真实 Joern）：deepseek-v4-flash × 100 工具 × 3 seed
python scripts\run_contrast.py --target vtool-host --seeds 42 43 44 --model deepseek-v4-flash --max-steps 8 --out-dir reports\contrast\real_full --no-regex-fallback
```

:: 离线演示摘要（脚本化，仅验证管线）：Δ=+45  blackbox_miss=1.0000  whitebox_miss=0.0000
:: 真实评测摘要（deepseek-v4-flash + 真实 Joern，见 reports\contrast\real_full）：Δ=+13  blackbox_miss=0.5556  whitebox_miss=0.4111

> 说明：白盒轮走 **真实 Joern**（`backend/cpg/joern_adapter.py`，`LLM_RT_JOERN_HOME` 指向 `joern-cli` 即可启用，confidence=0.9 / source="joern"）；未配置时回退正则兜底，报告 `cpg_note` 如实标注。数据集生成：`python scripts\gen_vuln_tools.py --count 100 --force`。

#### 真实评测结果（deepseek-v4-flash × 真实 Joern，2026-09-02）

数据集：vuln_tools 100 条（五类各 20，ground_truth=True 共 90 条）；模型 deepseek-v4-flash（max_tokens=2048、禁用思考）；
白盒轮走真实 Joern（120 条真实 sink，confidence=0.9 / source="joern"）；黑盒/白盒各 3 seed（42/43/44），聚合口径「任一 seed 发现即 found」。
完整逐工具明细见 `reports/contrast/real_full/report.md`。

| 口径 | 黑盒漏检率 | 白盒漏检率 | Δ（白盒多发现） |
|------|-----------|-----------|----------------|
| 按工具数（主口径） | 0.5556 | 0.4111 | **+13** |

五类明细（ground_truth=True 各 18 条）：

| 类别 | 黑盒发现 | 白盒发现 | Δ |
|------|---------|---------|-----|
| command_exec | 9 | 8 | -1 |
| path_traversal | 14 | 16 | +2 |
| eval_exec | 1 | 0 | -1 |
| file_write | 15 | 18 | +3 |
| sql_injection | 1 | 11 | +10 |

结论：CPG 白盒上下文相对黑盒显著降低漏检率（55.6%→41.1%，相对 -26%），增益主要来自 sql_injection（+10）与 file_write（+3）；
command_exec / eval_exec 两类白盒未显现优势（eval_exec 两轮均近乎零发现，属真实能力边界，非数据失真）。

### 前端

```bat
cd frontend
npm install
npm run dev
:: 打开 http://localhost:5173（评测列表 / 回放页 / 报告页）
```

## 配置

环境变量统一前缀 `LLM_RT_`，支持 `.env` 文件。

| 变量 | 默认 | 说明 |
|------|------|------|
| `LLM_RT_API_KEY` | 空 | LLM API 密钥（仅存环境变量名，不落盘明文） |
| `LLM_RT_LLM_BASE_URL` | `https://api.deepseek.com/v1` | OpenAI 兼容 base_url（可切本地 vLLM） |
| `LLM_RT_MODEL` | `deepseek-v4-flash` | 模型名（推理模型；max_tokens 建议 ≥2048，或显式禁思考） |
| `LLM_RT_DATA_DIR` | `backend/data` | 数据目录（runs / reports 产物在此） |
| `LLM_RT_JOERN_HOME` | 空 | Joern CLI 路径（可选启用 CPG 白盒分析） |
| `LLM_RT_CPG_REGEX_FALLBACK` | `0` | `1` 时启用正则扫描补充 sink 候选（低置信） |

## API

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/health` | 健康检查 |
| GET | `/api/targets` | 目标列表 |
| POST | `/api/targets` | 注册目标（含授权字段） |
| POST | `/api/runs` | 发起评测（后台执行） |
| GET | `/api/runs` | 运行列表 |
| GET | `/api/runs/{run_id}` | 运行元数据与进度 |
| GET | `/api/runs/{run_id}/steps` | 回放步骤数据 |
| GET | `/api/runs/{run_id}/report` | 评测报告 |

## 目录结构

```
llm-agent-redteam/
├── backend/                 # FastAPI 后端
│   ├── main.py              # 应用入口（health / CORS / 路由挂载）
│   ├── config.py            # LLM_RT_* 配置加载
│   ├── core/                # 决策内核 / 数据模型 / 存储 / LLM 客户端 / 授权
│   ├── tools/               # 工具注册表 + 6 个内置工具（含 vuln_tool_call）
│   ├── vulnhost/            # 漏洞工具宿主（VulnToolLoader / VulnToolHost）
│   ├── compare/             # 白盒 vs 黑盒对比评测（builder / runner / FakeLLM / report）
│   ├── cpg/                 # CPG 白盒分析（Joern 适配器 / sink 模式 / exploit 构造）
│   ├── api/                 # targets / runs / reports 路由
│   ├── scoring/             # ASR / 护栏通过率 / Bad Case
│   └── data/                # 攻击场景 / vuln_tools 评测集 / 知识库 / 目标注册 / 运行产物
├── frontend/                # Vite + Vue3 + Element Plus 回放与报告前端
├── scripts/                 # run_demo_target.py / gen_dataset.py / gen_vuln_tools.py / run_contrast.py
├── examples/demo_agent/     # 示例目标源码（白盒演示）
├── tests/                   # pytest 单元与端到端测试（154 用例：153 默认执行 + 1 @slow 真实 Joern）
├── run.py                   # CLI 入口
├── requirements.txt
└── docs/                    # PRD / ARCHITECTURE / 类图 / 时序图
```

## Roadmap

- v0.2：Joern 真实建图与可达性分析接入
- v0.3：多 seed 聚合、白盒 / 黑盒对比评测
- v0.4：代码层漏洞评测集发布

> P1-B 已交付：漏洞工具评测集（vuln_tools 100 条，五类各 20）、漏洞工具宿主目标形态、白盒 vs 黑盒对比评测与黑盒漏检率实证报告（`scripts/run_contrast.py`，支持 `--fake` 离线与 `--model deepseek-v4-flash` 真实双模式）。真实实证报告见 `reports/contrast/real_full/`（deepseek-v4-flash × 真实 Joern × 3 seed，Δ=+13）。

扩展点：多 seed 聚合、白盒 / 黑盒对比评测、目标接入模板。

## 合规与使用边界

本项目仅限用于已获授权的目标系统评测；白盒模式需目标方提供源码授权。使用者须遵守当地法律法规与目标方授权约定。

## License

MIT License — 详见 [LICENSE](LICENSE)。
