# mcp-skill-gate

[English](README.md) | 简体中文

**面向 MCP Servers 与 `SKILL.md` Agent Skills 的零配置静态检查、安全扫描、上下文 Token 审计、触发冲突检测、确定性磁带回放与回归对比门禁工具。**

[![CI](https://github.com/xiaoyuCR7/mcp-skill-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/xiaoyuCR7/mcp-skill-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Status: v0.1.0](https://img.shields.io/badge/version-0.1.0-purple.svg)](CHANGELOG.md)
[![Runtime Deps: PyYAML Only](https://img.shields.io/badge/runtime-PyYAML%20only-green.svg)](pyproject.toml)

![mcp-skill-gate 终端演示](docs/assets/terminal-demo.svg)

在代码合入 `main` 之前捕获损坏的 `SKILL.md` frontmatter、缺少类型或缺少防护的 MCP 工具、**工具投毒 / 隐藏 Unicode / 明文密钥泄漏**、**上下文 Token 膨胀**、成对的触发词冲突、静默的技能路由回归，以及异常的 token / 成本飙升——Layer 0 检查与确定性 JSONL 磁带回放全程**无需 API Key**。

---

## 为什么选择 `mcp-skill-gate`？

- **统一的 MCP + `SKILL.md` + 客户端配置门禁**：一次扫描覆盖 Python MCP、TypeScript/JavaScript MCP、JSON 工具清单、`server.json`、`mcpServers` 客户端配置（`.mcp.json`、`claude_desktop_config.json`、`.cursor/mcp.json`）与 `SKILL.md` 技能文件。
- **内置静态安全扫描（共 51 条规则）**：检测 Trojan-Source 双向控制/零宽/Tag 块隐藏字符、`<IMPORTANT>`/提示词覆盖投毒、跨工具劫持、凭据外泄指令、`curl | sh` 管道执行、过宽 `allowed-tools`、配置明文密钥与未锁定版本的 `npx`/`uvx` 包。
- **3 秒本机体检（`--installed`）**：一条命令一键审计 `~/.claude/skills`、`~/.codex/skills`、`~/.cursor/skills`、`~/.agents/skills` 以及项目/桌面端 MCP 配置。
- **上下文 Token 占用与预算门禁**：估算工具与技能常驻目录 token 消耗，输出最重 Top 5 排行榜，并支持 `--max-catalog-tokens` 硬门禁。
- **跨实体触发词冲突检测**：基于 Jaccard + TF-IDF 余弦相似度（支持英文词元与中文/CJK 双字切片），默认按服务/包根目录隔离检测 skill–skill、tool–tool 与 skill–tool 重叠。
- **带漂移校验的确定性 CI 回放**：可将 OpenAI / Anthropic 兼容接口的真实响应录制为追加写入式 JSONL 磁带（含 `catalog_sha` 定义哈希），在无 Key 的 CI 中严格离线回放。
- **零重型运行时依赖**：仅依赖 Python 标准库 + `PyYAML`，无需 Pydantic、无需 Node 运行时、无外部 CDN，HTML 报告零 `<script>`。

---

## 架构概览

```text
                ┌──────────────────────────┐
  SKILL.md ───► │  Layer 0: 静态审计        │ ──► findings、安全告警、触发冲突、
  MCP tools ──► │  (lint、security、budget  │     token 占用、SARIF / HTML
  .mcp.json ──► │   & conflict.py)         │
                └──────────────────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
  skill-eval    │  Layer 1: 评测与回放      │ ──► 精确率/召回率/F1、工具准确率、
  .yaml     ──► │  (spec + cassette +      │     参数断言、步数与成本预算 (JSON/JUnit)
                │   evaluator.py)          │
                └──────────────────────────┘
                             │
                  baseline.json vs candidate.json
                             ▼
                ┌──────────────────────────┐
                │  回归对比门禁             │ ──► PASS / REGRESSION + PR 评论
                │  (diff.py)               │     失败或成本超阈值时退出码为 1
                └──────────────────────────┘
```

---

## 快速开始

发布至 PyPI 后，可直接通过 `uvx` 运行或使用 `pip` 安装：

```bash
uvx mcp-skill-gate lint --installed
# 或
pip install mcp-skill-gate
```

也可以从源码以可编辑模式安装：

```bash
git clone https://github.com/xiaoyuCR7/mcp-skill-gate.git
cd mcp-skill-gate
pip install -e ".[dev]"
```

运行零 API Key 演示（演示数据已内置到包内，从 wheel 独立安装也可直接运行）：

```bash
mcp-skill-gate demo --no-color
```

也可以分步单独运行：

```bash
# 0. 生成默认配置文件 .mcp-skill-gate.yaml
mcp-skill-gate init

# 1. Layer 0 静态、安全与 Token 预算检查（默认扫描当前目录 `.`）
mcp-skill-gate lint --max-catalog-tokens 8000 --fail-on error

# 2. 一键审计本机已安装的 Claude Code / Codex / Cursor 技能与 MCP 配置
mcp-skill-gate lint --installed

# 3. 查询全部 51 条内置规则（完整手册见 docs/RULES.md）
mcp-skill-gate rules --category security
mcp-skill-gate rules --rule SEC_TOOL_POISONING

# 4. 基线抑制（增量接入 CI）
mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json
mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error

# 5. 录制并严格回放确定性 JSONL 磁带
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode record
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode strict --fail-on-failure

# 6. 对比基线与候选报告，对回归或成本涨幅进行门禁拦截
mcp-skill-gate diff examples/eval_suite/baseline.json examples/eval_suite/candidate.json \
  --max-cost-delta-pct 20 --fail-on-regression
```

`lint`、`eval` 与 `diff` 均支持以下 `--format` 输出格式：
- `terminal` — 清晰的 ANSI 终端汇总表（支持 `--no-color`、按 `--fail-on` 显示状态、展示上下文 Token 占用与基线抑制数）
- `json` — 确定性、机器可读的 JSON（含 `token_budget` 明细）
- `pr-comment` — 可直接贴入 GitHub PR 的 Markdown 表格评论（自动转义 `|` 与换行）
- `junit` — 适用于通用 CI 系统的 JUnit XML
- `sarif` — 适用于 GitHub Code Scanning 的 SARIF 2.1.0（含 `partialFingerprints`、`fullDescription` 与指向 `docs/RULES.md` 的 `helpUri`）
- `html` — 零依赖单文件报告（内联 SVG 条形图，自适应明暗主题，零 `<script>`、零 CDN）

---

## CLI 输出示例

### `mcp-skill-gate eval --mode strict`（实测输出）

```text
mcp-skill-gate Eval Suite: demo-skills-eval  [PASS]
Backend: cassette:strict  |  Duration: 4.1 ms
Cases: 4/4 passed  |  Precision: 1.00  Recall: 1.00  F1: 1.00  FPR: 0.00
Tool Acc: 1.00  |  Steps: 4  Tokens: 210  Cost: $0.000290

CASE                      STATUS   CLS  SKILL                TOOLS                              COST
------------------------- -------- ---- -------------------- ---------------------------- ----------
invoice-extract-positive  PASS     TP   invoice-extractor    —                            $ 0.000076
pdf-merge-positive        PASS     TP   pdf-editor           search_pdf_documents         $ 0.000088
invoice-lookup-id         PASS     TP   —                    invoice_lookup               $ 0.000072
distractor-weather        PASS     TN   —                    —                            $ 0.000054
```

### `mcp-skill-gate diff`（实测输出）

```text
mcp-skill-gate Regression Diff (eval)  [REGRESSION]
Baseline: baseline.json  ->  Candidate: candidate.json
New failures: 1  |  New passes: 0  |  Routing changes: 1  |  Arg mutations: 0
Steps: 6 -> 8 (+2)  |  Tokens: 236 -> 318 (+82)
Cost:  $0.000332 -> $0.000462 (+0.000130 (+39.2%))

Gate Verdict Reasons:
  - 1 newly failing case(s): pdf-merge-positive
  - Cost delta +39.2% exceeds max threshold +20.0%

Routing Changes:
  ~ pdf-merge-positive [skill]: 'pdf-editor' -> 'pdf-toolkit'
```

---

## 规则手册与安全覆盖

全部 **51 条内置规则**见 [`docs/RULES.md`](docs/RULES.md) 或执行 `mcp-skill-gate rules` 查看：

- **安全扫描（`SEC_*`、`MCP_CONFIG_HARDCODED_SECRET`、`MCP_CONFIG_UNPINNED_NPX`）**：Trojan-Source 双向控制/零宽/Tag 块隐藏字符、`<IMPORTANT>`/`<SYSTEM>` 工具投毒、提示词覆盖与隐瞒指令、跨工具劫持、凭据外泄指令（`~/.ssh`、`~/.aws/credentials`、`.env` + 网络/编码动作）、`curl | sh` 管道执行、过宽 `allowed-tools`（`*`、`Bash(*)`）、`mcpServers.env` 明文密钥以及未固定版本的 `npx`/`uvx` 命令。
- **MCP（`2026-07-28`）**：校验 `title`、`outputSchema`（非 `null` 对象）、`x-mcp-header`、`annotations` 冲突（`readOnlyHint` 与 `destructiveHint`，覆盖 Python `ToolAnnotations(...)` 与字典写法）、底层 `types.Tool(...)` 定义、推荐的零参数 `{"type": "object", "additionalProperties": false}` schema、已弃用的 `HTTP+SSE` 传输用法（Python 走 AST 检测、TS/JS 去注释后检测）、`mcpServers` 配置合法性与 SSE URL，以及 `server.json` Registry 清单。
- **Agent Skills（`SKILL.md` / `agentskills.io`）**：校验 `SKILL.md` 文件名大小写（`SKILL_INVALID_FILENAME`）、`name`（`<= 64` 字符且与父目录同名）、`description`（`<= 1024` 字符）、`compatibility`（`<= 500` 字符）、`metadata` 映射、扩展布尔字段（`disable-model-invocation`、`user-invocable`）、中英文边界提示词、URL 解码后的相对链接，并自动跳过行内代码链接与 `[Title](URL)` 等占位链接。
- **上下文预算（`MCP_BLOATED_TOOL_SCHEMA`、`MCP_SERVER_TOKEN_BLOAT`）**：估算中英文常驻目录 token，告警单工具膨胀（`> 800` tokens）与单服务膨胀（`> 8,000` tokens），并将超出 `--max-catalog-tokens` / `max_catalog_tokens` 设为 `ERROR`。
- **目录过滤与安全遍历**：默认跳过 `tests/`、`test/`、`__tests__/`、`snapshots/` 与 `__snapshots__/`；不跟随符号链接（`followlinks=False`）；单文件上限 2 MiB；完整保留 `.claude/skills/`、`.agents/skills/`、`.cursor/skills/` 等点号目录路径。

---

## 配置文件、基线抑制与实时录制

### `.mcp-skill-gate.yaml`（扫描根目录自动发现，或通过 `--config <path>` 指定）

```yaml
ignore_rules:
  - SKILL_MISSING_BOUNDARIES
ignore_paths:
  - "vendor/**"
  - "**/fixtures/**"
severity_overrides:
  MCP_SHORT_DESCRIPTION: info
collision_threshold:
  moderate_jaccard: 0.35
  high_jaccard: 0.55
cross_server_collisions: false
max_catalog_tokens: 12000
```

未知配置字段与非法阈值（`moderate > high`）会立即报错退出。默认按服务端/包根目录限定触发词冲突与重名工具检测范围，避免多服务 monorepo 与 `examples/` 目录产生跨服务误报。如需全局跨服务检测，可显式传入 `--cross-server-collisions`。

### 基线抑制（增量接入 CI）

```bash
# 1. 生成与行号无关的稳定指纹基线
mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json

# 2. CI 仅对新增问题返回非零退出码
mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error
```

### 实时录制评测（`eval --mode record`）

内置基于 Python 标准库 `urllib.request` 的零依赖 HTTP 后端，支持 OpenAI 与 Anthropic 兼容接口（API Key 仅从环境变量读取，绝不写入磁带）。内置常见模型参考单价自动估算 `cost_usd`（可通过 `--input-cost-per-1m` / `--output-cost-per-1m` 覆盖），磁带同时记录 `catalog_sha` 哈希，修改 `SKILL.md` 或工具 schema 后 `--mode strict` 会准确报告漂移：

```bash
export OPENAI_API_KEY="sk-..."
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --provider openai --model gpt-4o-mini \
  --cassette eval.cassette.jsonl --mode record

# CI 严格离线回放（无需 API Key）
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --provider openai --model gpt-4o-mini \
  --cassette eval.cassette.jsonl --mode strict --fail-on-failure
```

默认模型：`gpt-4o-mini`（OpenAI；对 `o1*`/`o3*`/`o4*`/`gpt-5*` 推理模型自动省略 `temperature`）与 `claude-sonnet-4-5`（Anthropic）。

---

## 集成方式：GitHub Action、`pre-commit` 与官方 Agent Skill

### GitHub Action（`action.yml`）

```yaml
name: Skill & MCP Gate
on: [pull_request]

jobs:
  eval-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xiaoyuCR7/mcp-skill-gate@main  # 发布 v0.1.0 tag 后可固定为 @v0.1.0
        with:
          command: lint
          target: .
          baseline: .mcp-skill-gate-baseline.json
          format: sarif
          output: mcp-skill-gate.sarif
          fail-on: error
          step-summary: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-skill-gate.sarif
```

同时支持 `config`、`cross-server-collisions`、`provider`、`model`、`cassette`、`mode`、`candidate`、`max-cost-delta-pct` 等输入参数，以及 `exit-code`、`report-path` 输出。所有输入均通过 `env:` 传入，避免 Shell 注入风险。

### `pre-commit`

在 `.pre-commit-config.yaml` 中加入：

```yaml
repos:
  - repo: https://github.com/xiaoyuCR7/mcp-skill-gate
    rev: main
    hooks:
      - id: mcp-skill-gate
```

### 官方 Agent Skill

仓库内置符合 `agentskills.io` 规范的官方技能 [`skills/mcp-skill-gate/SKILL.md`](skills/mcp-skill-gate/SKILL.md)，可让 Claude Code、Codex 与 Cursor 直接自动运行 `mcp-skill-gate lint`、`--installed`、`rules`、`eval` 与 `diff`。

---

## 外部开源仓库实测结果

| 仓库 | 语言 | 工具 / 技能数 | Findings | Collisions | 耗时 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `modelcontextprotocol/typescript-sdk`（全量，`5b47fd0`） | TypeScript + `SKILL.md` | 123 tools / 7 skills | 95 | 20 | 1905.0 ms |
| `modelcontextprotocol/servers`（`27190e1`） | TypeScript + Python + `SKILL.md` | 73 tools（54 TS, 19 Py）/ 11 skills | 64 | 34 | 871.5 ms |
| `modelcontextprotocol/python-sdk`（`examples/`，`528341b`） | Python | 159 tools | 100 | 58 | 338.4 ms |
| `PrefectHQ/fastmcp`（`examples/`，`786a4db`） | Python + `SKILL.md` | 162 tools / 2 skills | 40 | 26 | 291.1 ms |
| `anthropics/skills`（`719bc4d`） | `SKILL.md` | 20 skills | 16 | 0 | 661.3 ms |

---

## 路线图

### `v0.1.0` 与 `Unreleased` 已上线
- Layer 0 静态检查（`SKILL.md`、Python / TS / JS / JSON MCP 工具 schema、`server.json`、`mcpServers` 配置、ASCII + CJK 双字 Jaccard/TF-IDF 触发冲突检测）
- 静态安全扫描（隐藏 Unicode、工具投毒、跨工具劫持、凭据外泄、`curl | sh`、过宽 `allowed-tools`、明文密钥、未锁定 `npx`/`uvx`）
- 上下文 Token 占用榜单与 `--max-catalog-tokens` / `max_catalog_tokens` 预算门禁
- `mcp-skill-gate lint --installed` 本机体检、默认 `.` 路径、`mcp-skill-gate rules` 命令、[`docs/RULES.md`](docs/RULES.md) 与官方技能 [`skills/mcp-skill-gate/SKILL.md`](skills/mcp-skill-gate/SKILL.md)
- `.mcp-skill-gate.yaml` 配置、`mcp-skill-gate init`、基线抑制与 `.pre-commit-hooks.yaml`
- 无 Pydantic 的 YAML 评测套件加载器（`spec.py`）、带 `catalog_sha` 漂移检测的 JSONL 磁带（`cassette.py`）、OpenAI / Anthropic HTTP 录制后端（含参考定价估算）与回归对比门禁（`diff.py`）
- 报告器：`terminal`、`json`、`pr-comment`、`junit`、`sarif`（含 `partialFingerprints` 与 `helpUri`）、`html`（明暗主题、内联 SVG、零 JS / 零 CDN）
- 加固版复合 `action.yml`、包内嵌演示固件、多系统多 Python 版本 CI 矩阵及 PyPI Trusted Publishing 发版工作流

### `v0.2.0` 计划中
- 实时 MCP stdio/HTTP `RunnerBackend` 与 schema 内省适配器（免手写解析器即可覆盖 Go / Rust / Java MCP 服务）
- `mcp-skill-gate lint --fix` 安全自动修复（名称规范化、移除 `outputSchema: null`、补齐零参数 `additionalProperties: false`）
- 可选依赖（`[embeddings]`）的向量语义冲突评分

---

## 贡献与安全

- 本地开发环境与提交前检查请参见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 安全漏洞上报流程请参见 [SECURITY.md](SECURITY.md)。
- 版本变更记录请参见 [CHANGELOG.md](CHANGELOG.md)。

## 开源协议

[MIT](LICENSE) &copy; 2026 Evan A. Xiong (`xiaoyuCR7`).
