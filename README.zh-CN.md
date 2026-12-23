# mcp-skill-gate

[English](README.md) | 简体中文

**面向 MCP Servers 与 `SKILL.md` Agent Skills 的零配置静态检查、触发冲突检测、确定性磁带回放与回归对比门禁工具。**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Status: v0.1.0 Alpha](https://img.shields.io/badge/version-0.1.0-purple.svg)](CHANGELOG.md)

在代码合入 `main` 之前捕获损坏的 `SKILL.md` frontmatter、缺少类型或缺少防护的 MCP 工具、成对的触发词冲突、静默的技能路由回归，以及异常的 token / 成本飙升——Layer 0 检查与确定性 JSONL 磁带回放全程**无需 API Key**。

---

## 架构概览

```text
                ┌──────────────────────────┐
  SKILL.md ───► │  Layer 0: 静态审计        │ ──► findings、触发冲突、SARIF / HTML
  MCP tools ──► │  (lint & conflict.py)    │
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

本地以可编辑模式安装：

```bash
git clone https://github.com/xiaoyuCR7/mcp-skill-gate.git
cd mcp-skill-gate
pip install -e ".[dev]"
```

运行零 API Key 演示（在 1 秒内依次执行 Layer 0 静态检查、示例 YAML 评测套件，以及基线与候选结果的回归对比）：

```bash
mcp-skill-gate demo --no-color
```

也可以分步单独运行：

```bash
# 1. Layer 0 静态检查与触发词冲突检测
mcp-skill-gate lint ./examples/demo_skills --format terminal

# 2. 录制并严格回放确定性 JSONL 磁带
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode record
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode strict --fail-on-failure

# 3. 对比基线与候选报告，对回归或成本涨幅进行门禁拦截
mcp-skill-gate diff examples/eval_suite/baseline.json examples/eval_suite/candidate.json \
  --max-cost-delta-pct 20 --fail-on-regression
```

`lint`、`eval` 与 `diff` 均支持以下 `--format` 输出格式：
- `terminal` — 清晰的 ANSI 终端汇总表（支持 `--no-color`）
- `json` — 确定性、机器可读的 JSON
- `pr-comment` — 可直接贴入 GitHub PR 的 Markdown 表格评论
- `junit` — 适用于通用 CI 系统的 JUnit XML
- `sarif` — 适用于 GitHub Code Scanning 的 SARIF 2.1.0
- `html` — 零依赖单文件报告（内联 SVG 条形图，自适应明暗主题，零 `<script>`、零 CDN）

---

## CLI 输出示例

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

### `mcp-skill-gate eval --mode strict`（实测输出）

```text
mcp-skill-gate Eval Suite: demo-skills-eval  [PASS]
Backend: cassette:strict  |  Duration: 1.7 ms
Cases: 4/4 passed  |  Precision: 1.00  Recall: 1.00  F1: 1.00  FPR: 0.00
Tool Acc: 1.00  |  Steps: 4  Tokens: 210  Cost: $0.000290

CASE                     STATUS   CLS  SKILL                TOOLS                              COST
------------------------ -------- ---- -------------------- ---------------------------- ----------
invoice-extract-positiv  PASS     TP   invoice-extractor    —                            $ 0.000076
pdf-merge-positive       PASS     TP   pdf-editor           search_pdf_documents         $ 0.000088
invoice-lookup-id        PASS     TP   —                    invoice_lookup               $ 0.000072
distractor-weather       PASS     TN   —                    —                            $ 0.000054
```

---

## GitHub Action 用法

在任意仓库中直接引用内置复合 Action `action.yml`：

```yaml
name: Skill & MCP Gate
on: [pull_request]

jobs:
  eval-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xiaoyuCR7/mcp-skill-gate@v0.1.0
        with:
          command: lint
          target: .
          format: sarif
          output: mcp-skill-gate.sarif
          fail-on: error
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-skill-gate.sarif
```

---

## 路线图

### `v0.1.0` 已上线
- Layer 0 静态检查（`SKILL.md`、Python / JSON MCP 工具 schema、Jaccard + TF-IDF 触发冲突检测）
- 无 Pydantic 的轻量 YAML 评测套件加载与校验器（`spec.py`）
- 追加写入式 JSONL 磁带录制与回放器（`cassette.py`），支持规范化 JSON SHA-256 指纹与字段级漂移提示
- 确定性 `OfflineHeuristicBackend`、`CassetteBackend` 与可插拔 `RunnerBackend` 协议（`evaluator.py`）
- 基线与候选报告回归对比门禁（`diff.py`），支持 `--fail-on-regression` 与 `--max-cost-delta-pct`
- 报告器：`terminal`、`json`、`pr-comment`、`junit`、`sarif`、`html`（明暗主题、内联 SVG、零 JS / 零 CDN）
- 复合 `action.yml` 与内置 `examples/` 示例套件

### `v0.2.0` 计划中
- 内置 OpenAI、Anthropic 与实时 MCP stdio/HTTP 服务端的 `RunnerBackend` 适配器（支持直接录制到 JSONL 磁带）
- 可选依赖（`[embeddings]`）的向量语义冲突评分
- `mcp-skill-gate init` 脚手架初始化命令

---

## 贡献与安全

- 本地开发环境与提交前检查请参见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 安全漏洞上报流程请参见 [SECURITY.md](SECURITY.md)。
- 版本变更记录请参见 [CHANGELOG.md](CHANGELOG.md)。

## 开源协议

[MIT](LICENSE) &copy; 2026 Evan A. Xiong (`xiaoyuCR7`).

## 规范支持（2026 年底）

- **MCP（`2026-07-28`）**：校验 `title`、`outputSchema`（非 `null` 对象）、`x-mcp-header`、`annotations` 冲突（`readOnlyHint` 与 `destructiveHint`）、推荐的零参数 `{"type": "object", "additionalProperties": false}` 输入 schema、已弃用的 `HTTP+SSE` 传输用法（建议使用 Streamable HTTP），以及 `server.json` Registry 清单。
- **Agent Skills（`SKILL.md` / `agentskills.io`）**：校验 `name`（`<= 64` 字符且与父目录同名）、`description`（`<= 1024` 字符）、`compatibility`（`<= 500` 字符）、`metadata` 映射、扩展布尔字段（`disable-model-invocation`、`user-invocable`），并跳过 `[Title](URL)` 等 Markdown 模板占位链接。
- **目录过滤**：目录级 MCP 扫描默认跳过 `tests/`、`test/`、`snapshots/` 与 `__snapshots__/` 下的 JSON 测试快照文件，避免快照与正式工具定义产生误报冲突。
