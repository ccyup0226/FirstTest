# FirstTest — RepoDoctor 🩺

> **零外部依赖、单文件可移植的 Git 仓库体检、密钥防泄漏与工程洞察脚本。**

只需要把 [`repo_doctor.py`](./repo_doctor.py) 复制到任意项目目录（或全局 PATH），无需 `pip install` 任何第三方库（纯 Python 3.9+ 标准库），即可在几百毫秒内完成代码库安全审计、复杂度分析、Git 风险热点识别，并一键输出终端可视化报告、交互式离线 HTML 仪表盘、Markdown 摘要、JSON 与 SARIF 2.1.0。

---

## 核心能力

| 模块 | 解决的实际痛点 |
| --- | --- |
| **密钥与凭据防泄漏** | 结合高置信度正则与 Shannon 信息熵检测 AWS / GitHub / OpenAI / Anthropic / Stripe / Slack / Google API Key、私钥、含密码的数据库 URL、JWT 及 `.env` / `.pem` / `id_rsa` 等敏感文件；**所有输出自动脱敏打码**，避免日志二次泄漏；内置占位符过滤与 `# repo-doctor: ignore` 行内忽略。 |
| **Pre-commit 门禁** | `--staged` 模式直接读取 Git 暂存区 Blob（`git show :path`），防止工作区与暂存区不一致导致漏检；支持 `--install-hook` 一键安装安全预提交钩子。 |
| **Python AST 静态分析** | 基于标准库 `ast` 计算 McCabe 圈复杂度、检测过长函数、过多参数、可变默认参数（`def f(x=[])`）、裸 `except:`、以及 `eval`/`exec`/`pickle.loads`/`subprocess(..., shell=True)` 等高危调用。 |
| **代码度量与去重** | 自动遵守 `.gitignore`，精准统计 40+ 语言的代码行 / 注释行（含 Python Docstring）/ 空行占比；通过文件大小分桶 + 流式 SHA-256 检测完全重复的文件与可回收空间；提取 `TODO`/`FIXME`/`HACK`/`BUG` 技术债清单；捕获残留的 Git 合并冲突标记（`<<<<<<<`）。 |
| **Git 工程洞察** | 统计近 16 周提交活跃度 Sparkline、贡献者分布与 **Bus Factor（巴士因子）**、基于 **变更频率 × 代码规模** 的高风险热点文件矩阵、过期分支，以及扫描 Git 历史对象库中的超大 Blob（`git cat-file --batch-check`）。 |
| **多格式报告与 CI 集成** | 支持彩色 ANSI 终端报告、零 CDN 离线交互式 **HTML 仪表盘**（深浅色切换 + 实时筛选）、**GitHub Markdown**（可直接写入 `$GITHUB_STEP_SUMMARY` 或 PR 评论）、**JSON** 以及 **SARIF 2.1.0**（可直接对接 GitHub Code Scanning）。 |

---

## 快速开始

### 1. 立即体检当前仓库

```bash
python3 repo_doctor.py .
```

### 2. 生成离线交互式 HTML 仪表盘 + Markdown + SARIF

```bash
python3 repo_doctor.py /path/to/your/repo \
  --html audit.html \
  --markdown audit.md \
  --sarif audit.sarif \
  --json audit.json
```

### 3. 安装 Git Pre-commit 密钥防泄漏钩子

```bash
# 安装到当前仓库的 .git/hooks/pre-commit（不会覆盖已有第三方钩子，除非显式加 --force）
python3 repo_doctor.py --install-hook

# 卸载 RepoDoctor 管理的钩子
python3 repo_doctor.py --uninstall-hook
```

### 4. 只扫描暂存区或相对分支的改动（CI / PR 极速模式）

```bash
# 仅审计即将提交的 Git 暂存区内容
python3 repo_doctor.py --staged --fail-on-secrets

# 仅审计相对 main 分支有改动的文件
python3 repo_doctor.py --diff origin/main --fail-on-secrets --fail-on-severity high
```

### 5. 查看全部内置规则 & 生成自定义配置文件

```bash
# 列出所有内置规则 ID、类别与级别
python3 repo_doctor.py --list-rules

# 在项目根目录生成 .repodoctor.json 模板
python3 repo_doctor.py --init-config
```

---

## 常用 CLI 参数与退出码

| 参数 | 说明 |
| --- | --- |
| `--staged` | 仅扫描 Git 暂存区（直接读取 index blob） |
| `--diff REF` | 仅扫描相对 `REF` 变更的文件 |
| `--format {terminal,json,markdown,sarif}` | 指定标准输出格式 |
| `--html FILE` / `--markdown FILE` / `--json FILE` / `--sarif FILE` | 导出对应格式的报告文件 |
| `--config FILE` | 指定自定义配置文件路径（默认自动读取 `.repodoctor.json`） |
| `--fail-on-secrets` | 发现任意密钥/凭据问题时以退出码 **`2`** 失败 |
| `--fail-on-severity {critical,high,medium,low}` | 存在达到或超过该级别的告警时以退出码 **`3`** 失败 |
| `--min-score N` | 综合健康分低于 `N` 时以退出码 **`4`** 失败 |
| `--no-color` | 禁用终端 ANSI 颜色（同时自动遵循 `NO_COLOR` 环境变量） |

---

## 项目配置（`.repodoctor.json`）与行内忽略

在仓库根目录放置 `.repodoctor.json` 即可自定义阈值、忽略路径或规则：

```json
{
  "max_file_lines": 800,
  "max_function_lines": 80,
  "max_complexity": 15,
  "ignore_paths": ["generated/*", "fixtures/*.json"],
  "disabled_rules": ["QUAL002"],
  "allowlist_patterns": ["MY_INTERNAL_TEST_TOKEN"]
}
```

对于确认为测试桩的单行代码，可在行尾添加注释抑制告警：

```python
DUMMY_KEY = "..."  # repo-doctor: ignore
```

---

## 运行测试

本仓库同样零外部依赖，直接使用 Python 内置 `unittest` 运行完整测试套件：

```bash
python3 -m unittest discover -s tests -v
```

---

## 仓库结构

```text
.
├── repo_doctor.py              # 核心单文件脚本（纯 Python 标准库）
├── tests/
│   └── test_repo_doctor.py     # 单元测试与 Git 集成测试
├── .github/workflows/ci.yml    # GitHub Actions 自动化测试与自检门禁
├── .repodoctor.json            # 项目自检配置示例
├── .gitignore
├── LICENSE                     # MIT License
└── README.md
```
