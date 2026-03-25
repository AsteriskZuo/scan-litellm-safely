# scan-litellm-safely — litellm 供应链攻击扫描工具

**[English Version](README.md)**

一个用 TypeScript 编写的本地安全扫描工具，用于检测你的机器上是否安装了被投毒的 `litellm` Python 包。

---

## 事件背景

### 什么是 litellm？

[litellm](https://github.com/BerriAI/litellm) 是一个非常流行的 Python 开源库（GitHub 30k+ stars），提供统一的 API 接口来调用 100+ 种 LLM（大语言模型），包括 OpenAI、Anthropic、Google Gemini、Azure 等。它被广泛用于 AI Agent 开发、LLM 编排和企业级 AI 应用中。

### 发生了什么？

**2025 年 3 月 24 日**，litellm 遭受了一次**严重的供应链攻击（Supply Chain Attack）**：

1. **攻击入口**：攻击者利用一个被入侵的 GitHub Action（Trivy 安全扫描工具），窃取了 litellm 项目存储在 GitHub Secrets 中的 PyPI 发布令牌 `PYPI_PUBLISH_PASSWORD`。

2. **投毒发布**：攻击者使用窃取的令牌，向 PyPI 发布了两个恶意版本：
   - `litellm==1.82.7`
   - `litellm==1.82.8`

3. **恶意载荷**：这两个版本包含一个文件 `litellm_init.pth`，这是一个 Python 的 `.pth` 文件。Python 会在启动时**自动加载**所有 site-packages 目录下的 `.pth` 文件——这意味着**即使你从未在代码中 `import litellm`，只要安装了这个包，恶意代码就会执行**。

4. **数据窃取**：该 `.pth` 文件中的恶意代码会：
   - 收集当前系统的**所有环境变量**（包括 API Key、数据库密码、云服务凭证等）
   - 将数据发送（exfiltrate）到攻击者控制的域名 `models.litellm.cloud`

### 影响范围

- 任何在 2025 年 3 月 24 日期间通过 `pip install litellm` 安装或升级的用户
- 依赖 litellm 的下游包的使用者（间接依赖）
- CI/CD 环境中自动安装最新版本的项目
- 使用了 litellm 的 Docker 镜像

### 相关 GitHub Issues

| Issue | 描述 |
|-------|------|
| [#24512](https://github.com/BerriAI/litellm/issues/24512) | 主安全报告 — 恶意 `.pth` 凭证窃取器（400+ 评论） |
| [#24515](https://github.com/BerriAI/litellm/issues/24515) | 恶意 `litellm_init.pth` 文件技术分析 |
| [#24517](https://github.com/BerriAI/litellm/issues/24517) | PyPI 已隔离 litellm |
| [#24518](https://github.com/BerriAI/litellm/issues/24518) | 完整攻击时间线和状态跟踪 |
| [#24542](https://github.com/BerriAI/litellm/issues/24542) | 迁移到 PyPI Trusted Publishers (OIDC) 以防止未来攻击 |

---

## 本工具功能

扫描覆盖以下 **7 个维度**：

| 阶段 | 检查内容 | 说明 |
|------|---------|------|
| 1 | **Python 环境发现** | 自动发现 system、pyenv、conda、pipx、venv、virtualenv、uv、homebrew 等所有 Python 环境 |
| 2 | **已安装包扫描** | 遍历每个环境的 site-packages，检查 litellm 版本号、元数据，以及其他包对 litellm 的间接依赖 |
| 3 | **项目依赖文件扫描** | 检查 requirements.txt、pyproject.toml、Pipfile、poetry.lock、uv.lock、setup.py 等文件中是否引用 litellm |
| 4 | **pip/uv 缓存扫描** | 检查 pip 和 uv 的缓存目录中是否存在受感染版本的下载归档 |
| 5 | **恶意 .pth 文件 (IOC)** | 在全系统范围搜索 `litellm_init.pth` 文件，并分析其内容是否包含恶意域名 |
| 6 | **运行中进程 & 网络指标** | 检查当前是否有 litellm 相关进程运行，以及是否存在到恶意域名的网络连接 |
| 7 | **Docker 镜像扫描** | 检查本地 Docker 镜像是否包含 litellm |

### 检测能力

- **直接依赖**：你的项目是否直接安装了 litellm
- **间接依赖**：其他已安装包是否将 litellm 作为传递依赖
- **全局安装**：系统级 Python 环境中的 litellm
- **局部安装**：项目级虚拟环境（venv、conda env）中的 litellm
- **IOC（入侵指标）**：恶意 `.pth` 文件、恶意域名连接

---

## 平台支持

| 平台 | 支持状态 | 说明 |
|------|---------|------|
| **macOS** | ✅ 完整支持 | 包含 Homebrew Python 检测、`lsof` 网络连接检查、macOS pip 缓存路径 |
| **Linux** | ✅ 支持 | 核心功能完整可用，跳过 macOS 专有检查项 |
| **Windows** | ❌ 不支持 | 工具依赖 Unix 命令（`find`、`which`、`ps aux`）和 Unix 文件路径约定（`/bin/python`），无法在 Windows 上运行 |

> **Windows 用户提示**：如需在 Windows 上扫描，可使用 WSL（Windows Subsystem for Linux）运行本工具，WSL 中的 Python 环境会被正常扫描。原生 Windows Python 环境（如 `C:\Python3\`、`%APPDATA%\` 下的 venv）暂不支持检测。

---

## 快速开始

### 前置要求

- Node.js >= 18
- macOS 或 Linux 操作系统（或 Windows WSL）

### 安装 & 编译

```bash
git clone <repo-url>
cd scan-litellm-safely
npm install
npm run build
```

### 运行扫描

```bash
# 扫描主目录（查找所有项目中的依赖文件 + 项目级 venv）
node dist/scanner.js ~

# 扫描指定目录
node dist/scanner.js /path/to/your/projects

# 不传参数则默认扫描用户主目录
node dist/scanner.js
```

### 退出码

| 退出码 | 含义 |
|--------|------|
| `0` | 安全 — 未发现问题或仅有 INFO 级别发现 |
| `1` | 警告 — 发现了 litellm 但不是已知受感染版本 |
| `2` | 危险 — 发现了受感染版本（v1.82.7 / v1.82.8）或恶意 IOC |
| `3` | 扫描器自身执行出错 |

---

## 扫描结果示例

```
╔══════════════════════════════════════════════════════════════════╗
║          litellm Supply Chain Attack Scanner v1.0               ║
║  Detects compromised litellm v1.82.7 / v1.82.8 installations   ║
║  CVE: PyPI supply chain attack — March 24, 2025                 ║
╚══════════════════════════════════════════════════════════════════╝

[1/7] Discovering Python environments...
  Found 5 Python environment(s):
    • System (python3) → /usr/bin/python3
    • pyenv (3.12.7) → /home/user/.pyenv/versions/3.12.7/bin/python
    ...

══════════════════════════════════════════════════════════════════
  SCAN RESULTS
══════════════════════════════════════════════════════════════════

  ✓ No litellm installations or indicators of compromise found.
  Your system appears clean.
```

扫描完成后会自动生成一份 JSON 格式的详细报告文件 `litellm-scan-report-<timestamp>.json`。

---

## 如果发现受感染版本

1. **立即断网** — 阻止进一步的数据泄露
2. **轮换所有凭证** — 受影响机器上的 API Key、Token、密码、环境变量中的敏感信息**全部视为已泄露**，必须轮换
3. **降级到安全版本** — `pip install litellm==1.82.6`（最后一个安全版本）
4. **删除恶意文件** — 搜索并删除所有 `litellm_init.pth` 文件
5. **审计日志** — 检查是否有到 `models.litellm.cloud` 的网络连接记录
6. **关注官方动态** — 跟踪 [GitHub Issue #24512](https://github.com/BerriAI/litellm/issues/24512) 获取最新修复信息

---

## 技术栈

- TypeScript + Node.js
- 零第三方运行时依赖（仅使用 Node.js 内置模块）

## License

ISC
