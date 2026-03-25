# scan-litellm-safely — litellm Supply Chain Attack Scanner

**[中文版本 (Chinese)](README.zh-CN.md)**

A TypeScript-based local security scanning tool to detect compromised `litellm` Python packages on your machine.

---

## Incident Background

### What is litellm?

[litellm](https://github.com/BerriAI/litellm) is a hugely popular Python open-source library (30k+ GitHub stars) that provides a unified API to call 100+ LLMs (Large Language Models) including OpenAI, Anthropic, Google Gemini, Azure, and more. It is widely used in AI agent development, LLM orchestration, and enterprise AI applications.

### What happened?

On **March 24, 2025**, litellm was hit by a **critical supply chain attack**:

1. **Attack vector**: Attackers exploited a compromised GitHub Action (Trivy security scanner) to exfiltrate the `PYPI_PUBLISH_PASSWORD` secret stored in litellm's GitHub repository.

2. **Malicious release**: Using the stolen PyPI token, the attackers published two poisoned versions:
   - `litellm==1.82.7`
   - `litellm==1.82.8`

3. **Payload**: Both versions contained a malicious file `litellm_init.pth`. Python automatically loads all `.pth` files from site-packages at startup — meaning **the malicious code executes even if you never `import litellm` in your code; simply having it installed is enough**.

4. **Data exfiltration**: The `.pth` file:
   - Harvests **all environment variables** from the system (API keys, database passwords, cloud credentials, etc.)
   - Sends them to the attacker-controlled domain `models.litellm.cloud`

### Who is affected?

- Anyone who ran `pip install litellm` or upgraded during March 24, 2025
- Users of downstream packages that depend on litellm (transitive dependencies)
- CI/CD pipelines that auto-install the latest version
- Docker images containing litellm

### Related GitHub Issues

| Issue | Description |
|-------|-------------|
| [#24512](https://github.com/BerriAI/litellm/issues/24512) | Primary security report — malicious `.pth` credential stealer (400+ comments) |
| [#24515](https://github.com/BerriAI/litellm/issues/24515) | Technical analysis of the malicious `litellm_init.pth` file |
| [#24517](https://github.com/BerriAI/litellm/issues/24517) | PyPI quarantined litellm |
| [#24518](https://github.com/BerriAI/litellm/issues/24518) | Full attack timeline and status tracking |
| [#24542](https://github.com/BerriAI/litellm/issues/24542) | Migration to PyPI Trusted Publishers (OIDC) to prevent future attacks |

---

## Features

The scanner covers **7 dimensions**:

| Phase | Check | Description |
|-------|-------|-------------|
| 1 | **Python Environment Discovery** | Auto-discovers system, pyenv, conda, pipx, venv, virtualenv, uv, homebrew and other Python environments |
| 2 | **Installed Package Scan** | Walks each environment's site-packages to check litellm version, metadata, and transitive dependencies |
| 3 | **Project Dependency File Scan** | Checks requirements.txt, pyproject.toml, Pipfile, poetry.lock, uv.lock, setup.py, etc. for litellm references |
| 4 | **pip/uv Cache Scan** | Inspects pip and uv cache directories for downloaded compromised versions |
| 5 | **Malicious .pth File (IOC)** | System-wide search for `litellm_init.pth` and analysis of its contents for the malicious domain |
| 6 | **Running Processes & Network IOC** | Checks for litellm-related processes and active network connections to the malicious domain |
| 7 | **Docker Image Scan** | Scans local Docker images for litellm references |

### Detection Coverage

- **Direct dependencies** — Is litellm directly installed in your project?
- **Indirect dependencies** — Do other installed packages pull in litellm as a transitive dependency?
- **Global installs** — litellm in system-level Python environments
- **Local installs** — litellm in project-level virtual environments (venv, conda env)
- **IOC (Indicators of Compromise)** — Malicious `.pth` files, connections to malicious domains

---

## Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| **macOS** | ✅ Full support | Includes Homebrew Python detection, `lsof` network checks, macOS pip cache paths |
| **Linux** | ✅ Supported | Core functionality fully available; macOS-specific checks are skipped |
| **Windows** | ❌ Not supported | The tool relies on Unix commands (`find`, `which`, `ps aux`) and Unix path conventions (`/bin/python`) |

> **Windows users**: You can run this tool inside WSL (Windows Subsystem for Linux). Python environments within WSL will be scanned normally. Native Windows Python environments (e.g., `C:\Python3\`, venvs under `%APPDATA%\`) are not supported.

---

## Quick Start

### Prerequisites

- Node.js >= 18
- macOS or Linux (or Windows WSL)

### Install & Build

```bash
git clone <repo-url>
cd scan-litellm-safely
npm install
npm run build
```

### Run the Scanner

```bash
# Scan home directory (finds all project dependency files + project-level venvs)
node dist/scanner.js ~

# Scan a specific directory
node dist/scanner.js /path/to/your/projects

# No argument defaults to the home directory
node dist/scanner.js
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Clean — no issues found, or INFO-level findings only |
| `1` | Warning — litellm found but not a known compromised version |
| `2` | Danger — compromised version (v1.82.7 / v1.82.8) or malicious IOC detected |
| `3` | Scanner execution error |

---

## Example Output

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

A detailed JSON report file `litellm-scan-report-<timestamp>.json` is automatically generated after each scan.

---

## If a Compromised Version Is Found

1. **Disconnect from the network immediately** — prevent further data exfiltration
2. **Rotate ALL credentials** — treat every API key, token, password, and sensitive env var on affected machines as compromised
3. **Downgrade to a safe version** — `pip install litellm==1.82.6` (last known safe version)
4. **Delete malicious files** — find and remove all `litellm_init.pth` files
5. **Audit logs** — check for network connections to `models.litellm.cloud`
6. **Follow official updates** — track [GitHub Issue #24512](https://github.com/BerriAI/litellm/issues/24512) for the latest remediation info

---

## Tech Stack

- TypeScript + Node.js
- Zero third-party runtime dependencies (uses only Node.js built-in modules)

## License

ISC
