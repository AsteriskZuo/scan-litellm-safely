#!/usr/bin/env node
/**
 * litellm Supply Chain Attack Scanner
 *
 * Scans the local machine for any installations of the compromised litellm package.
 * On March 24, 2025, litellm v1.82.7 and v1.82.8 were published to PyPI with a
 * malicious `litellm_init.pth` credential stealer that exfiltrates data to
 * models.litellm.cloud.
 *
 * This tool checks:
 *  1. All Python environments (global, venv, conda, pyenv, pipx, etc.)
 *  2. Direct and indirect (transitive) dependency usage
 *  3. Project config files (requirements.txt, pyproject.toml, Pipfile, setup.py/cfg)
 *  4. The malicious .pth file indicator of compromise (IOC)
 *  5. Pip cache for compromised downloads
 *  6. Running processes using litellm
 */
export {};
//# sourceMappingURL=scanner.d.ts.map