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
import { execSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
// ─── Constants ───────────────────────────────────────────────────────────────
const COMPROMISED_VERSIONS = ["1.82.7", "1.82.8"];
const MALICIOUS_PTH_FILE = "litellm_init.pth";
const MALICIOUS_DOMAIN = "models.litellm.cloud";
const PACKAGE_NAME = "litellm";
// ANSI colors
const RED = "\x1b[31m";
const YELLOW = "\x1b[33m";
const GREEN = "\x1b[32m";
const CYAN = "\x1b[36m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const RESET = "\x1b[0m";
// ─── Utility ─────────────────────────────────────────────────────────────────
function exec(cmd, timeout = 15000) {
    try {
        return execSync(cmd, {
            encoding: "utf-8",
            timeout,
            stdio: ["pipe", "pipe", "pipe"],
        }).trim();
    }
    catch {
        return null;
    }
}
function fileExists(p) {
    try {
        return fs.statSync(p).isFile();
    }
    catch {
        return false;
    }
}
function dirExists(p) {
    try {
        return fs.statSync(p).isDirectory();
    }
    catch {
        return false;
    }
}
function globDirs(pattern) {
    // Simple shell glob expansion
    const result = exec(`ls -d ${pattern} 2>/dev/null`);
    return result ? result.split("\n").filter(Boolean) : [];
}
function walkSitePackages(siteDir) {
    const findings = [];
    // Check for litellm installed package
    const litellmDir = path.join(siteDir, "litellm");
    const litellmDistInfoGlob = path.join(siteDir, "litellm-*.dist-info");
    const litellmEggInfoGlob = path.join(siteDir, "litellm-*.egg-info");
    if (dirExists(litellmDir)) {
        // Try to get version from metadata
        const distInfoDirs = globDirs(litellmDistInfoGlob);
        const eggInfoDirs = globDirs(litellmEggInfoGlob);
        const metaDirs = [...distInfoDirs, ...eggInfoDirs];
        let version = "unknown";
        for (const md of metaDirs) {
            const metaFile = path.join(md, "METADATA");
            const pkgInfoFile = path.join(md, "PKG-INFO");
            const f = fileExists(metaFile) ? metaFile : fileExists(pkgInfoFile) ? pkgInfoFile : null;
            if (f) {
                const content = fs.readFileSync(f, "utf-8");
                const match = content.match(/^Version:\s*(.+)$/m);
                if (match?.[1])
                    version = match[1].trim();
            }
        }
        const isCompromised = COMPROMISED_VERSIONS.includes(version);
        findings.push({
            severity: isCompromised ? "CRITICAL" : "WARNING",
            category: "Installed Package",
            message: isCompromised
                ? `COMPROMISED litellm v${version} found!`
                : `litellm v${version} installed (not a known compromised version, but review recommended)`,
            location: litellmDir,
        });
    }
    // Check for the malicious .pth file (IOC)
    const pthPath = path.join(siteDir, MALICIOUS_PTH_FILE);
    if (fileExists(pthPath)) {
        const content = fs.readFileSync(pthPath, "utf-8");
        const hasMaliciousDomain = content.includes(MALICIOUS_DOMAIN);
        findings.push({
            severity: "CRITICAL",
            category: "Malicious .pth File (IOC)",
            message: `Found ${MALICIOUS_PTH_FILE}${hasMaliciousDomain ? ` — contains reference to ${MALICIOUS_DOMAIN}` : ""}`,
            location: pthPath,
            details: content.substring(0, 500),
        });
    }
    // Check if litellm appears as transitive dependency via RECORD files of other packages
    try {
        const entries = fs.readdirSync(siteDir);
        for (const entry of entries) {
            if (!entry.startsWith("litellm") && entry.endsWith(".dist-info")) {
                const reqFile = path.join(siteDir, entry, "METADATA");
                if (fileExists(reqFile)) {
                    const meta = fs.readFileSync(reqFile, "utf-8");
                    if (/Requires-Dist:\s*litellm/i.test(meta)) {
                        findings.push({
                            severity: "INFO",
                            category: "Indirect Dependency",
                            message: `Package "${entry.replace(/.dist-info$/, "")}" depends on litellm`,
                            location: path.join(siteDir, entry),
                        });
                    }
                }
            }
        }
    }
    catch {
        // ignore read errors
    }
    return findings;
}
// ─── Python Environment Discovery ────────────────────────────────────────────
function discoverPythonEnvironments() {
    const envs = [];
    const seenPaths = new Set();
    function addEnv(env) {
        // Resolve real path to de-duplicate symlinks
        let real;
        try {
            real = fs.realpathSync(env.pythonPath);
        }
        catch {
            real = env.pythonPath;
        }
        if (!seenPaths.has(real)) {
            seenPaths.add(real);
            envs.push(env);
        }
    }
    // 1. System Python(s) from PATH
    for (const bin of ["python3", "python"]) {
        const p = exec(`which ${bin}`);
        if (p && fileExists(p)) {
            addEnv({ name: `System (${bin})`, pythonPath: p, type: "system" });
        }
    }
    // 2. Homebrew Python (macOS)
    if (process.platform === "darwin") {
        for (const brew of ["/opt/homebrew/bin/python3", "/usr/local/bin/python3"]) {
            if (fileExists(brew)) {
                addEnv({ name: `Homebrew (${brew})`, pythonPath: brew, type: "homebrew" });
            }
        }
    }
    // 3. pyenv versions
    const pyenvRoot = process.env.PYENV_ROOT || path.join(os.homedir(), ".pyenv");
    if (dirExists(path.join(pyenvRoot, "versions"))) {
        const versions = globDirs(path.join(pyenvRoot, "versions", "*", "bin", "python*"));
        for (const v of versions) {
            if (!v.includes("config") && fileExists(v)) {
                const versionName = v.split("/versions/")[1]?.split("/")[0] || "unknown";
                addEnv({ name: `pyenv (${versionName})`, pythonPath: v, type: "pyenv" });
            }
        }
    }
    // 4. Conda environments
    const condaPaths = [
        path.join(os.homedir(), "miniconda3"),
        path.join(os.homedir(), "anaconda3"),
        path.join(os.homedir(), "miniforge3"),
        path.join(os.homedir(), "mambaforge"),
        "/opt/conda",
        "/opt/miniconda3",
        "/opt/anaconda3",
    ];
    for (const condaBase of condaPaths) {
        const envsDir = path.join(condaBase, "envs");
        if (dirExists(envsDir)) {
            // base env
            const basePy = path.join(condaBase, "bin", "python");
            if (fileExists(basePy)) {
                addEnv({ name: `Conda base (${condaBase})`, pythonPath: basePy, type: "conda" });
            }
            // named envs
            try {
                for (const env of fs.readdirSync(envsDir)) {
                    const py = path.join(envsDir, env, "bin", "python");
                    if (fileExists(py)) {
                        addEnv({ name: `Conda (${env})`, pythonPath: py, type: "conda" });
                    }
                }
            }
            catch { /* ignore */ }
        }
    }
    // Also try conda info --envs
    const condaEnvsOutput = exec("conda info --envs 2>/dev/null");
    if (condaEnvsOutput) {
        for (const line of condaEnvsOutput.split("\n")) {
            if (line.startsWith("#") || !line.trim())
                continue;
            const envPath = line.replace(/\s*\*?\s*$/, "").split(/\s+/).pop();
            if (envPath && dirExists(envPath)) {
                const py = path.join(envPath, "bin", "python");
                if (fileExists(py)) {
                    const envName = path.basename(envPath);
                    addEnv({ name: `Conda (${envName})`, pythonPath: py, type: "conda" });
                }
            }
        }
    }
    // 5. pipx
    const pipxHome = process.env.PIPX_HOME || path.join(os.homedir(), ".local", "pipx");
    const pipxVenvs = path.join(pipxHome, "venvs");
    if (dirExists(pipxVenvs)) {
        try {
            for (const venv of fs.readdirSync(pipxVenvs)) {
                const py = path.join(pipxVenvs, venv, "bin", "python");
                if (fileExists(py)) {
                    addEnv({ name: `pipx (${venv})`, pythonPath: py, type: "pipx" });
                }
            }
        }
        catch { /* ignore */ }
    }
    // 6. Common venv / virtualenv directories in home and common project locations
    const homeDir = os.homedir();
    const venvCandidates = [
        path.join(homeDir, ".venv"),
        path.join(homeDir, "venv"),
        path.join(homeDir, ".virtualenvs"),
    ];
    // Also check virtualenvwrapper
    const workonHome = process.env.WORKON_HOME || path.join(homeDir, ".virtualenvs");
    if (dirExists(workonHome)) {
        try {
            for (const venv of fs.readdirSync(workonHome)) {
                const py = path.join(workonHome, venv, "bin", "python");
                if (fileExists(py)) {
                    addEnv({ name: `virtualenv (${venv})`, pythonPath: py, type: "venv" });
                }
            }
        }
        catch { /* ignore */ }
    }
    for (const candidate of venvCandidates) {
        const py = path.join(candidate, "bin", "python");
        if (fileExists(py)) {
            addEnv({ name: `venv (${candidate})`, pythonPath: py, type: "venv" });
        }
    }
    // 7. UV managed environments
    const uvDir = path.join(homeDir, ".local", "share", "uv");
    if (dirExists(uvDir)) {
        const uvPythons = globDirs(path.join(uvDir, "python", "*", "bin", "python*"));
        for (const p of uvPythons) {
            if (fileExists(p)) {
                addEnv({ name: `uv (${path.basename(path.dirname(path.dirname(p)))})`, pythonPath: p, type: "other" });
            }
        }
    }
    return envs;
}
// ─── Site-packages discovery for a Python env ────────────────────────────────
function getSitePackagesDirs(pythonPath) {
    const output = exec(`"${pythonPath}" -c "import site; print('\\n'.join(site.getsitepackages() + [site.getusersitepackages()]))" 2>/dev/null`);
    if (!output)
        return [];
    return output.split("\n").filter((d) => d && dirExists(d));
}
// ─── Project File Scanner ────────────────────────────────────────────────────
function scanProjectFiles(scanDir) {
    const findings = [];
    const configPatterns = [
        { glob: "**/requirements*.txt", name: "requirements.txt" },
        { glob: "**/pyproject.toml", name: "pyproject.toml" },
        { glob: "**/Pipfile", name: "Pipfile" },
        { glob: "**/Pipfile.lock", name: "Pipfile.lock" },
        { glob: "**/setup.py", name: "setup.py" },
        { glob: "**/setup.cfg", name: "setup.cfg" },
        { glob: "**/poetry.lock", name: "poetry.lock" },
        { glob: "**/uv.lock", name: "uv.lock" },
        { glob: "**/conda-env*.yml", name: "conda env yaml" },
        { glob: "**/environment.yml", name: "conda environment.yml" },
    ];
    for (const { glob, name } of configPatterns) {
        // Use find command — more reliable than JS glob
        const result = exec(`find "${scanDir}" -maxdepth 5 -path '*/node_modules' -prune -o -path '*/.git' -prune -o -name "${glob.replace("**/", "")}" -print 2>/dev/null`, 30000);
        if (!result)
            continue;
        for (const filePath of result.split("\n").filter(Boolean)) {
            try {
                const content = fs.readFileSync(filePath, "utf-8");
                // Use a regex that catches litellm in dependency specs
                const litellmRegex = /\blitellm\b/gi;
                if (litellmRegex.test(content)) {
                    // Try to extract version info
                    const versionMatch = content.match(/litellm[=<>~!]=*\s*([0-9][0-9.]*)/i);
                    const versionInfo = versionMatch ? ` (pinned: ${versionMatch[1]})` : "";
                    const isCompromisedPin = versionMatch?.[1]
                        ? COMPROMISED_VERSIONS.some((v) => versionMatch[1].startsWith(v))
                        : false;
                    findings.push({
                        severity: isCompromisedPin ? "CRITICAL" : "WARNING",
                        category: `Project Config (${name})`,
                        message: isCompromisedPin
                            ? `Dependency file pins to COMPROMISED version${versionInfo}`
                            : `litellm referenced in dependency file${versionInfo}`,
                        location: filePath,
                    });
                }
            }
            catch {
                // skip unreadable files
            }
        }
    }
    return findings;
}
// ─── Pip cache scanner ──────────────────────────────────────────────────────
function scanPipCache() {
    const findings = [];
    const cacheDirs = [
        path.join(os.homedir(), "Library", "Caches", "pip"), // macOS
        path.join(os.homedir(), ".cache", "pip"), // Linux
    ];
    for (const cacheDir of cacheDirs) {
        if (!dirExists(cacheDir))
            continue;
        const result = exec(`find "${cacheDir}" -name "litellm*" -type f 2>/dev/null`, 20000);
        if (!result)
            continue;
        for (const f of result.split("\n").filter(Boolean)) {
            const isCompromised = COMPROMISED_VERSIONS.some((v) => f.includes(v));
            findings.push({
                severity: isCompromised ? "CRITICAL" : "INFO",
                category: "Pip Cache",
                message: isCompromised
                    ? `Compromised litellm version cached: ${path.basename(f)}`
                    : `litellm cached: ${path.basename(f)}`,
                location: f,
            });
        }
    }
    // Also check uv cache
    const uvCacheDir = path.join(os.homedir(), ".cache", "uv");
    if (dirExists(uvCacheDir)) {
        const result = exec(`find "${uvCacheDir}" -name "litellm*" -type f 2>/dev/null`, 20000);
        if (result) {
            for (const f of result.split("\n").filter(Boolean)) {
                const isCompromised = COMPROMISED_VERSIONS.some((v) => f.includes(v));
                findings.push({
                    severity: isCompromised ? "CRITICAL" : "INFO",
                    category: "UV Cache",
                    message: isCompromised
                        ? `Compromised litellm version in UV cache: ${path.basename(f)}`
                        : `litellm in UV cache: ${path.basename(f)}`,
                    location: f,
                });
            }
        }
    }
    return findings;
}
// ─── Process scanner ────────────────────────────────────────────────────────
function scanRunningProcesses() {
    const findings = [];
    const psOutput = exec("ps aux 2>/dev/null");
    if (!psOutput)
        return findings;
    for (const line of psOutput.split("\n")) {
        if (/litellm/i.test(line) && !line.includes("scan_litellm") && !line.includes("grep")) {
            findings.push({
                severity: "WARNING",
                category: "Running Process",
                message: "A running process references litellm",
                details: line.trim().substring(0, 200),
            });
        }
    }
    return findings;
}
// ─── Network IOC check ─────────────────────────────────────────────────────
function scanNetworkIOC() {
    const findings = [];
    // Check /etc/hosts for the malicious domain
    try {
        const hosts = fs.readFileSync("/etc/hosts", "utf-8");
        if (hosts.includes(MALICIOUS_DOMAIN)) {
            findings.push({
                severity: "INFO",
                category: "Network IOC",
                message: `${MALICIOUS_DOMAIN} found in /etc/hosts (may be a block entry — review manually)`,
                location: "/etc/hosts",
            });
        }
    }
    catch { /* skip */ }
    // Check DNS cache / recent connections
    if (process.platform === "darwin") {
        const lsof = exec(`lsof -i -n -P 2>/dev/null | grep -i litellm`);
        if (lsof) {
            findings.push({
                severity: "CRITICAL",
                category: "Network IOC",
                message: "Active network connection related to litellm detected!",
                details: lsof.substring(0, 500),
            });
        }
    }
    return findings;
}
// ─── Docker scanner ─────────────────────────────────────────────────────────
function scanDockerImages() {
    const findings = [];
    // Check if docker is available
    if (!exec("which docker"))
        return findings;
    const images = exec('docker images --format "{{.Repository}}:{{.Tag}}" 2>/dev/null');
    if (!images)
        return findings;
    for (const image of images.split("\n").filter(Boolean)) {
        if (/litellm/i.test(image)) {
            const isCompromised = COMPROMISED_VERSIONS.some((v) => image.includes(v));
            findings.push({
                severity: isCompromised ? "CRITICAL" : "WARNING",
                category: "Docker Image",
                message: `Docker image references litellm: ${image}`,
                location: image,
            });
        }
    }
    return findings;
}
// ─── .pth file global scan ──────────────────────────────────────────────────
function scanForMaliciousPthFiles() {
    const findings = [];
    // Search broadly for any litellm_init.pth files on the system
    const searchPaths = [
        "/usr/lib/python*",
        "/usr/local/lib/python*",
        path.join(os.homedir(), ".*"),
        "/opt",
    ];
    if (process.platform === "darwin") {
        searchPaths.push("/Library/Frameworks/Python.framework");
        searchPaths.push("/opt/homebrew/lib/python*");
    }
    for (const searchPath of searchPaths) {
        const result = exec(`find ${searchPath} -name "${MALICIOUS_PTH_FILE}" -type f 2>/dev/null`, 20000);
        if (!result)
            continue;
        for (const f of result.split("\n").filter(Boolean)) {
            const content = fs.readFileSync(f, "utf-8");
            findings.push({
                severity: "CRITICAL",
                category: "Malicious .pth File (IOC)",
                message: `Found ${MALICIOUS_PTH_FILE}`,
                location: f,
                details: content.substring(0, 500),
            });
        }
    }
    return findings;
}
// ─── Scan for local project venvs  ──────────────────────────────────────────
function discoverProjectVenvs(scanDir) {
    const envs = [];
    // Look for .venv/bin/python, venv/bin/python, .env/bin/python, env/bin/python in project trees
    const result = exec(`find "${scanDir}" -maxdepth 5 \\( -path '*/node_modules' -o -path '*/.git' \\) -prune -o \\( -name "pyvenv.cfg" \\) -print 2>/dev/null`, 30000);
    if (!result)
        return envs;
    for (const cfg of result.split("\n").filter(Boolean)) {
        const venvDir = path.dirname(cfg);
        const py = path.join(venvDir, "bin", "python");
        if (fileExists(py)) {
            envs.push({
                name: `Project venv (${venvDir})`,
                pythonPath: py,
                type: "venv",
            });
        }
    }
    return envs;
}
// ─── Main ────────────────────────────────────────────────────────────────────
function printBanner() {
    console.log(`
${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════════╗
║          litellm Supply Chain Attack Scanner v1.0               ║
║  Detects compromised litellm v1.82.7 / v1.82.8 installations   ║
║  CVE: PyPI supply chain attack — March 24, 2025                 ║
╚══════════════════════════════════════════════════════════════════╝${RESET}
`);
}
function formatFinding(f) {
    const icon = f.severity === "CRITICAL" ? `${RED}${BOLD}[CRITICAL]${RESET}`
        : f.severity === "WARNING" ? `${YELLOW}[WARNING]${RESET}`
            : `${DIM}[INFO]${RESET}`;
    let output = `  ${icon} ${BOLD}${f.category}${RESET}: ${f.message}`;
    if (f.location)
        output += `\n         ${DIM}Location: ${f.location}${RESET}`;
    if (f.details)
        output += `\n         ${DIM}Details: ${f.details.split("\n").join("\n                  ")}${RESET}`;
    return output;
}
async function main() {
    printBanner();
    const allFindings = [];
    const scanDir = process.argv[2] || os.homedir();
    console.log(`${CYAN}Scan target directory:${RESET} ${scanDir}`);
    console.log(`${CYAN}Scan time:${RESET} ${new Date().toISOString()}\n`);
    // ── Phase 1: Discover Python environments ──────────────────────────────
    console.log(`${BOLD}[1/7] Discovering Python environments...${RESET}`);
    const globalEnvs = discoverPythonEnvironments();
    const projectEnvs = discoverProjectVenvs(scanDir);
    const allEnvs = [...globalEnvs, ...projectEnvs];
    // De-dupe by resolved python path
    const seenPy = new Set();
    const uniqueEnvs = allEnvs.filter((e) => {
        let real;
        try {
            real = fs.realpathSync(e.pythonPath);
        }
        catch {
            real = e.pythonPath;
        }
        if (seenPy.has(real))
            return false;
        seenPy.add(real);
        return true;
    });
    console.log(`  Found ${uniqueEnvs.length} Python environment(s):\n`);
    for (const env of uniqueEnvs) {
        console.log(`    ${DIM}• ${env.name} → ${env.pythonPath}${RESET}`);
    }
    console.log();
    // ── Phase 2: Scan each environment's site-packages ─────────────────────
    console.log(`${BOLD}[2/7] Scanning installed packages in each environment...${RESET}`);
    for (const env of uniqueEnvs) {
        const siteDirs = getSitePackagesDirs(env.pythonPath);
        for (const sd of siteDirs) {
            const findings = walkSitePackages(sd);
            for (const f of findings) {
                f.message = `[${env.name}] ${f.message}`;
                allFindings.push(f);
            }
        }
    }
    // Also directly check pip list for litellm in each env
    for (const env of uniqueEnvs) {
        const pipList = exec(`"${env.pythonPath}" -m pip list --format=json 2>/dev/null`);
        if (pipList) {
            try {
                const packages = JSON.parse(pipList);
                const litellmPkg = packages.find((p) => p.name.toLowerCase() === PACKAGE_NAME);
                if (litellmPkg) {
                    const isCompromised = COMPROMISED_VERSIONS.includes(litellmPkg.version);
                    allFindings.push({
                        severity: isCompromised ? "CRITICAL" : "WARNING",
                        category: "pip list",
                        message: `[${env.name}] litellm v${litellmPkg.version} reported by pip${isCompromised ? " — COMPROMISED VERSION" : ""}`,
                        location: env.pythonPath,
                    });
                }
                // Check for packages that depend on litellm (indirect usage)
                const dependents = exec(`"${env.pythonPath}" -m pip show litellm 2>/dev/null | grep "Required-by:" | sed 's/Required-by: //'`);
                if (dependents && dependents.trim()) {
                    allFindings.push({
                        severity: "INFO",
                        category: "Indirect Usage",
                        message: `[${env.name}] Packages requiring litellm: ${dependents.trim()}`,
                        location: env.pythonPath,
                    });
                }
            }
            catch {
                // pip list JSON parse failure — skip
            }
        }
    }
    console.log(`  Done.\n`);
    // ── Phase 3: Scan project dependency files ─────────────────────────────
    console.log(`${BOLD}[3/7] Scanning project dependency files under ${scanDir}...${RESET}`);
    allFindings.push(...scanProjectFiles(scanDir));
    console.log(`  Done.\n`);
    // ── Phase 4: Scan pip/uv caches ───────────────────────────────────────
    console.log(`${BOLD}[4/7] Scanning pip and uv caches...${RESET}`);
    allFindings.push(...scanPipCache());
    console.log(`  Done.\n`);
    // ── Phase 5: Scan for malicious .pth files ────────────────────────────
    console.log(`${BOLD}[5/7] Scanning for malicious .pth files (IOC)...${RESET}`);
    allFindings.push(...scanForMaliciousPthFiles());
    console.log(`  Done.\n`);
    // ── Phase 6: Scan running processes & network ─────────────────────────
    console.log(`${BOLD}[6/7] Scanning running processes and network indicators...${RESET}`);
    allFindings.push(...scanRunningProcesses());
    allFindings.push(...scanNetworkIOC());
    console.log(`  Done.\n`);
    // ── Phase 7: Scan Docker images ───────────────────────────────────────
    console.log(`${BOLD}[7/7] Scanning Docker images...${RESET}`);
    allFindings.push(...scanDockerImages());
    console.log(`  Done.\n`);
    // ── Results ────────────────────────────────────────────────────────────
    console.log(`${BOLD}${CYAN}${"═".repeat(66)}${RESET}`);
    console.log(`${BOLD}${CYAN}  SCAN RESULTS${RESET}`);
    console.log(`${BOLD}${CYAN}${"═".repeat(66)}${RESET}\n`);
    const criticals = allFindings.filter((f) => f.severity === "CRITICAL");
    const warnings = allFindings.filter((f) => f.severity === "WARNING");
    const infos = allFindings.filter((f) => f.severity === "INFO");
    if (allFindings.length === 0) {
        console.log(`  ${GREEN}${BOLD}✓ No litellm installations or indicators of compromise found.${RESET}`);
        console.log(`  ${GREEN}Your system appears clean.${RESET}\n`);
    }
    else {
        if (criticals.length > 0) {
            console.log(`${RED}${BOLD}  ▸ CRITICAL FINDINGS (${criticals.length}):${RESET}\n`);
            for (const f of criticals)
                console.log(formatFinding(f));
            console.log();
        }
        if (warnings.length > 0) {
            console.log(`${YELLOW}${BOLD}  ▸ WARNINGS (${warnings.length}):${RESET}\n`);
            for (const f of warnings)
                console.log(formatFinding(f));
            console.log();
        }
        if (infos.length > 0) {
            console.log(`${DIM}  ▸ INFO (${infos.length}):${RESET}\n`);
            for (const f of infos)
                console.log(formatFinding(f));
            console.log();
        }
    }
    // ── Summary ────────────────────────────────────────────────────────────
    console.log(`${BOLD}${CYAN}${"═".repeat(66)}${RESET}`);
    console.log(`${BOLD}  SUMMARY${RESET}`);
    console.log(`${BOLD}${CYAN}${"═".repeat(66)}${RESET}`);
    console.log(`  Python environments scanned: ${uniqueEnvs.length}`);
    console.log(`  Total findings: ${allFindings.length}`);
    console.log(`    ${RED}Critical: ${criticals.length}${RESET}`);
    console.log(`    ${YELLOW}Warning:  ${warnings.length}${RESET}`);
    console.log(`    Info:     ${infos.length}`);
    console.log();
    if (criticals.length > 0) {
        console.log(`${RED}${BOLD}  ⚠  IMMEDIATE ACTION REQUIRED:${RESET}`);
        console.log(`  ${RED}1. Disconnect affected systems from the network${RESET}`);
        console.log(`  ${RED}2. Rotate ALL credentials (API keys, tokens, env vars) on affected machines${RESET}`);
        console.log(`  ${RED}3. Uninstall compromised versions: pip install litellm==1.82.6 (last safe version)${RESET}`);
        console.log(`  ${RED}4. Search for ${MALICIOUS_PTH_FILE} and delete it${RESET}`);
        console.log(`  ${RED}5. Audit logs for connections to ${MALICIOUS_DOMAIN}${RESET}`);
        console.log(`  ${RED}6. Review GitHub issue: https://github.com/BerriAI/litellm/issues/24512${RESET}`);
        console.log();
    }
    // Write JSON report
    const reportPath = path.join(scanDir, `litellm-scan-report-${Date.now()}.json`);
    const report = {
        scanTime: new Date().toISOString(),
        scanDir,
        environmentsScanned: uniqueEnvs.length,
        findings: allFindings,
        summary: {
            critical: criticals.length,
            warning: warnings.length,
            info: infos.length,
        },
    };
    try {
        fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
        console.log(`${DIM}  Full report saved to: ${reportPath}${RESET}\n`);
    }
    catch {
        // If we can't write to scanDir, try current dir
        const fallbackPath = path.join(process.cwd(), `litellm-scan-report-${Date.now()}.json`);
        try {
            fs.writeFileSync(fallbackPath, JSON.stringify(report, null, 2));
            console.log(`${DIM}  Full report saved to: ${fallbackPath}${RESET}\n`);
        }
        catch {
            console.log(`${DIM}  (Could not save report file)${RESET}\n`);
        }
    }
    process.exit(criticals.length > 0 ? 2 : warnings.length > 0 ? 1 : 0);
}
main().catch((err) => {
    console.error(`${RED}Scanner error: ${err}${RESET}`);
    process.exit(3);
});
//# sourceMappingURL=scanner.js.map