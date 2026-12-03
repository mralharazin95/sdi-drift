"""Scanner adapters. sdi-drift bundles no scanner: each adapter runs an external tool you installed
(no shell, fixed argument lists), reads its machine output and returns normalized findings.
A tool that is missing is reported as a coverage gap, never as "no findings"."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from typing import Dict, List, Optional, Tuple

from .findings import NFinding, ToolRun, make_id, normalize_path
from .sarif import load_sarif, _cwe_from
from .standards import load_data, tag

DEP_CWE = "CWE-1395"  # Dependency on Vulnerable Third-Party Component, used when an advisory has no CWE


def _sev_from_label(s: Optional[str]) -> str:
    s = (s or "").upper()
    return {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW", "ERROR": "HIGH", "WARNING": "MEDIUM"}.get(s, "MEDIUM")


def _finish(f: NFinding) -> NFinding:
    t = tag(f.cwe)
    f.owasp_top10_2021, f.cwe_top25_2025 = t["owasp_top10_2021"], t["cwe_top25_2025"]
    f.owasp_top10_2025 = t["owasp_top10_2025"]
    return f


class Adapter:
    name = ""
    category = "sast"
    binary = ""
    version_args = ["--version"]
    ok_exit = (0, 1)

    def __init__(self, opts: Optional[dict] = None):
        self.opts = opts or {}

    def path(self) -> Optional[str]:
        return shutil.which(self.binary)

    def version(self) -> str:
        try:
            p = subprocess.run([self.path() or self.binary] + self.version_args, capture_output=True, text=True, timeout=60)
            out = (p.stdout or p.stderr).strip().splitlines()
            m = re.search(r"\d+\.\d+(\.\d+)?", out[0] if out else "")
            return m.group(0) if m else (out[0][:40] if out else "unknown")
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    def argv(self, src: str, out: str) -> List[str]:  # pragma: no cover
        raise NotImplementedError

    def targets_present(self, src: str) -> bool:
        return True

    def parse(self, out: str, src: str) -> Tuple[List[NFinding], dict]:  # pragma: no cover
        raise NotImplementedError

    def run(self, src: str, workdir: str, timeout: int = 900) -> Tuple[ToolRun, List[NFinding]]:
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", f"{self.binary} not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no inputs this tool can scan in the source tree"
            return run, []
        run.version = self.version()
        out = os.path.join(workdir, f"{self.name}.out")
        argv = self.argv(src, out)
        argv[0] = exe
        run.command = " ".join(argv)
        t0 = time.time()
        try:
            proc = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            run.status, run.note = "failed", f"timed out after {timeout}s"
            return run, []
        except OSError as e:
            run.status, run.note = "failed", str(e)
            return run, []
        run.duration_s = round(time.time() - t0, 2)
        if proc.returncode not in self.ok_exit or not os.path.exists(out):
            run.status = "failed"
            run.note = f"exit {proc.returncode}: " + (proc.stderr or proc.stdout).strip()[-300:]
            return run, []
        try:
            findings, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read tool output: {e}"
            return run, []
        run.ruleset_hash = info.get("ruleset_hash", "")
        run.rules_total = info.get("rules_total", 0)
        run.cwe_coverage = sorted(info.get("cwe_coverage", []))
        run.config_hash = hashlib.sha256((run.command.replace(workdir, "") + json.dumps(self.opts, sort_keys=True)).encode()).hexdigest()[:12]
        run.finding_count = len(findings)
        return run, [_finish(f) for f in findings]


class Semgrep(Adapter):
    name, category, binary = "semgrep", "sast", "semgrep"
    DEFAULT_CONFIG = ["p/security-audit", "p/owasp-top-ten"]

    def argv(self, src, out):
        cfg = self.opts.get("semgrep_config") or self.DEFAULT_CONFIG
        a = [self.binary, "scan", "--sarif", "--metrics=off", "--no-git-ignore", "--quiet", "-o", out]
        for c in cfg:
            a += ["--config", c]
        return a + ["."]

    def parse(self, out, src):
        snap = load_sarif(out, snapshot_id="semgrep", root=src)
        doc = json.load(open(out, encoding="utf-8"))
        cov, rules = set(), set()
        for run in doc.get("runs", []):
            for r in (run.get("tool", {}).get("driver", {}).get("rules") or []):
                rules.add(r.get("id", ""))
                c = _cwe_from(list((r.get("properties") or {}).get("tags") or []) + [r.get("id", "")])
                if c:
                    cov.add(int(c.split("-")[1]))
        res = []
        for f in snap.findings.values():
            res.append(NFinding(make_id("semgrep", f.rule_id, f.uri, f.fingerprint), "semgrep", "sast", f.rule_id, f.cwe,
                                f.severity, normalize_path(f.uri), f.line, f.message))
        info = {"rules_total": len(rules), "cwe_coverage": cov,
                "ruleset_hash": hashlib.sha256("\n".join(sorted(rules)).encode()).hexdigest()[:12] if rules else ""}
        return res, info


class Bandit(Adapter):
    name, category, binary = "bandit", "sast", "bandit"

    def targets_present(self, src):
        for _, _, files in os.walk(src):
            if any(f.endswith(".py") for f in files):
                return True
        return False

    def argv(self, src, out):
        return [self.binary, "-r", ".", "-f", "json", "-o", out, "-q"]

    def parse(self, out, src):
        doc = json.load(open(out, encoding="utf-8"))
        res = []
        for it in doc.get("results", []):
            cwe = "CWE-%s" % it["issue_cwe"]["id"] if it.get("issue_cwe") else "_UNKNOWN_"
            fn = normalize_path(os.path.relpath(it["filename"], src) if os.path.isabs(it["filename"]) else it["filename"])
            code = re.sub(r"\s+", " ", it.get("code", ""))[:200]
            res.append(NFinding(make_id("bandit", it["test_id"], fn, it.get("code_hash", code)), "bandit", "sast", it["test_id"], cwe,
                                _sev_from_label(it.get("issue_severity")), fn, int(it.get("line_number", 0)), it.get("issue_text", "")[:300],
                                evidence={"confidence": it.get("issue_confidence")}))
        cov = set(load_data("bandit_cwes.json")["cwes"])
        return res, {"cwe_coverage": cov, "ruleset_hash": "bandit-" + load_data("bandit_cwes.json")["version"]}


class Gitleaks(Adapter):
    name, category, binary = "gitleaks", "secrets", "gitleaks"
    version_args = ["version"]

    def argv(self, src, out):
        return [self.binary, "dir", "--report-format", "json", "--report-path", out, "--no-banner", "--redact", "--exit-code", "1", "--no-color", "."]

    def parse(self, out, src):
        items = json.load(open(out, encoding="utf-8")) or []
        res = []
        for it in items:
            fn = normalize_path(it.get("File", ""))
            # redacted: never store the secret itself, only where it is and which rule fired
            res.append(NFinding(make_id("gitleaks", it["RuleID"], fn, str(it.get("StartLine"))), "gitleaks", "secrets", it["RuleID"], "CWE-798",
                                "HIGH", fn, int(it.get("StartLine", 0)), (it.get("Description") or "Secret detected")[:200],
                                evidence={"redacted": True, "entropy": it.get("Entropy")}))
        return res, {"cwe_coverage": {798, 259, 321}, "ruleset_hash": "gitleaks-default"}


def _osv_cwe(vuln: dict) -> str:
    ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    for i in ids:
        c = _cwe_from([i])
        if c:
            return c
    return DEP_CWE


def _osv_sev(vuln: dict) -> str:
    s = (vuln.get("database_specific") or {}).get("severity")
    return _sev_from_label(s) if s else "MEDIUM"


class OsvScanner(Adapter):
    name, category, binary = "osv-scanner", "dependencies", "osv-scanner"
    ok_exit = (0, 1)

    def targets_present(self, src):
        names = ("requirements", "package-lock.json", "poetry.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "pom.xml", "yarn.lock", "composer.lock", "Gemfile.lock", "uv.lock", "pnpm-lock.yaml")
        for _, _, files in os.walk(src):
            if any(f.startswith(names[0]) and f.endswith(".txt") or f in names[1:] for f in files):
                return True
        return False

    def argv(self, src, out):
        return [self.binary, "scan", "source", "-r", "--format", "json", "--output-file", out, "."]

    def parse(self, out, src):
        doc = json.load(open(out, encoding="utf-8"))
        res = []
        for r in doc.get("results", []):
            fn = normalize_path(os.path.relpath(r["source"]["path"], src) if os.path.isabs(r["source"]["path"]) else r["source"]["path"])
            for pk in r.get("packages", []):
                pkg = pk["package"]
                vulns = {v["id"]: v for v in pk.get("vulnerabilities", [])}
                for g in pk.get("groups", []) or [{"ids": list(vulns)}]:
                    ids = g.get("ids", [])
                    vs = [vulns[i] for i in ids if i in vulns]
                    aliases = sorted(set(ids) | {a for v in vs for a in (v.get("aliases") or [])})
                    cwe = next((c for c in (_osv_cwe(v) for v in vs) if c != DEP_CWE), DEP_CWE)
                    sev = max((_osv_sev(v) for v in vs), key=lambda s: ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL").index(s), default="MEDIUM")
                    label = f"{pkg['name']} {pkg['version']}: {ids[0] if ids else 'advisory'}"
                    res.append(NFinding(make_id("osv-scanner", ",".join(sorted(ids)), fn, pkg["name"] + "@" + pkg["version"]), "osv-scanner", "dependencies",
                                        ids[0] if ids else "OSV", cwe, sev, fn, 0, label[:300],
                                        evidence={"package": pkg["name"].lower(), "version": pkg["version"], "ecosystem": pkg.get("ecosystem"), "advisories": aliases}))
        return res, {"cwe_coverage": {1395, 1104, 1026, 937}, "ruleset_hash": "osv-database-live"}


class PipAudit(Adapter):
    name, category, binary = "pip-audit", "dependencies", "pip-audit"
    ok_exit = (0, 1)

    def _reqs(self, src):
        out = []
        for root, _, files in os.walk(src):
            for f in files:
                if f.startswith("requirements") and f.endswith(".txt"):
                    out.append(os.path.relpath(os.path.join(root, f), src))
        return sorted(out)

    def targets_present(self, src):
        return bool(self._reqs(src))

    def argv(self, src, out):
        a = [self.binary, "-f", "json", "-o", out, "--progress-spinner", "off"]
        for r in self._reqs(src):
            a += ["-r", r]
        return a

    def parse(self, out, src):
        doc = json.load(open(out, encoding="utf-8"))
        res = []
        for d in doc.get("dependencies", []):
            seen = set()
            for v in d.get("vulns", []):
                if v["id"] in seen:
                    continue
                seen.add(v["id"])
                adv = sorted({v["id"], *v.get("aliases", [])})
                res.append(NFinding(make_id("pip-audit", v["id"], "requirements", d["name"] + "@" + d["version"]), "pip-audit", "dependencies", v["id"], DEP_CWE,
                                    "MEDIUM", "requirements.txt", 0, f"{d['name']} {d['version']}: {v['id']}"[:300],
                                    evidence={"package": d["name"].lower(), "version": d["version"], "advisories": adv, "fix_versions": v.get("fix_versions", [])}))
        return res, {"cwe_coverage": {1395, 1104, 1026, 937}, "ruleset_hash": "pypa-advisory-live"}


class NpmAudit(Adapter):
    name, category, binary = "npm-audit", "dependencies", "npm"
    ok_exit = (0, 1)

    def targets_present(self, src):
        return os.path.exists(os.path.join(src, "package-lock.json"))

    def argv(self, src, out):
        return [self.binary, "audit", "--json", "--audit-level=none"]

    def run(self, src, workdir, timeout=900):
        # npm prints JSON on stdout; capture it to a file here so parse() can stay uniform
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", "npm not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no package-lock.json"
            return run, []
        run.version = self.version()
        argv = [exe, "audit", "--json"]
        run.command = " ".join(argv)
        t0 = time.time()
        try:
            p = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as e:
            run.status, run.note = "failed", str(e)
            return run, []
        run.duration_s = round(time.time() - t0, 2)
        out = os.path.join(workdir, "npm-audit.out")
        open(out, "w", encoding="utf-8").write(p.stdout)
        try:
            findings, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read npm output: {e}"
            return run, []
        run.ruleset_hash, run.cwe_coverage = info["ruleset_hash"], sorted(info["cwe_coverage"])
        run.config_hash = hashlib.sha256(run.command.encode()).hexdigest()[:12]
        run.finding_count = len(findings)
        return run, [_finish(f) for f in findings]

    def parse(self, out, src):
        doc = json.load(open(out, encoding="utf-8"))
        if "error" in doc:
            raise ValueError(str(doc["error"])[:200])
        res = []
        for name, v in (doc.get("vulnerabilities") or {}).items():
            advs = [x for x in v.get("via", []) if isinstance(x, dict)]
            cwes = sorted({c for a in advs for c in (a.get("cwe") or [])})
            cwe = cwes[0] if cwes else DEP_CWE
            urls = sorted({a.get("url", "") for a in advs if a.get("url")})
            res.append(NFinding(make_id("npm-audit", name, "package-lock.json", v.get("range", "")), "npm-audit", "dependencies", name, cwe,
                                _sev_from_label(v.get("severity")), "package-lock.json", 0, f"{name} {v.get('range','')}: {len(advs)} advisories (direct={v.get('isDirect')})"[:300],
                                evidence={"package": name.lower(), "advisories": sorted({u.rsplit('/', 1)[-1] for u in urls}), "fix_available": bool(v.get("fixAvailable"))}))
        return res, {"cwe_coverage": {1395, 1104, 1026}, "ruleset_hash": "npm-advisory-live"}


class Hadolint(Adapter):
    """EXPERIMENTAL. Parser written from hadolint's documented JSON format and tested on a hand-written synthetic fixture only."""
    name, category, binary = "hadolint", "iac", "hadolint"
    ok_exit = (0, 1)

    def targets_present(self, src):
        return any(f == "Dockerfile" or f.startswith("Dockerfile.") or f.endswith(".Dockerfile")
                   for _, _, fs in os.walk(src) for f in fs)

    def _files(self, src):
        return sorted(os.path.relpath(os.path.join(d, f), src) for d, _, fs in os.walk(src) for f in fs
                      if f == "Dockerfile" or f.startswith("Dockerfile.") or f.endswith(".Dockerfile"))[:200]

    def run(self, src, workdir, timeout=900):
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", "hadolint not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no Dockerfile in the source tree"
            return run, []
        run.version = self.version()
        argv = [exe, "--no-fail", "-f", "json"] + self._files(src)
        run.command = " ".join(argv)
        try:
            p = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as e:
            run.status, run.note = "failed", str(e)[:200]
            return run, []
        out = os.path.join(workdir, "hadolint.out")
        open(out, "w", encoding="utf-8").write(p.stdout)
        if p.returncode not in (0, 1):
            run.status, run.note = "failed", f"exit {p.returncode}: {p.stderr.strip()[-300:]}"
            return run, []
        try:
            fnd, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read hadolint output: {e}"
            return run, []
        run.ruleset_hash, run.cwe_coverage, run.finding_count = info["ruleset_hash"], [], len(fnd)
        run.config_hash = hashlib.sha256(run.command.encode()).hexdigest()[:12]
        return run, [_finish(f) for f in fnd]

    def parse(self, out, src):
        items = json.load(open(out, encoding="utf-8"))
        if not isinstance(items, list):
            raise ValueError("expected a JSON list")
        sev = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "LOW"}
        res = []
        for it in items:
            fn = normalize_path(it.get("file", ""))
            # hadolint rules are best-practice rules with no CWE: stay honest and use the 'unknown' marker
            res.append(NFinding(make_id("hadolint", it["code"], fn, str(it.get("line"))), "hadolint", "iac", it["code"], "_UNKNOWN_",
                                sev.get(str(it.get("level")).lower(), "MEDIUM"), fn, int(it.get("line", 0)), str(it.get("message", ""))[:300]))
        return res, {"ruleset_hash": "hadolint-live"}


class Trivy(Adapter):
    """EXPERIMENTAL. Parser written from Trivy's documented JSON report and tested on a hand-written synthetic fixture only.
    Covers vulnerabilities and misconfigurations from `trivy fs`; secrets are left to gitleaks."""
    name, category, binary = "trivy", "dependencies", "trivy"
    version_args = ["--version"]

    def argv(self, src, out):
        return [self.binary, "fs", "--quiet", "--format", "json", "--output", out, "--scanners", "vuln,misconfig", "--exit-code", "0", "."]

    def parse(self, out, src):
        doc = json.load(open(out, encoding="utf-8"))
        res = []
        for r in doc.get("Results") or []:
            tgt = normalize_path(r.get("Target", ""))
            for v in r.get("Vulnerabilities") or []:
                cwes = v.get("CweIDs") or []
                res.append(NFinding(make_id("trivy", v["VulnerabilityID"], tgt, v.get("PkgName", "")), "trivy", "dependencies", v["VulnerabilityID"],
                                    cwes[0] if cwes else DEP_CWE, _sev_from_label(v.get("Severity")), tgt, 0,
                                    f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v['VulnerabilityID']}"[:300],
                                    evidence={"package": str(v.get("PkgName", "")).lower(), "fixed_version": v.get("FixedVersion", "")}))
            for m in r.get("Misconfigurations") or []:
                line = int(((m.get("CauseMetadata") or {}).get("StartLine")) or 0)
                res.append(NFinding(make_id("trivy", m["ID"], tgt, str(line)), "trivy", "iac", m["ID"], "_UNKNOWN_",
                                    _sev_from_label(m.get("Severity")), tgt, line, str(m.get("Title") or m.get("Message", ""))[:300]))
        return res, {"cwe_coverage": set(), "ruleset_hash": "trivy-live"}


REGISTRY = {c.name: c for c in (Semgrep, Bandit, Gitleaks, OsvScanner, PipAudit, NpmAudit, Hadolint, Trivy)}
DEFAULT_TOOLS = ["semgrep", "bandit", "gitleaks", "osv-scanner", "pip-audit", "npm-audit"]
