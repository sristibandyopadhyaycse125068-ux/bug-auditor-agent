from __future__ import annotations

import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.analysis.ast_mapper import IGNORED_DIRS, CodebaseIndex, is_test_file
from src.analysis.git_hotspots import FileHotspot

SEVERITY_WEIGHTS = {
    "ERROR": 3.0,
    "HIGH": 3.0,
    "WARNING": 1.5,
    "MEDIUM": 1.5,
    "INFO": 0.6,
    "LOW": 0.6,
}


@dataclass
class StaticFinding:
    tool: str
    rule_id: str
    severity: str
    file_path: str
    line: int
    message: str


@dataclass
class RankedTarget:
    file_path: str
    score: float
    reasons: List[str] = field(default_factory=list)
    findings: List[StaticFinding] = field(default_factory=list)
    hotspot: Optional[FileHotspot] = None
    public_symbols: List[str] = field(default_factory=list)


def run_ruff_scan(repo_path: Path) -> List[StaticFinding]:
    """Run Ruff static analyzer (`ruff check --output-format json`) on repo."""
    repo_root = repo_path.resolve()
    ruff_cmd: Optional[List[str]] = None
    if shutil.which("ruff"):
        ruff_cmd = ["ruff"]
    else:
        # Check if ruff is installed in current Python environment
        probe = subprocess.run(
            [sys.executable, "-m", "ruff", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode == 0:
            ruff_cmd = [sys.executable, "-m", "ruff"]

    if not ruff_cmd:
        return []

    cmd = ruff_cmd + [
        "check",
        "--output-format",
        "json",
        "--select",
        "E,F,B,W,SIM,S,BLE",
        "--ignore",
        "E501",
        ".",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return []

    findings: List[StaticFinding] = []
    for item in items:
        filename = str(item.get("filename", ""))
        try:
            rel = Path(filename).resolve().relative_to(repo_root).as_posix()
        except Exception:
            rel = filename.replace("\\", "/").lstrip("./")
        if is_test_file(rel) or any(p in IGNORED_DIRS for p in rel.split("/")):
            continue
        code = str(item.get("code") or "RUFF")
        sev = "HIGH" if code.startswith(("F", "S", "B", "BLE")) else "MEDIUM"
        loc = item.get("location") or {}
        findings.append(
            StaticFinding(
                tool="ruff",
                rule_id=code,
                severity=sev,
                file_path=rel,
                line=int(loc.get("row", 1)),
                message=str(item.get("message", ""))[:220],
            )
        )
    return findings


def run_semgrep_scan(repo_path: Path) -> List[StaticFinding]:
    """Run Semgrep static analyzer (`semgrep --json`) when available."""
    repo_root = repo_path.resolve()
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return []

    cmd = [
        semgrep_bin,
        "--json",
        "--quiet",
        "--config",
        "p/default",
        "--no-git-ignore",
        ".",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return []

    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return []

    findings: List[StaticFinding] = []
    for res in payload.get("results", []):
        rel = str(res.get("path", "")).replace("\\", "/").lstrip("./")
        if is_test_file(rel) or any(p in IGNORED_DIRS for p in rel.split("/")):
            continue
        extra = res.get("extra") or {}
        sev = str(extra.get("severity", "WARNING")).upper()
        start = res.get("start") or {}
        findings.append(
            StaticFinding(
                tool="semgrep",
                rule_id=str(res.get("check_id", "semgrep-rule")),
                severity=sev,
                file_path=rel,
                line=int(start.get("line", 1)),
                message=str(extra.get("message", ""))[:220],
            )
        )
    return findings


def run_static_triage(
    repo_path: Path, cache_file: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Execute Ruff and Semgrep concurrently (or return cached findings for an unchanged
    commit hash) and return findings + tool metadata.
    """
    if cache_file is not None and cache_file.is_file():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
            findings = [StaticFinding(**item) for item in cached.get("findings", [])]
            return {
                "findings": findings,
                "ruff_count": int(cached.get("ruff_count", 0)),
                "semgrep_count": int(cached.get("semgrep_count", 0)),
                "semgrep_available": shutil.which("semgrep") is not None,
                "cached": True,
            }
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_ruff = pool.submit(run_ruff_scan, repo_path)
        f_semgrep = pool.submit(run_semgrep_scan, repo_path)
        ruff_findings = f_ruff.result()
        semgrep_findings = f_semgrep.result()

    all_findings = ruff_findings + semgrep_findings
    payload = {
        "findings": all_findings,
        "ruff_count": len(ruff_findings),
        "semgrep_count": len(semgrep_findings),
        "semgrep_available": shutil.which("semgrep") is not None,
        "cached": False,
    }
    if cache_file is not None:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(
                json.dumps(
                    {
                        "ruff_count": payload["ruff_count"],
                        "semgrep_count": payload["semgrep_count"],
                        "findings": [asdict(f) for f in all_findings],
                    }
                ),
                encoding="utf-8",
            )
        except OSError:
            pass
    return payload


def rank_target_files(
    codebase_index: CodebaseIndex,
    hotspots: Dict[str, FileHotspot],
    static_findings: List[StaticFinding],
    limit: int = 8,
) -> List[RankedTarget]:
    """
    Rank source files by combining static findings (Semgrep/Ruff), Git churn,
    and public entrypoint density so the Auditor does not scan blindly.
    """
    findings_by_file: Dict[str, List[StaticFinding]] = {}
    for f in static_findings:
        findings_by_file.setdefault(f.file_path, []).append(f)

    candidate_files = set(codebase_index.indexed_files)
    ranked: List[RankedTarget] = []

    for rel_path in sorted(candidate_files):
        if is_test_file(rel_path):
            continue
        if rel_path.endswith(("__init__.py", "setup.py", "conftest.py")):
            # Still allow __init__.py if it has significant static findings or churn
            if rel_path not in findings_by_file and rel_path not in hotspots:
                continue

        symbols = codebase_index.get_file_symbols(rel_path)
        pub_syms = [s["qualified_name"] for s in symbols if s.get("is_public")]
        file_findings = findings_by_file.get(rel_path, [])
        hotspot = hotspots.get(rel_path)

        score = 0.0
        reasons: List[str] = []

        if file_findings:
            finding_score = sum(
                SEVERITY_WEIGHTS.get(f.severity.upper(), 1.0) for f in file_findings[:10]
            )
            score += finding_score
            reasons.append(f"{len(file_findings)} static finding(s)")

        if hotspot:
            churn_pts = hotspot.churn_score * 4.0
            score += churn_pts
            reasons.append(
                f"{hotspot.commit_count} recent commit(s), {hotspot.total_churn} lines churned"
            )

        if pub_syms:
            score += min(len(pub_syms), 5) * 0.45
            reasons.append(f"{len(pub_syms)} public symbol(s)")
        elif not file_findings and not hotspot:
            # Skip files with zero public symbols, zero findings, and zero churn
            continue

        # Slight baseline boost for core source modules so small repos still rank cleanly
        if score == 0.0 and symbols:
            score = 0.25
            reasons.append(f"{len(symbols)} AST symbol(s)")

        ranked.append(
            RankedTarget(
                file_path=rel_path,
                score=round(score, 3),
                reasons=reasons,
                findings=file_findings,
                hotspot=hotspot,
                public_symbols=pub_syms[:12],
            )
        )

    ranked.sort(key=lambda r: r.score, reverse=True)
    return ranked[:limit]
