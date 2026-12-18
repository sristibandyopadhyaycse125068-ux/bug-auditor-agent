from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from src.sandbox.docker_runner import DockerRunner


@dataclass
class SuspiciousLocation:
    file_path: str
    line: int
    suspiciousness: float
    in_traceback: bool
    reason: str


@dataclass
class ExecutionTrace:
    repro_test_path: str
    exit_code: int
    traceback_excerpt: str
    failing_executed_lines: Dict[str, List[int]] = field(default_factory=dict)
    exclusive_failure_lines: Dict[str, List[int]] = field(default_factory=dict)
    suspicious_locations: List[SuspiciousLocation] = field(default_factory=list)
    coverage_summary: str = ""


class ExecutionTracer:
    """
    Runs `coverage run -m pytest` on the failing reproduction test vs. baseline
    passing tests inside the offline Docker sandbox to compute Spectrum-Based
    Fault Localization (SBFL).
    """

    def __init__(self, docker_runner: DockerRunner) -> None:
        self.docker = docker_runner

    def trace_failure(
        self,
        audit_image: str,
        repo_path: Path,
        repro_test_relpath: str,
        passing_baseline_tests: Optional[List[str]] = None,
        network_name: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> ExecutionTrace:
        root = repo_path.resolve()
        repro_cov_rel = ".audit_repro_cov.json"
        pass_cov_rel = ".audit_pass_cov.json"

        try:
            for artifact in (root / ".coverage", root / repro_cov_rel, root / pass_cov_rel):
                try:
                    if artifact.exists():
                        artifact.unlink()
                except OSError:
                    pass

            # 1. Trace failing reproduction test (single cross-platform Python driver)
            fail_cmd = (
                "python -c \"import subprocess, sys; "
                f"ec = subprocess.call([sys.executable, '-m', 'coverage', 'run', '--source=.', '-m', 'pytest', '{repro_test_relpath}', '-v', '--tb=short']); "
                f"subprocess.call([sys.executable, '-m', 'coverage', 'json', '-o', '{repro_cov_rel}'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
                "sys.exit(ec)\""
            )
            fail_res = self.docker.run_offline_command(
                image_tag=audit_image,
                repo_path=root,
                command=fail_cmd,
                network_name=network_name,
                extra_env=extra_env,
            )
            failing_output = f"{fail_res.stdout}\n{fail_res.stderr}".strip()
            failing_cov = _load_coverage_json(root / repro_cov_rel, repro_test_relpath)

            # 2. Trace sample of passing baseline tests (for spectrum subtraction)
            passing_cov: Dict[str, Set[int]] = {}
            if passing_baseline_tests:
                cov_file = root / ".coverage"
                if cov_file.exists():
                    cov_file.unlink()
                sample_args = ", ".join(repr(t) for t in passing_baseline_tests[:15])
                pass_cmd = (
                    "python -c \"import subprocess, sys; "
                    f"subprocess.call([sys.executable, '-m', 'coverage', 'run', '--source=.', '-m', 'pytest', {sample_args}, '-q']); "
                    f"subprocess.call([sys.executable, '-m', 'coverage', 'json', '-o', '{pass_cov_rel}'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\""
                )
                self.docker.run_offline_command(
                    image_tag=audit_image,
                    repo_path=root,
                    command=pass_cmd,
                    network_name=network_name,
                    extra_env=extra_env,
                )
                passing_cov = _load_coverage_json(root / pass_cov_rel, repro_test_relpath)

            traceback_frames = _extract_traceback_frames(failing_output, repro_test_relpath)
            frame_set = {(f, ln) for f, ln in traceback_frames}

            exclusive_lines: Dict[str, List[int]] = {}
            suspicious: List[SuspiciousLocation] = []

            for rel_file, exec_lines in failing_cov.items():
                pass_lines = passing_cov.get(rel_file, set())
                excl = sorted(ln for ln in exec_lines if ln not in pass_lines)
                if excl:
                    exclusive_lines[rel_file] = excl

                for ln in sorted(exec_lines):
                    in_tb = (rel_file, ln) in frame_set
                    is_excl = ln not in pass_lines
                    if in_tb and is_excl:
                        score = 1.0
                        reason = "Executed exclusively in failing repro + in stack trace"
                    elif in_tb:
                        score = 0.85
                        reason = "In failure stack trace"
                    elif is_excl:
                        score = 0.72
                        reason = "Executed ONLY during failing repro test (SBFL exclusive)"
                    else:
                        continue
                    suspicious.append(
                        SuspiciousLocation(
                            file_path=rel_file,
                            line=ln,
                            suspiciousness=score,
                            in_traceback=in_tb,
                            reason=reason,
                        )
                    )

            # Fallback if coverage failed to collect (e.g. non-Python or import error)
            if not suspicious and traceback_frames:
                for rel_file, ln in traceback_frames:
                    suspicious.append(
                        SuspiciousLocation(
                            file_path=rel_file,
                            line=ln,
                            suspiciousness=0.8,
                            in_traceback=True,
                            reason="Failure stack trace frame",
                        )
                    )

            suspicious.sort(key=lambda s: (-s.suspiciousness, s.file_path, s.line))
            summary_lines = [
                f"- {loc.file_path}:L{loc.line} (score={loc.suspiciousness:.2f}): {loc.reason}"
                for loc in suspicious[:25]
            ]
            cov_summary = (
                "\n".join(summary_lines)
                if summary_lines
                else "No exclusive coverage lines captured; rely on traceback."
            )

            return ExecutionTrace(
                repro_test_path=repro_test_relpath,
                exit_code=fail_res.exit_code,
                traceback_excerpt=failing_output[-4000:],
                failing_executed_lines={k: sorted(v) for k, v in failing_cov.items()},
                exclusive_failure_lines=exclusive_lines,
                suspicious_locations=suspicious[:40],
                coverage_summary=cov_summary,
            )
        finally:
            for artifact in (root / ".coverage", root / repro_cov_rel, root / pass_cov_rel):
                try:
                    if artifact.exists():
                        artifact.unlink()
                except OSError:
                    pass


def _load_coverage_json(json_path: Path, repro_test_relpath: str) -> Dict[str, Set[int]]:
    if not json_path.is_file():
        return {}
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}
    files_obj = data.get("files") or {}
    out: Dict[str, Set[int]] = {}
    for raw_file, info in files_obj.items():
        rel = str(raw_file).replace("\\", "/").lstrip("./")
        if "/workspace/" in rel:
            rel = rel.split("/workspace/", 1)[1]
        elif rel.startswith("workspace/"):
            rel = rel[len("workspace/") :]
        if rel == repro_test_relpath or rel.startswith(("tests/", "test_")):
            continue
        executed = info.get("executed_lines") or []
        if executed:
            out[rel] = {int(ln) for ln in executed}
    return out


def _extract_traceback_frames(output: str, repro_test_relpath: str) -> List[tuple[str, int]]:
    frames: List[tuple[str, int]] = []
    # Matches pytest traceback lines like "src/foo.py:42: in bar" or "/workspace/src/foo.py:42"
    pattern = re.compile(r"([A-Za-z0-9_./\\-]+\.py):(\d+):")
    for m in pattern.finditer(output):
        raw = m.group(1).replace("\\", "/").lstrip("./")
        if "/workspace/" in raw:
            raw = raw.split("/workspace/", 1)[1]
        elif raw.startswith("workspace/"):
            raw = raw[len("workspace/") :]
        if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
            # Skip site-packages / stdlib absolute frames
            continue
        if raw == repro_test_relpath:
            continue
        ln = int(m.group(2))
        pair = (raw, ln)
        if pair not in frames:
            frames.append(pair)
    return frames
