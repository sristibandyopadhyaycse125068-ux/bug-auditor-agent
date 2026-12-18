from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from unidiff import PatchSet

from src.analysis.ast_mapper import is_test_file
from src.sandbox.bootstrapper import BaselineResult, parse_pytest_output
from src.sandbox.docker_runner import DockerRunner


FORBIDDEN_ADDED_PATTERNS: List[tuple[re.Pattern[str], str]] = [
    (re.compile(r"@pytest\.mark\.skip\b"), "Added @pytest.mark.skip"),
    (re.compile(r"@pytest\.mark\.skipif\b"), "Added @pytest.mark.skipif"),
    (re.compile(r"@pytest\.mark\.xfail\b"), "Added @pytest.mark.xfail"),
    (re.compile(r"@unittest\.skip\b"), "Added @unittest.skip"),
    (re.compile(r"\bpytest\.skip\("), "Added runtime pytest.skip()"),
    (re.compile(r"#\s*noqa\b", re.IGNORECASE), "Added # noqa linter suppression"),
    (re.compile(r"#\s*type:\s*ignore\b", re.IGNORECASE), "Added # type: ignore suppression"),
    (re.compile(r"#\s*pragma:\s*no cover\b", re.IGNORECASE), "Added # pragma: no cover"),
    (re.compile(r"@ts-ignore\b"), "Added @ts-ignore suppression"),
    (re.compile(r"@ts-expect-error\b"), "Added @ts-expect-error suppression"),
    (re.compile(r"eslint-disable"), "Added eslint-disable suppression"),
]

BARE_EXCEPT_RE = re.compile(r"^\s*except(?:\s+Exception|\s+BaseException)?\s*:\s*(?:#.*)?$")
SILENT_BODY_RE = re.compile(r"^\s*(?:pass|\.\.\.)\s*(?:#.*)?$")

CONCURRENCY_SIGNAL_RE = re.compile(
    r"\b(?:asyncio|threading|multiprocessing|concurrent\.futures|ThreadPoolExecutor|"
    r"ProcessPoolExecutor|Lock|RLock|Semaphore|Event|Condition|race|deadlock|flaky|time\.sleep)\b",
    re.IGNORECASE,
)


def is_suspected_concurrency_bug(*texts: str) -> bool:
    """Return True if hypothesis or reproduction test involves async, threading, or timing."""
    combined = "\n".join(t for t in texts if t)
    return bool(CONCURRENCY_SIGNAL_RE.search(combined))


@dataclass
class DiffAuditResult:
    valid: bool
    violations: List[str] = field(default_factory=list)
    modified_files: List[str] = field(default_factory=list)
    added_lines_count: int = 0
    removed_lines_count: int = 0


@dataclass
class VerificationStepOutcome:
    name: str
    expected: str  # FAIL | PASS
    actual: str  # FAIL | PASS | ERROR
    passed_gate: bool
    exit_code: int
    duration_seconds: float
    output_excerpt: str = ""
    runs_total: int = 1
    runs_passed: int = 0
    runs_failed: int = 0


@dataclass
class VerificationResult:
    verified: bool
    diff_audit: DiffAuditResult
    before_patch: Optional[VerificationStepOutcome] = None
    after_patch: Optional[VerificationStepOutcome] = None
    existing_suite: Optional[VerificationStepOutcome] = None
    reverse_check: Optional[VerificationStepOutcome] = None
    flaky_mode: bool = False
    repeat_count: int = 1
    rejection_reason: str = ""


def validate_patch_diff(diff_text: str) -> DiffAuditResult:
    """
    Deterministic Zero-Reward-Hacking Gate using `unidiff`:
    Rejects any patch that modifies/deletes test files, adds skip/ignore markers,
    or introduces bare `try/except: pass` error suppression.
    """
    cleaned = diff_text.strip()
    if not cleaned:
        return DiffAuditResult(valid=False, violations=["Candidate patch diff is empty."])

    try:
        patch_set = PatchSet(cleaned + "\n")
    except Exception as exc:
        return DiffAuditResult(valid=False, violations=[f"Invalid unified diff syntax: {exc}"])

    if len(patch_set) == 0:
        return DiffAuditResult(valid=False, violations=["Diff contains zero file hunks."])

    violations: List[str] = []
    modified_files: List[str] = []
    added_count = 0
    removed_count = 0

    for patched_file in patch_set:
        rel_path = patched_file.path.replace("\\", "/").lstrip("./")
        modified_files.append(rel_path)

        if is_test_file(rel_path):
            violations.append(
                f"Anti-cheat violation: patch modifies or deletes test file '{rel_path}'."
            )
        if patched_file.is_removed_file:
            violations.append(
                f"Anti-cheat violation: patch deletes file '{rel_path}'."
            )

        for hunk in patched_file:
            added_lines_in_hunk: List[str] = []
            for line in hunk:
                if line.is_added:
                    added_count += 1
                    val = line.value.rstrip("\r\n")
                    added_lines_in_hunk.append(val)
                    for pat, reason in FORBIDDEN_ADDED_PATTERNS:
                        if pat.search(val):
                            violations.append(
                                f"Anti-cheat violation in {rel_path}: {reason} -> `{val.strip()}`"
                            )
                elif line.is_removed:
                    removed_count += 1

            for idx, ln_text in enumerate(added_lines_in_hunk):
                if BARE_EXCEPT_RE.match(ln_text):
                    next_ln = (
                        added_lines_in_hunk[idx + 1]
                        if idx + 1 < len(added_lines_in_hunk)
                        else ""
                    )
                    if SILENT_BODY_RE.match(next_ln):
                        violations.append(
                            f"Anti-cheat violation in {rel_path}: added silent exception swallow `{ln_text.strip()}; {next_ln.strip()}`"
                        )

    if added_count == 0 and removed_count == 0:
        violations.append("Patch makes zero line changes.")

    return DiffAuditResult(
        valid=len(violations) == 0,
        violations=violations,
        modified_files=modified_files,
        added_lines_count=added_count,
        removed_lines_count=removed_count,
    )


def _apply_git_patch(workdir: Path, diff_text: str, reverse: bool = False) -> tuple[bool, str]:
    """Apply (or reverse-apply) a unified diff cleanly using `git apply`."""
    patch_file = workdir / ".audit_candidate.patch"
    patch_file.write_text(diff_text.rstrip("\n") + "\n", encoding="utf-8")
    cmd = ["git", "apply", "--whitespace=nowarn"]
    if reverse:
        cmd.append("-R")
    cmd.append(str(patch_file.name))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        ok = proc.returncode == 0
        msg = (proc.stderr or proc.stdout).strip()
        return ok, msg
    finally:
        if patch_file.exists():
            patch_file.unlink()


class BidirectionalVerifier:
    """
    4-Step Bi-Directional Mutation & Regression Gate executed inside `--network none`
    (or internal service-bridge) Docker:
      1. Before Patch: `test_audit_repro.py` MUST FAIL (or >=1/5 runs in flakiness mode)
      2. After Patch: `test_audit_repro.py` MUST PASS (5/5 consecutive runs in flakiness mode)
      3. Existing Suite: full baseline test suite MUST PASS with zero new failures
      4. Reverse Check: revert source patch keeping `test_audit_repro.py` -> MUST FAIL again (>=1/5 runs in flakiness mode)
    """

    def __init__(self, docker_runner: DockerRunner) -> None:
        self.docker = docker_runner

    def _run_step(
        self,
        audit_image: str,
        verify_dir: Path,
        repro_test_relpath: str,
        step_name: str,
        expected: str,  # FAIL | PASS
        check_flakiness: bool,
        repeat_count: int,
        network_name: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> VerificationStepOutcome:
        base_cmd = f"python -m pytest {repro_test_relpath} -v --tb=short"

        def _exec_cmd(cmd: str):
            kwargs: Dict[str, object] = {}
            if network_name is not None:
                kwargs["network_name"] = network_name
            if extra_env is not None:
                kwargs["extra_env"] = extra_env
            return self.docker.run_offline_command(
                image_tag=audit_image,
                repo_path=verify_dir,
                command=cmd,
                **kwargs,  # type: ignore[arg-type]
            )

        if not check_flakiness or repeat_count <= 1:
            res = _exec_cmd(base_cmd)
            out = f"{res.stdout}\n{res.stderr}".strip()
            actual = "PASS" if res.exit_code == 0 else ("FAIL" if res.exit_code == 1 else "ERROR")
            passed_gate = (res.exit_code == 0) if expected == "PASS" else (res.exit_code == 1)
            return VerificationStepOutcome(
                name=step_name,
                expected=expected,
                actual=actual,
                passed_gate=passed_gate,
                exit_code=res.exit_code,
                duration_seconds=res.duration_seconds,
                output_excerpt=out[-2000:],
                runs_total=1,
                runs_passed=1 if res.exit_code == 0 else 0,
                runs_failed=1 if res.exit_code == 1 else 0,
            )

        # Stability / Concurrency Mode: try pytest-repeat first (`--count=N`)
        repeat_cmd = f"{base_cmd} --count={repeat_count}"
        rep_res = _exec_cmd(repeat_cmd)
        rep_out = f"{rep_res.stdout}\n{rep_res.stderr}".strip()

        # Fallback if `--count` isn't supported in a minimal environment (exit code 4 = CLI usage error)
        if rep_res.exit_code == 4 and "unrecognized arguments: --count" in rep_out:
            runs_passed = 0
            runs_failed = 0
            runs_error = 0
            total_dur = 0.0
            last_out = ""
            last_ec = 0
            for idx in range(repeat_count):
                r = _exec_cmd(base_cmd)
                total_dur += r.duration_seconds
                last_ec = r.exit_code
                last_out = f"{r.stdout}\n{r.stderr}".strip()
                if r.exit_code == 0:
                    runs_passed += 1
                elif r.exit_code == 1:
                    runs_failed += 1
                else:
                    runs_error += 1
            if expected == "PASS":
                gate_ok = runs_passed == repeat_count and runs_failed == 0 and runs_error == 0
                actual = "PASS" if gate_ok else ("ERROR" if runs_error > 0 and runs_failed == 0 else "FAIL")
            else:
                gate_ok = runs_failed >= 1 and runs_error == 0
                actual = "FAIL" if runs_failed >= 1 else ("ERROR" if runs_error > 0 else "PASS")
            return VerificationStepOutcome(
                name=step_name,
                expected=expected,
                actual=actual,
                passed_gate=gate_ok,
                exit_code=last_ec,
                duration_seconds=round(total_dur, 3),
                output_excerpt=last_out[-2000:],
                runs_total=repeat_count,
                runs_passed=runs_passed,
                runs_failed=runs_failed,
            )

        # Parse pytest-repeat output: look for per-iteration markers `[1/5]` or summary counts
        # Note: if a single test is repeated 5 times, pytest reports e.g. `3 passed, 2 failed` or `5 passed`
        parsed = parse_pytest_output(rep_out, rep_res.exit_code)
        # If multiple test items existed inside the repro file, normalize to runs_total=repeat_count for display
        # while strictly checking exit_code & counts
        if expected == "PASS":
            gate_ok = rep_res.exit_code == 0
            actual = "PASS" if gate_ok else ("ERROR" if rep_res.exit_code not in (0, 1) else "FAIL")
            runs_passed = repeat_count if gate_ok else max(0, repeat_count - max(1, parsed.failed))
            runs_failed = 0 if gate_ok else max(1, parsed.failed)
        else:
            gate_ok = rep_res.exit_code == 1
            actual = "FAIL" if gate_ok else ("PASS" if rep_res.exit_code == 0 else "ERROR")
            runs_failed = min(repeat_count, max(1, parsed.failed)) if gate_ok else 0
            runs_passed = max(0, repeat_count - runs_failed) if rep_res.exit_code in (0, 1) else 0

        return VerificationStepOutcome(
            name=step_name,
            expected=expected,
            actual=actual,
            passed_gate=gate_ok,
            exit_code=rep_res.exit_code,
            duration_seconds=rep_res.duration_seconds,
            output_excerpt=rep_out[-2000:],
            runs_total=repeat_count,
            runs_passed=runs_passed,
            runs_failed=runs_failed,
        )

    def verify(
        self,
        audit_image: str,
        repo_path: Path,
        repro_test_relpath: str,
        repro_test_code: str,
        candidate_diff: str,
        baseline: BaselineResult,
        check_flakiness: bool = False,
        repeat_count: int = 5,
        network_name: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> VerificationResult:
        # 0. Deterministic unidiff anti-cheating gate
        diff_audit = validate_patch_diff(candidate_diff)
        if not diff_audit.valid:
            return VerificationResult(
                verified=False,
                diff_audit=diff_audit,
                flaky_mode=check_flakiness,
                repeat_count=repeat_count if check_flakiness else 1,
                rejection_reason="; ".join(diff_audit.violations),
            )

        effective_repeat = repeat_count if check_flakiness else 1

        tmp_root = Path(tempfile.mkdtemp(prefix="audit_verify_"))
        verify_dir = tmp_root / "repo"
        try:
            shutil.copytree(
                repo_path.resolve(),
                verify_dir,
                ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache", ".env", ".env.*"),
            )
            repro_file = verify_dir / repro_test_relpath
            repro_file.parent.mkdir(parents=True, exist_ok=True)
            repro_file.write_text(repro_test_code, encoding="utf-8")

            # Step 1: Before Patch -> MUST FAIL (or >=1/N runs if check_flakiness)
            before_step = self._run_step(
                audit_image=audit_image,
                verify_dir=verify_dir,
                repro_test_relpath=repro_test_relpath,
                step_name="Before Patch",
                expected="FAIL",
                check_flakiness=check_flakiness,
                repeat_count=effective_repeat,
                network_name=network_name,
                extra_env=extra_env,
            )
            if not before_step.passed_gate:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=(
                        f"Fail-First gate failed: repro test returned {before_step.actual} "
                        f"({before_step.runs_failed}/{effective_repeat} failed, exit_code={before_step.exit_code})."
                    ),
                )

            # Step 2: Apply candidate patch & run repro test -> MUST PASS (5/5 if check_flakiness)
            applied, apply_err = _apply_git_patch(verify_dir, candidate_diff, reverse=False)
            if not applied:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=f"Patch failed to apply cleanly: {apply_err}",
                )

            after_step = self._run_step(
                audit_image=audit_image,
                verify_dir=verify_dir,
                repro_test_relpath=repro_test_relpath,
                step_name="After Patch",
                expected="PASS",
                check_flakiness=check_flakiness,
                repeat_count=effective_repeat,
                network_name=network_name,
                extra_env=extra_env,
            )
            if not after_step.passed_gate:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    after_patch=after_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=(
                        f"Candidate patch failed stability check ({after_step.runs_passed}/{effective_repeat} passed)."
                        if check_flakiness
                        else "Candidate patch did not make the reproduction test pass."
                    ),
                )

            # Step 3: Existing test suite regression check
            suite_cmd = baseline.test_command or "python -m pytest -v --tb=short"
            if "pytest" in suite_cmd and f"--ignore={repro_test_relpath}" not in suite_cmd:
                suite_cmd = f"{suite_cmd} --ignore={repro_test_relpath}"

            suite_kwargs: Dict[str, object] = {}
            if network_name is not None:
                suite_kwargs["network_name"] = network_name
            if extra_env is not None:
                suite_kwargs["extra_env"] = extra_env
            s_res = self.docker.run_offline_command(
                image_tag=audit_image,
                repo_path=verify_dir,
                command=suite_cmd,
                **suite_kwargs,  # type: ignore[arg-type]
            )
            s_out = f"{s_res.stdout}\n{s_res.stderr}".strip()
            parsed_suite = parse_pytest_output(s_out, s_res.exit_code)
            baseline_fail_set = set(baseline.failing_tests)
            new_failures = [
                t for t in parsed_suite.failing_tests if t not in baseline_fail_set
            ]
            suite_ok = (
                s_res.exit_code in (0, 5)
                or (len(new_failures) == 0 and parsed_suite.failed <= baseline.failed)
            )
            suite_step = VerificationStepOutcome(
                name="Existing Suite",
                expected="PASS",
                actual="PASS" if suite_ok else "FAIL",
                passed_gate=suite_ok,
                exit_code=s_res.exit_code,
                duration_seconds=s_res.duration_seconds,
                output_excerpt=s_out[-2000:],
            )
            if not suite_step.passed_gate:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    after_patch=after_step,
                    existing_suite=suite_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=(
                        f"Regression detected in existing test suite: {new_failures or s_out[-400:]}"
                    ),
                )

            # Step 4: Reverse Check (revert source patch while keeping test_audit_repro.py) -> MUST FAIL
            rev_ok, rev_err = _apply_git_patch(verify_dir, candidate_diff, reverse=True)
            if not rev_ok:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    after_patch=after_step,
                    existing_suite=suite_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=f"Reverse-check patch revert failed: {rev_err}",
                )

            reverse_step = self._run_step(
                audit_image=audit_image,
                verify_dir=verify_dir,
                repro_test_relpath=repro_test_relpath,
                step_name="Reverse Check",
                expected="FAIL",
                check_flakiness=check_flakiness,
                repeat_count=effective_repeat,
                network_name=network_name,
                extra_env=extra_env,
            )
            if not reverse_step.passed_gate:
                return VerificationResult(
                    verified=False,
                    diff_audit=diff_audit,
                    before_patch=before_step,
                    after_patch=after_step,
                    existing_suite=suite_step,
                    reverse_check=reverse_step,
                    flaky_mode=check_flakiness,
                    repeat_count=effective_repeat,
                    rejection_reason=(
                        "Reverse check failed: test_audit_repro.py did not fail after reverting patch "
                        "(indicates a tautological or flaky test)."
                    ),
                )

            return VerificationResult(
                verified=True,
                diff_audit=diff_audit,
                before_patch=before_step,
                after_patch=after_step,
                existing_suite=suite_step,
                reverse_check=reverse_step,
                flaky_mode=check_flakiness,
                repeat_count=effective_repeat,
            )
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)
