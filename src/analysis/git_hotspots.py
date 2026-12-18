from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from git import GitCommandError, InvalidGitRepositoryError, Repo

from src.analysis.ast_mapper import IGNORED_DIRS, is_test_file


@dataclass
class FileHotspot:
    file_path: str
    commit_count: int
    insertions: int
    deletions: int
    total_churn: int
    last_commit_sha: str
    last_commit_message: str
    recent_authors: List[str] = field(default_factory=list)
    churn_score: float = 0.0


def prepare_target_repository(
    repo_source: str,
    destination: Path,
    branch: Optional[str] = None,
    commit_hash: Optional[str] = None,
    strip_future_commits: bool = True,
) -> Dict[str, str]:
    """
    Clone a remote Git URL or copy a local repository into `destination`.

    When `commit_hash` is specified and `strip_future_commits` is True, future
    commits/tags/remotes are stripped so the agent cannot peek at future fixes.
    """
    if destination.exists():
        shutil.rmtree(destination, ignore_errors=True)
    destination.parent.mkdir(parents=True, exist_ok=True)

    source_path = Path(repo_source).expanduser()
    is_local = source_path.exists() and source_path.is_dir()

    if is_local:
        def _ignore(_dir: str, names: List[str]) -> List[str]:
            ignored = []
            for n in names:
                low = n.lower()
                if n in (".venv", "venv", "node_modules", "__pycache__", ".audits"):
                    ignored.append(n)
                elif low == ".env" or (low.startswith(".env.") and low != ".env.example"):
                    ignored.append(n)
            return ignored

        shutil.copytree(source_path.resolve(), destination, ignore=_ignore, dirs_exist_ok=True)
        try:
            repo = Repo(destination)
        except InvalidGitRepositoryError:
            repo = Repo.init(destination)
            repo.git.add(A=True)
            if repo.is_dirty(untracked_files=True):
                repo.index.commit("Initial snapshot for autonomous audit")
    else:
        clone_kwargs: Dict[str, str] = {}
        if branch:
            clone_kwargs["branch"] = branch
        repo = Repo.clone_from(repo_source, destination, **clone_kwargs)
        for env_file in destination.rglob(".env*"):
            if env_file.is_file() and env_file.name.lower() != ".env.example":
                try:
                    env_file.unlink()
                except OSError:
                    pass

    if branch and not commit_hash:
        try:
            repo.git.checkout(branch)
        except GitCommandError:
            pass

    if commit_hash:
        repo.git.checkout(commit_hash)
        if strip_future_commits:
            _strip_future_git_history(repo, commit_hash)

    head_sha = "uncommitted"
    active_branch = "detached"
    try:
        head_sha = repo.head.commit.hexsha[:12]
        if not repo.head.is_detached:
            active_branch = repo.active_branch.name
    except Exception:
        pass

    return {
        "repo_path": str(destination.resolve()),
        "head_sha": head_sha,
        "branch": active_branch,
        "source": repo_source,
    }


def _strip_future_git_history(repo: Repo, target_commit: str) -> None:
    """Remove branches, tags, and remotes that could expose commits newer than target_commit."""
    repo.git.checkout("-B", "audit-baseline", target_commit)
    for br in list(repo.branches):
        if br.name != "audit-baseline":
            repo.git.branch("-D", br.name)
    for tag in list(repo.tags):
        repo.git.tag("-d", tag.name)
    for remote in list(repo.remotes):
        repo.git.remote("remove", remote.name)
    # Remove any lingering refs outside refs/heads/audit-baseline (e.g. refs/remotes/*)
    refs_raw = repo.git.for_each_ref("--format=%(refname)").splitlines()
    for ref in refs_raw:
        ref = ref.strip()
        if ref and ref != "refs/heads/audit-baseline":
            try:
                repo.git.update_ref("-d", ref)
            except Exception:
                pass
    try:
        repo.git.reflog("expire", "--expire=now", "--all")
        repo.git.gc("--prune=now")
    except Exception:
        pass


def analyze_git_hotspots(
    repo_path: Path, commit_limit: int = 20
) -> Dict[str, FileHotspot]:
    """Analyze recent Git commit churn (`git log -n commit_limit`) per source file."""
    try:
        repo = Repo(repo_path)
    except InvalidGitRepositoryError:
        return {}

    aggregates: Dict[str, FileHotspot] = {}
    try:
        commits = list(repo.iter_commits(max_count=commit_limit))
    except Exception:
        return {}

    for commit in commits:
        sha = commit.hexsha[:8]
        msg = (commit.message or "").strip().splitlines()[0][:120]
        author = commit.author.name if commit.author else "unknown"
        try:
            file_stats = commit.stats.files
        except Exception:
            continue

        for raw_path, stats in file_stats.items():
            rel = raw_path.replace("\\", "/")
            if any(part in IGNORED_DIRS for part in rel.split("/")):
                continue
            if is_test_file(rel):
                continue
            ins = int(stats.get("insertions", 0))
            dels = int(stats.get("deletions", 0))
            churn = ins + dels
            if rel not in aggregates:
                aggregates[rel] = FileHotspot(
                    file_path=rel,
                    commit_count=0,
                    insertions=0,
                    deletions=0,
                    total_churn=0,
                    last_commit_sha=sha,
                    last_commit_message=msg,
                    recent_authors=[],
                )
            item = aggregates[rel]
            item.commit_count += 1
            item.insertions += ins
            item.deletions += dels
            item.total_churn += churn
            if author not in item.recent_authors:
                item.recent_authors.append(author)

    if not aggregates:
        return {}

    max_commits = max((h.commit_count for h in aggregates.values()), default=1) or 1
    max_churn = max((h.total_churn for h in aggregates.values()), default=1) or 1
    for h in aggregates.values():
        freq_norm = h.commit_count / max_commits
        churn_norm = h.total_churn / max_churn
        h.churn_score = round(0.6 * freq_norm + 0.4 * churn_norm, 4)

    return aggregates


def get_recent_diff_summary(repo_path: Path, commit_count: int = 5) -> str:
    """Return compact summary of recent commits for triage context."""
    try:
        repo = Repo(repo_path)
        commits = list(repo.iter_commits(max_count=commit_count))
    except Exception:
        return "(No git history available)"

    lines: List[str] = []
    for c in commits:
        msg = (c.message or "").strip().splitlines()[0][:100]
        files = ", ".join(list(c.stats.files.keys())[:5])
        lines.append(f"- {c.hexsha[:8]}: {msg} [{files}]")
    return "\n".join(lines) if lines else "(No commits found)"
