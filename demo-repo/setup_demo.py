"""Create a disposable Git repository from the demo files.

The generated repository is always created in a temporary directory by default
and never mutates the main SentinelOS checkout. Pass ``--dest`` to choose a
different directory outside the SentinelOS repository.

Usage::

    python demo-repo/setup_demo.py
    python demo-repo/setup_demo.py --dest /tmp/sentinelos-demo
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parent
DEMO_FILES = ("app.py", "test_app.py")


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _safe_destination(dest: Path) -> Path:
    resolved = dest.expanduser().resolve()
    repo_root = REPO_ROOT.resolve()
    if (
        resolved == repo_root
        or _is_within(resolved, repo_root)
        or _is_within(repo_root, resolved)
    ):
        raise SystemExit(
            "Refusing to create the demo repo inside or around the SentinelOS repository: "
            f"{resolved}"
        )
    return resolved


def _run_git(args: list[str], cwd: Path) -> None:
    command = ["git", "-c", f"safe.directory={cwd.resolve().as_posix()}", *args]
    completed = subprocess.run(
        command,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise SystemExit(f"git {' '.join(args)} failed: {detail}")


def setup_demo(dest: Path | None = None) -> Path:
    """Create and commit the disposable demo repository, returning its path."""

    if dest is None:
        target = Path(tempfile.mkdtemp(prefix="sentinelos-demo-")).resolve()
    else:
        target = _safe_destination(dest)
        if target.exists():
            if not target.is_dir():
                raise SystemExit(f"Destination exists and is not a directory: {target}")
            if any(target.iterdir()):
                raise SystemExit(f"Destination exists and is not empty: {target}")
        else:
            target.mkdir(parents=True, exist_ok=True)

    for filename in DEMO_FILES:
        shutil.copy2(DEMO_DIR / filename, target / filename)

    _run_git(["init", "-q"], target)
    _run_git(["config", "user.name", "SentinelOS Demo"], target)
    _run_git(["config", "user.email", "demo@sentinelos.local"], target)
    _run_git(["add", *DEMO_FILES], target)
    _run_git(["commit", "-q", "-m", "demo: initial app with pricing bug"], target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create a disposable SentinelOS demo Git repo.")
    parser.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="Optional destination directory outside the SentinelOS repository.",
    )
    args = parser.parse_args(argv)
    target = setup_demo(args.dest)
    print(f"Created disposable demo repository at: {target}")
    print(f"Run its failing test with: pytest -q {target}")
    print("This directory is temporary; remove it when finished.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
