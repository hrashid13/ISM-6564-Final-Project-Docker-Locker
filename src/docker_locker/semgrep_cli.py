"""Finding and running the real Semgrep CLI. There is deliberately no fallback matcher:
if Semgrep is missing, anything that needs it refuses to run and says how to install it.

Semgrep must be installed in its OWN environment, not the project's .venv: it pins an
older OpenTelemetry than ChromaDB needs, and installing both together breaks `import chromadb`.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

SEMGREP_INSTALL_HINT = """Semgrep is not installed (or not on your PATH). Install it in its own environment:

    uv tool install semgrep

then open a NEW terminal and check that `semgrep --version` works.
(Do not `pip install semgrep` into the project's .venv: it breaks ChromaDB.)
If the install fails on Windows, run Docker Locker inside WSL or the Docker image."""


class SemgrepNotInstalled(RuntimeError):
    def __init__(self) -> None:
        super().__init__(SEMGREP_INSTALL_HINT)


class SemgrepError(RuntimeError):
    """Semgrep ran but could not produce results (bad rule, crash, unreadable output)."""


def find_semgrep() -> Optional[str]:
    """PATH first, then where `uv tool install` puts it, in case the shell PATH was not updated."""
    found = shutil.which("semgrep")
    if found:
        return found
    exe = "semgrep.exe" if os.name == "nt" else "semgrep"
    candidate = Path.home() / ".local" / "bin" / exe
    return str(candidate) if candidate.exists() else None


def scratch_root() -> Path:
    """Where Semgrep's throwaway files go: .locker/tmp in the project (gitignored).
    Not the system temp folder: on Windows, Semgrep scanning freshly written files under
    %TEMP% took ~110 s per call versus ~5 s inside the project (antivirus scanning).
    Override with LOCKER_SCRATCH_DIR."""
    return Path(os.environ.get("LOCKER_SCRATCH_DIR") or Path.cwd() / ".locker" / "tmp")


@contextmanager
def scratch_dir(prefix: str = "semgrep-") -> Iterator[Path]:
    root = scratch_root()
    root.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def require_semgrep() -> str:
    path = find_semgrep()
    if not path:
        raise SemgrepNotInstalled()
    return path


def run_semgrep(config: str | Path, targets: Sequence[str | Path], *, timeout_s: int = 180) -> dict[str, Any]:
    """Run `semgrep --json` on exactly the given targets and return the parsed output.
    Raises SemgrepNotInstalled or SemgrepError. Rule problems come back in data["errors"].

    --no-git-ignore: these targets are files WE chose (self-test fixtures, evidence scans,
    test workspaces), often under the gitignored .locker/ folder. With git-aware targeting
    Semgrep would silently skip them and report no matches. (read_tools.py's scan does the
    same: its target is chosen explicitly too.)"""
    exe = require_semgrep()
    cmd = [exe, "--config", str(config), "--json", "--metrics=off", "--disable-version-check",
           "--quiet", "--no-git-ignore", *[str(t) for t in targets]]
    try:
        # stdin=DEVNULL: Semgrep must never inherit our standard input. Inside an MCP server
        # that is the protocol pipe, and on Windows an inherited stdin makes Semgrep hang.
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              stdin=subprocess.DEVNULL, check=False, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"semgrep timed out after {timeout_s}s") from exc
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        tail = (proc.stderr or proc.stdout or "").strip()[-500:]
        raise SemgrepError(f"semgrep exited {proc.returncode} without JSON output: {tail}") from exc


LOGIN_PLACEHOLDER = "requires login"
MAX_SNIPPET_LINES = 6


def matched_code(result: dict[str, Any], base: Optional[Path] = None) -> str:
    """The code a Semgrep result matched, read from the source file by line numbers.

    Newer Semgrep versions put the literal text "requires login" in extra.lines unless
    you are logged in to Semgrep's cloud service. The file on disk is the trustworthy
    source anyway, so read it there; fall back to extra.lines only if the file is unreadable."""
    start = int((result.get("start") or {}).get("line") or 1)
    end = int((result.get("end") or {}).get("line") or start)
    end = min(max(end, start), start + MAX_SNIPPET_LINES - 1)
    path = Path(str(result.get("path", "")))
    if base is not None and not path.is_absolute():
        path = Path(base) / path
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        snippet = "\n".join(lines[start - 1:end]).strip()
        if snippet:
            return snippet
    except (OSError, UnicodeDecodeError):
        pass
    fallback = str((result.get("extra") or {}).get("lines", "")).strip()
    return "" if fallback == LOGIN_PLACEHOLDER else fallback


def error_messages(data: dict[str, Any]) -> list[str]:
    out = []
    for e in data.get("errors") or []:
        msg = e.get("message") or e.get("long_msg") or e.get("short_msg") or str(e)
        out.append(" ".join(str(msg).split())[:300])
    return out
