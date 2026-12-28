"""Shared utilities for PortAudit."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
from typing import Any

FALLBACK_BIN_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_GREEN = "\033[32m"
ANSI_YELLOW = "\033[33m"
ANSI_RED = "\033[31m"
ANSI_CYAN = "\033[1;36m"


def use_color_for(stream: Any = None) -> bool:
    """Return True when ANSI colors should be emitted to stream."""
    target = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(target, "isatty", lambda: False)())


def colorize(text: str, code: str, use_color: bool) -> str:
    """Wrap text in ANSI color escape sequences when enabled."""
    if not use_color or not code:
        return text
    return f"{code}{text}{ANSI_RESET}"


def badge(level: str, use_color: bool) -> str:
    """Format a compact severity badge."""
    upper = level.upper()
    color_map = {
        "OK": ANSI_GREEN,
        "PASS": ANSI_GREEN,
        "BLOCKED": ANSI_GREEN,
        "LOCAL": ANSI_GREEN,
        "INFO": ANSI_CYAN,
        "RESTRICTED": ANSI_CYAN,
        "WARN": ANSI_YELLOW,
        "WARNING": ANSI_YELLOW,
        "UNKNOWN": ANSI_YELLOW,
        "FAIL": ANSI_RED,
        "EXPOSED": ANSI_RED,
        "CRITICAL": ANSI_RED,
        "SKIP": ANSI_DIM,
        "MULTICAST": ANSI_DIM,
    }
    return colorize(f"[{upper}]", color_map.get(upper, ""), use_color)


def find_bin(name: str) -> str | None:
    """Locate an executable, checking common sbin/bin directories if omitted from PATH."""
    found = shutil.which(name)
    if found:
        return found
    for directory in FALLBACK_BIN_DIRS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run_cmd(
    args: list[str],
    timeout: float = 5.0,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Safely execute a subprocess without raising on timeouts, missing binaries, or EACCES."""
    if not args or not args[0]:
        return 127, "", "binary not found"
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout:.1f}s"
    except FileNotFoundError:
        return 127, "", f"binary not found: {args[0]}"
    except PermissionError as exc:
        return 126, "", f"permission denied: {exc}"
    except OSError as exc:
        return 1, "", str(exc)


def default_data_dir() -> pathlib.Path:
    """Return the default directory for PortAudit baseline snapshots."""
    return pathlib.Path.home() / ".local" / "share" / "portaudit"
