"""Shared stdlib-only helpers for stash-sqlite-lab CI scripts."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TOOLCHAIN = "1.100.1"
DEFAULT_FORGE_VERSION = "v0.2.4"


def utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def exe_ext(family: str) -> str:
    """Return the platform executable suffix ('.exe' on Windows, else '')."""
    return ".exe" if family == "windows" or os.name == "nt" else ""


def safe_name(name: str) -> str:
    """Sanitize a command label for use as a log filename stem."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "cmd"


def normalize_arch(raw: str) -> str:
    """Normalize common CPU architecture aliases to 'x86_64' or 'arm64'."""
    val = (raw or "").strip().lower()
    if val in ("amd64", "x86_64", "x64"):
        return "x86_64"
    if val in ("arm64", "aarch64"):
        return "arm64"
    return val


def fmt_num(val: object, digits: int = 3) -> str:
    """Format a finite numeric value with fixed decimals, or '-' if absent."""
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return f"{val:.{digits}f}"
    return "-"


def fmt_bytes(val: object) -> str:
    """Format an integer byte count with thousands separators, or '-'."""
    if isinstance(val, int) and not isinstance(val, bool):
        return f"{val:,}"
    return "-"


def prepend_path(env: dict[str, str], directory: Path) -> dict[str, str]:
    """Return a copy of env with directory placed first on PATH."""
    updated = env.copy()
    dir_str = str(directory)
    parts = [p for p in updated.get("PATH", "").split(os.pathsep) if p and p != dir_str]
    updated["PATH"] = os.pathsep.join([dir_str] + parts)
    return updated


def binary_size(path: Path) -> int | None:
    """Return file size in bytes if path is a regular file, else None."""
    try:
        return path.stat().st_size if path.is_file() else None
    except OSError:
        return None


def get_load_proxy() -> dict:
    """Return system load averages via os.getloadavg when available."""
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            return {
                "available": True,
                "source": "os.getloadavg",
                "load_1m": round(l1, 4),
                "load_5m": round(l5, 4),
                "load_15m": round(l15, 4),
            }
        except OSError as exc:
            return {"available": False, "source": "os.getloadavg", "error": str(exc)}
    return {"available": False, "source": "unsupported"}


def fmt_load(proxy: dict | None) -> str:
    """Format a load proxy dict as '1m/5m/15m', or '-' when unavailable."""
    if isinstance(proxy, dict) and proxy.get("available"):
        return f"{proxy['load_1m']:.2f}/{proxy['load_5m']:.2f}/{proxy['load_15m']:.2f}"
    return "-"


def parse_json_stdout(res: dict) -> tuple[dict | list | None, str | None]:
    """Parse JSON stdout for a succeeded command result.

    Returns (parsed_value, parse_error). On non-zero exit returns (None, None).
    """
    if res.get("returncode") != 0:
        return None, None
    try:
        return json.loads((res.get("stdout") or "").strip()), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc}"


def command_record(res: dict) -> dict:
    """Strip full stdout/stderr text before storing a command record in JSON."""
    return {k: v for k, v in res.items() if k not in ("stdout", "stderr")}


def _rel_log_path(path: Path, results_dir: Path) -> str:
    """Return path relative to results_dir when possible."""
    try:
        return str(path.relative_to(results_dir))
    except ValueError:
        return str(path)


def run_cmd(
    label: str,
    cmd: list[str] | str,
    *,
    results_dir: Path,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 600,
    shell: bool = False,
    tag: str = "lab",
) -> dict:
    """Run a command, persisting stdout/stderr logs and timing metadata."""
    logs_dir = results_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    slug = safe_name(label)
    out_path = logs_dir / f"{slug}.stdout.log"
    err_path = logs_dir / f"{slug}.stderr.log"
    run_cwd = cwd if cwd is not None else Path.cwd()
    run_env = os.environ.copy() if env is None else env.copy()
    display_cmd = cmd if isinstance(cmd, str) else " ".join(str(x) for x in cmd)
    print(f"\n==> [{label}] {display_cmd} (cwd={run_cwd})", flush=True)

    load_before = get_load_proxy()
    start_utc = utc_now()
    t0 = time.perf_counter()
    stdout = ""
    stderr = ""
    returncode = -1
    timed_out = False
    spawn_error = None

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(run_cwd),
            env=run_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=shell,
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        stderr += f"\n[{tag}] command timed out after {timeout}s\n"
    except Exception as exc:
        spawn_error = f"{type(exc).__name__}: {exc}"
        stderr = f"[{tag}] failed to launch command: {spawn_error}\n"

    duration_s = round(time.perf_counter() - t0, 6)
    end_utc = utc_now()
    load_after = get_load_proxy()

    out_path.write_text(stdout, encoding="utf-8", errors="replace")
    err_path.write_text(stderr, encoding="utf-8", errors="replace")

    status_str = "OK" if returncode == 0 else ("TIMEOUT" if timed_out else f"FAIL({returncode})")
    print(f"<== [{label}] {status_str} in {duration_s:.3f}s", flush=True)
    if returncode != 0:
        tail = "\n".join((stderr or stdout).splitlines()[-25:])
        if tail:
            print(f"--- [{label}] failure tail ---\n{tail}\n---", flush=True)

    return {
        "label": label,
        "cmd": display_cmd,
        "cwd": str(run_cwd),
        "start_utc": start_utc,
        "end_utc": end_utc,
        "duration_s": duration_s,
        "load_before": load_before,
        "load_after": load_after,
        "returncode": returncode,
        "timed_out": timed_out,
        "spawn_error": spawn_error,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_log": _rel_log_path(out_path, results_dir),
        "stderr_log": _rel_log_path(err_path, results_dir),
    }


def cargo_supports_timings(cargo_exe: str, *, env: dict[str, str], cwd: Path | None = None) -> bool:
    """Return True if `cargo build --help` advertises `--timings`."""
    try:
        proc = subprocess.run(
            [cargo_exe, "build", "--help"],
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        return proc.returncode == 0 and "--timings" in f"{proc.stdout}\n{proc.stderr}"
    except Exception:
        return False


def collect_cargo_timings(target_dir: Path, dest_dir: Path, results_dir: Path) -> dict:
    """Copy target_dir/cargo-timings into dest_dir when present."""
    src_dir = target_dir / "cargo-timings"
    if not src_dir.is_dir():
        return {
            "timings_collected": False,
            "timings_dir": None,
            "timings_files": [],
        }
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src_dir, dest_dir)
    files = sorted(str(p.relative_to(dest_dir)) for p in dest_dir.rglob("*") if p.is_file())
    return {
        "timings_collected": True,
        "timings_dir": _rel_log_path(dest_dir, results_dir),
        "timings_files": files,
    }


def append_github_summary(lines: list[str]) -> bool:
    """Append markdown lines to GITHUB_STEP_SUMMARY when configured."""
    summary_path_str = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path_str:
        return False
    with Path(summary_path_str).open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return True
