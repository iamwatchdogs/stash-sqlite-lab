#!/usr/bin/env python3
"""Collect reproducible, sanitized CI diagnostics before and after lab runs.

Stdlib-only and cross-platform (Linux, macOS, Windows).
- `before`: captures git identity, source checksums, and system snapshot only
  (never invokes cargo/rustc/rustup/debuggers so Cargo caches stay cold).
- `after`: additionally captures toolchain versions, `rustc -vV`,
  `cargo metadata --locked --format-version 1 --filter-platform <host>`,
  `cargo tree --locked` (normal Cargo network allowed only post-measurement),
  executable checksums, artifact manifest, installed debugger versions,
  before/after deltas, and an optional opt-in batch debugger smoke probe
  (`LAB_DEBUG_PROBE=1` or `--debug-probe`).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
BINARY_NAMES = ("stash-sqlite-lab", "stress")
DEFAULT_PROBE_ARGS = ("100", "1", "baseline")
DEFAULT_CMD_TIMEOUT = 30
DEFAULT_CARGO_TIMEOUT = 60
DEFAULT_PROBE_TIMEOUT = 30
MAX_DIRTY_PATHS = 100
MAX_MODULES = 64
MAX_DEBUGGER_DIAG_LINES = 12
MAX_DEBUGGER_DIAG_CHARS = 1024
DEFAULT_DEBUGGER_CFG_TIMEOUT = 5
PATH_METADATA_KEYS = frozenset(
    {
        "manifest_path",
        "workspace_root",
        "target_directory",
        "build_directory",
        "file",
    }
)
MINIMAL_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TMP",
    "TEMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "TZ",
)
TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
SKIP_WALK_DIRS = frozenset({".git", "target", "__pycache__"})

_USER_POSIX_RE = re.compile(r"/(?:Users|home)/[^/\s'\")]+")
_USER_WIN_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s'\")]+", re.IGNORECASE)
_ABS_PAREN_PATH_RE = re.compile(r"\((?:/|[A-Za-z]:\\)[^)\r\n]+\)")
_FILE_URL_RE = re.compile(r"path\+file://[^\s#\"']+")
_LLDB_IMAGE_RE = re.compile(r"^\[\s*\d+\]\s+(\S+)\s*$")
_LLDB_EXIT_RE = re.compile(
    r"\bexited with status\s*=\s*(-?\d+)(?:\s*\((0x[0-9a-fA-F]+)\))?",
    re.IGNORECASE,
)
_GDB_EXIT_NORMAL_RE = re.compile(
    r"(?:\binferior\b.*\bexited normally\b|\bprogram exited normally\b|\bprocess\b.*\bexited normally\b|\bexited normally\b)",
    re.IGNORECASE,
)
_GDB_EXIT_CODE_RE = re.compile(
    r"\bexited with code\s+(0[xX][0-9a-fA-F]+|[0-9]+)\b",
    re.IGNORECASE,
)
_GDB_CONFIG_TARGET_RE = re.compile(r"--target=([A-Za-z0-9_.-]+)")
_GDB_CONFIG_HOST_RE = re.compile(r"--host=([A-Za-z0-9_.-]+)")
_CDB_LM_RE = re.compile(
    r"^[0-9a-fA-F`]+\s+[0-9a-fA-F`]+\s+([A-Za-z0-9._-]+)\s+\("
)
_CDB_MODLOAD_RE = re.compile(
    r"^ModLoad:\s+[0-9a-fA-F`]+\s+[0-9a-fA-F`]+\s+(.+)$",
    re.IGNORECASE,
)
_CDB_EXIT_EVENT_RE = re.compile(
    r"\bexit process\b[^,\r\n]*,\s*code\s+(0n\d+|(?:0x)?[0-9a-fA-F]+)\b",
    re.IGNORECASE,
)
_CDB_EXIT_RE = re.compile(
    r"\bexit(?:ed with)?\s+code\s+(0n\d+|(?:0x)?[0-9a-fA-F]+)\b",
    re.IGNORECASE,
)
_TRIPLE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_MODULE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
_PERMISSION_HINT_RE = re.compile(
    r"(operation not permitted|permission denied|ptrace|debugserver|"
    r"attach failed|process launch failed|access is denied|developer mode|"
    r"elevation required|cannot attach|not permitted)",
    re.IGNORECASE,
)
_PROBLEM_HINT_RE = re.compile(
    r"(not in executable format|file format not recognized|wrong architecture|"
    r"incompatible architecture|bad executable|invalid machine type|"
    r"not a valid win32 application|error creating process|unable to create process|"
    r"createprocess[^\r\n]*failed|waitforevent failed|dll not found|"
    r"status_dll_not_found|program received signal|program terminated with signal|"
    r"unknown target exception|second chance exception|first chance exception|"
    r"access violation|don't know how to run|the program is not being run|"
    r"no executable file specified|cannot open|failed to launch|win32 error)",
    re.IGNORECASE,
)
_DIAG_PRIORITY_RE = re.compile(
    r"(error|warning|failed|exception|signal|exit|denied|permitted|"
    r"ptrace|debugserver|attach|launch|win32|architecture|format|"
    r"not being run|dll|timeout|timed out)",
    re.IGNORECASE,
)
_SECRET_AUTH_RE = re.compile(
    r"(?i)\b(authorization\s*:\s*bearer|bearer)\s+[^\s'\"]+"
)
_SECRET_KV_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|access[_-]?key|"
    r"auth(?:orization)?|cookie|session[_-]?id|private[_-]?key)\s*([:=])\s*[^\s,;'\"]+"
)
_SECRET_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,})\b"
)
_PID_INLINE_RE = re.compile(
    r"\b(process|pid)\s+(\d+)\b",
    re.IGNORECASE,
)
_ABS_UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9_<])/(?:[A-Za-z0-9._-]+/){2,}[A-Za-z0-9._+-]+")
_ABS_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\\/\s'\")]+\\){1,}[^\\/\s'\")]+")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in TRUTHY_VALUES


def resolve_safe(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except OSError:
        return path.absolute()


def is_within(path: Path, root: Path) -> bool:
    try:
        resolve_safe(path).relative_to(resolve_safe(root))
        return True
    except ValueError:
        return False


def detect_family(raw_family: str | None = None) -> str:
    fam = (raw_family or "").strip().lower()
    if fam in ("linux", "macos", "windows"):
        return fam
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows" or os.name == "nt":
        return "windows"
    return "linux"


def exe_ext(family: str) -> str:
    return ".exe" if family == "windows" else ""


def sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file() or path.is_symlink():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def aggregate_file_hash(entries: list[dict[str, Any]]) -> str:
    lines = [f"{e['sha256']}  {e['path']}\n" for e in entries if e.get("sha256")]
    return sha256_text("".join(lines))


def minimal_env(source: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if source is None else source
    out: dict[str, str] = {}
    for key in MINIMAL_ENV_KEYS:
        if key in src:
            out[key] = src[key]
    return out


class PathSanitizer:
    """Replaces known runner/system roots with placeholders and blocks external paths."""

    def __init__(
        self,
        *,
        repo_root: Path,
        results_dir: Path,
        runner_temp: Path | None = None,
        cargo_home: Path | None = None,
        rustup_home: Path | None = None,
        temp_dir: Path | None = None,
        home_dir: Path | None = None,
    ) -> None:
        self.repo_root = resolve_safe(repo_root)
        self.results_dir = resolve_safe(results_dir)
        self.runner_temp = resolve_safe(runner_temp) if runner_temp else None

        roots: list[tuple[Path, str]] = [
            (repo_root, "<workspace>"),
            (results_dir, "<results>"),
        ]
        if runner_temp:
            roots.append((runner_temp, "<runner-temp>"))
        if cargo_home:
            roots.append((cargo_home, "<cargo-home>"))
        if rustup_home:
            roots.append((rustup_home, "<rustup-home>"))
        if temp_dir:
            roots.append((temp_dir, "<temp>"))
        if home_dir:
            roots.append((home_dir, "<home>"))

        deduped: dict[str, tuple[str, str]] = {}
        for root, label in roots:
            for candidate in (root, resolve_safe(root)):
                key = str(candidate).rstrip("/\\")
                if len(key) <= 2:
                    continue
                deduped.setdefault(key, (key, label))
        self._roots_text = sorted(
            deduped.values(), key=lambda item: len(item[0]), reverse=True
        )
        deduped_paths: dict[str, tuple[Path, str]] = {}
        for root, label in roots:
            resolved = resolve_safe(root)
            key = str(resolved).rstrip("/\\")
            if len(key) <= 2:
                continue
            deduped_paths.setdefault(key, (resolved, label))
        self._roots = sorted(
            deduped_paths.values(), key=lambda item: len(str(item[0])), reverse=True
        )
        self.allowed_roots = [
            r for r in (self.repo_root, self.results_dir, self.runner_temp, temp_dir) if r
        ]

    @classmethod
    def from_env(cls, repo_root: Path, results_dir: Path) -> "PathSanitizer":
        runner_temp_raw = os.environ.get("RUNNER_TEMP")
        runner_temp = Path(runner_temp_raw) if runner_temp_raw else None
        cargo_home_raw = os.environ.get("CARGO_HOME")
        rustup_home_raw = os.environ.get("RUSTUP_HOME")
        try:
            home_dir: Path | None = Path.home()
        except (OSError, RuntimeError):
            home_dir = None
        cargo_home = (
            Path(cargo_home_raw)
            if cargo_home_raw
            else (home_dir / ".cargo" if home_dir else None)
        )
        rustup_home = (
            Path(rustup_home_raw)
            if rustup_home_raw
            else (home_dir / ".rustup" if home_dir else None)
        )
        return cls(
            repo_root=repo_root,
            results_dir=results_dir,
            runner_temp=runner_temp,
            cargo_home=cargo_home,
            rustup_home=rustup_home,
            temp_dir=Path(tempfile.gettempdir()),
            home_dir=home_dir,
        )

    def is_allowed_path(self, path: Path) -> bool:
        return any(is_within(path, root) for root in self.allowed_roots)

    def sanitize_path(self, path: Path | str | None) -> str | None:
        if path is None:
            return None
        raw = str(path).strip()
        if not raw:
            return None
        candidate = resolve_safe(Path(raw))
        for root, label in self._roots:
            try:
                rel = candidate.relative_to(root)
                rel_posix = rel.as_posix()
                return label if rel_posix == "." else f"{label}/{rel_posix}"
            except ValueError:
                continue
        if Path(raw).is_absolute() or re.match(r"^[A-Za-z]:[\\/]", raw):
            return "<external-path>"
        return self.sanitize_text(raw)

    def sanitize_text(self, value: str | None, *, multiline: bool = False) -> str | None:
        if not value:
            return None
        text = str(value)
        if not multiline:
            text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
        else:
            text = text.replace("\r\n", "\n").replace("\r", "\n")

        for root_str, label in self._roots_text:
            for variant in {root_str, root_str.replace("\\", "/"), root_str.replace("/", "\\")}:
                if os.name == "nt":
                    text = re.sub(re.escape(variant), label, text, flags=re.IGNORECASE)
                else:
                    text = text.replace(variant, label)

        text = _USER_POSIX_RE.sub("/<user>", text)
        text = _USER_WIN_RE.sub(r"<drive>\\Users\\<user>", text)
        if multiline:
            text = _ABS_PAREN_PATH_RE.sub("(<external-path>)", text)
        return text or None

    def sanitize_json(self, obj: Any, *, key: str | None = None) -> Any:
        if isinstance(obj, dict):
            return {k: self.sanitize_json(v, key=str(k)) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.sanitize_json(item, key=key) for item in obj]
        if isinstance(obj, str):
            if key in PATH_METADATA_KEYS:
                return self.sanitize_path(obj)
            sanitized = self.sanitize_text(obj) or ""
            def _replace_file_url(match: re.Match[str]) -> str:
                token = match.group(0)
                if "<workspace>" in token or "<cargo-home>" in token or "<runner-temp>" in token:
                    return token
                return "path+file://<external-path>"
            return _FILE_URL_RE.sub(_replace_file_url, sanitized)
        return obj


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = DEFAULT_CMD_TIMEOUT,
    sanitizer: PathSanitizer | None = None,
) -> dict[str, Any]:
    """Run a command safely without a shell and with stdin disconnected."""
    import time

    def _clean(text: str | None) -> str:
        if not text:
            return ""
        return (sanitizer.sanitize_text(text) if sanitizer else text.strip()) or ""

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return {
            "status": "ok" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "duration_s": round(time.monotonic() - t0, 4),
            "reason": None if proc.returncode == 0 else _clean(proc.stderr or f"exit code {proc.returncode}"),
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "duration_s": round(time.monotonic() - t0, 4),
            "reason": f"timed out after {timeout}s",
        }
    except FileNotFoundError:
        return {
            "status": "unavailable",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "duration_s": 0.0,
            "reason": "executable not found",
        }
    except OSError as exc:
        return {
            "status": "error",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "duration_s": round(time.monotonic() - t0, 4),
            "reason": _clean(str(exc)),
        }


def collect_run_context(phase: str, family: str) -> dict[str, Any]:
    """Collect safe, non-secret workflow metadata without dumping os.environ or private IDs."""
    return {
        "phase": phase,
        "platform": os.environ.get("CELL_PLATFORM_NAME") or None,
        "runner_label": os.environ.get("CELL_RUNNER_OS") or None,
        "family": family,
        "expected_arch": os.environ.get("CELL_EXPECTED_ARCH") or None,
        "host_arch": platform.machine() or None,
        "method": os.environ.get("CELL_METHOD") or None,
        "rustup_toolchain": os.environ.get("RUSTUP_TOOLCHAIN") or None,
        "forge_version": os.environ.get("FORGE_VERSION") or None,
    }


def collect_git_identity(repo_root: Path, sanitizer: PathSanitizer) -> dict[str, Any]:
    git_exe = shutil.which("git")
    if not git_exe:
        return {"available": False, "reason": "git not found on PATH"}

    commit_res = run_cmd(
        [git_exe, "rev-parse", "HEAD"], cwd=repo_root, sanitizer=sanitizer
    )
    if commit_res["status"] != "ok":
        return {"available": False, "reason": commit_res["reason"] or "git rev-parse HEAD failed"}

    tree_res = run_cmd(
        [git_exe, "rev-parse", "HEAD^{tree}"], cwd=repo_root, sanitizer=sanitizer
    )
    status_res = run_cmd(
        [git_exe, "--no-optional-locks", "status", "--porcelain=v1", "-z"],
        cwd=repo_root,
        sanitizer=sanitizer,
    )

    dirty_paths: list[str] = []
    if status_res["status"] == "ok":
        entries = status_res["stdout"].split("\0")
        idx = 0
        while idx < len(entries):
            entry = entries[idx]
            idx += 1
            if len(entry) < 4:
                continue
            code = entry[:2]
            rel = entry[3:]
            # Rename/copy entries carry an extra NUL-separated source path.
            if code[0] in ("R", "C") and idx < len(entries):
                idx += 1
            dirty_paths.append(sanitizer.sanitize_text(rel) or rel)
        dirty_paths.sort()

    return {
        "available": True,
        "commit": commit_res["stdout"].strip() or None,
        "tree": tree_res["stdout"].strip() if tree_res["status"] == "ok" else None,
        "is_dirty": bool(dirty_paths) if status_res["status"] == "ok" else None,
        "dirty_count": len(dirty_paths) if status_res["status"] == "ok" else None,
        "dirty_paths": dirty_paths[:MAX_DIRTY_PATHS],
        "dirty_paths_truncated": len(dirty_paths) > MAX_DIRTY_PATHS,
        "status_reason": None if status_res["status"] == "ok" else status_res["reason"],
    }


def _collect_load_avg() -> dict[str, Any]:
    if not hasattr(os, "getloadavg"):
        return {"available": False, "reason": "os.getloadavg unsupported on this platform"}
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
        return {"available": False, "reason": str(exc)}


def _parse_proc_meminfo(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts:
            continue
        try:
            num = int(parts[0])
        except ValueError:
            continue
        unit = parts[1].lower() if len(parts) > 1 else ""
        values[key.strip()] = num * 1024 if unit == "kb" else num
    return values


def _parse_vm_stat(text: str) -> dict[str, int] | None:
    page_match = re.search(r"page size of (\d+) bytes", text)
    if not page_match:
        return None
    page_size = int(page_match.group(1))
    pages: dict[str, int] = {}
    for line in text.splitlines():
        match = re.match(r"^([^:]+):\s+(\d+)\.?$", line.strip())
        if match:
            pages[match.group(1).strip().lower()] = int(match.group(2))
    free = pages.get("pages free", 0)
    inactive = pages.get("pages inactive", 0)
    speculative = pages.get("pages speculative", 0)
    purgeable = pages.get("pages purgeable", 0)
    active = pages.get("pages active", 0)
    wired = pages.get("pages wired down", 0)
    return {
        "page_size_bytes": page_size,
        "available_bytes": (free + inactive + speculative + purgeable) * page_size,
        "free_bytes": free * page_size,
        "active_bytes": active * page_size,
        "wired_bytes": wired * page_size,
    }


def _collect_memory_windows() -> dict[str, Any]:
    class _MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    try:
        stat = _MemoryStatusEx()
        stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            return {"available": False, "reason": "GlobalMemoryStatusEx returned false"}
        return {
            "available": True,
            "source": "GlobalMemoryStatusEx",
            "total_bytes": int(stat.ullTotalPhys),
            "available_bytes": int(stat.ullAvailPhys),
            "pagefile_total_bytes": int(stat.ullTotalPageFile),
            "pagefile_available_bytes": int(stat.ullAvailPageFile),
        }
    except (AttributeError, OSError) as exc:
        return {"available": False, "reason": f"windows memory query failed: {exc}"}


def _collect_memory(family: str, sanitizer: PathSanitizer) -> dict[str, Any]:
    if family == "windows":
        return _collect_memory_windows()
    if family == "linux":
        meminfo_path = Path("/proc/meminfo")
        try:
            parsed = _parse_proc_meminfo(meminfo_path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            return {"available": False, "reason": f"cannot read /proc/meminfo: {exc}"}
        return {
            "available": True,
            "source": "/proc/meminfo",
            "total_bytes": parsed.get("MemTotal"),
            "available_bytes": parsed.get("MemAvailable"),
            "free_bytes": parsed.get("MemFree"),
            "swap_total_bytes": parsed.get("SwapTotal"),
            "swap_free_bytes": parsed.get("SwapFree"),
        }
    if family == "macos":
        sysctl_res = run_cmd(["sysctl", "-n", "hw.memsize"], sanitizer=sanitizer, timeout=10)
        vm_res = run_cmd(["vm_stat"], sanitizer=sanitizer, timeout=10)
        total_bytes: int | None = None
        if sysctl_res["status"] == "ok":
            try:
                total_bytes = int(sysctl_res["stdout"].strip())
            except ValueError:
                total_bytes = None
        vm_parsed = _parse_vm_stat(vm_res["stdout"]) if vm_res["status"] == "ok" else None
        if total_bytes is None and vm_parsed is None:
            return {"available": False, "reason": vm_res["reason"] or sysctl_res["reason"] or "vm_stat unavailable"}
        out: dict[str, Any] = {
            "available": True,
            "source": "sysctl+vm_stat",
            "total_bytes": total_bytes,
        }
        if vm_parsed:
            out.update(vm_parsed)
        return out
    return {"available": False, "reason": f"unsupported family: {family}"}


def _collect_filesystem(
    targets: dict[str, Path], sanitizer: PathSanitizer
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label, path in targets.items():
        if not path.exists():
            out[label] = {
                "available": False,
                "path": sanitizer.sanitize_path(path),
                "reason": "directory does not exist",
            }
            continue
        try:
            usage = shutil.disk_usage(path)
            out[label] = {
                "available": True,
                "path": sanitizer.sanitize_path(path),
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            }
        except OSError as exc:
            out[label] = {
                "available": False,
                "path": sanitizer.sanitize_path(path),
                "reason": sanitizer.sanitize_text(str(exc)),
            }
    return out


def collect_system_snapshot(
    family: str,
    repo_root: Path,
    results_dir: Path,
    runner_temp: Path | None,
    sanitizer: PathSanitizer,
) -> dict[str, Any]:
    targets: dict[str, Path] = {
        "workspace": repo_root,
        "results_dir": results_dir,
    }
    if runner_temp:
        targets["runner_temp"] = runner_temp
    targets["temp"] = Path(tempfile.gettempdir())
    return {
        "load_avg": _collect_load_avg(),
        "memory": _collect_memory(family, sanitizer),
        "filesystem": _collect_filesystem(targets, sanitizer),
    }


def _list_source_files(repo_root: Path, results_dir: Path) -> tuple[list[Path], str]:
    git_exe = shutil.which("git")
    if git_exe:
        res = run_cmd([git_exe, "ls-files", "-z"], cwd=repo_root)
        if res["status"] == "ok":
            files = [repo_root / rel for rel in res["stdout"].split("\0") if rel]
            return files, "git ls-files"

    files = []
    results_resolved = resolve_safe(results_dir)
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_WALK_DIRS and resolve_safe(cur / d) != results_resolved
        )
        for fname in sorted(filenames):
            files.append(cur / fname)
    return files, "filesystem walk"


def collect_source_checksums(
    repo_root: Path, results_dir: Path
) -> dict[str, Any]:
    root_resolved = resolve_safe(repo_root)
    raw_files, source = _list_source_files(repo_root, results_dir)
    entries: list[dict[str, Any]] = []
    skipped = 0
    total_bytes = 0
    seen: set[str] = set()

    for path in raw_files:
        if path.is_symlink() or not path.is_file():
            continue
        resolved = resolve_safe(path)
        if not is_within(resolved, root_resolved):
            skipped += 1
            continue
        rel = resolved.relative_to(root_resolved).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        digest = sha256_file(resolved)
        if digest is None:
            skipped += 1
            continue
        try:
            size = resolved.stat().st_size
        except OSError:
            skipped += 1
            continue
        total_bytes += size
        entries.append({"path": rel, "bytes": size, "sha256": digest})

    entries.sort(key=lambda item: item["path"])
    return {
        "source": source,
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "skipped_count": skipped,
        "tree_sha256": aggregate_file_hash(entries),
        "files": entries,
    }


def collect_executable_checksums(
    repo_root: Path,
    runner_temp: Path | None,
    family: str,
    sanitizer: PathSanitizer,
) -> dict[str, Any]:
    ext = exe_ext(family)
    platform_name = os.environ.get("CELL_PLATFORM_NAME") or ""
    method = os.environ.get("CELL_METHOD") or ""

    candidates: list[tuple[str, Path]] = [
        ("default", repo_root / "target" / "release"),
    ]
    cargo_target_raw = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target_raw:
        candidates.append(("cargo_target_dir", Path(cargo_target_raw) / "release"))
    if runner_temp and platform_name and method:
        candidates.append(
            ("cache_rebuild", runner_temp / f"target-cache-{platform_name}-{method}" / "release")
        )
    if runner_temp and platform_name:
        candidates.append(
            ("paired_default", runner_temp / f"paired-default-target-{platform_name}" / "release")
        )

    entries: list[dict[str, Any]] = []
    seen_paths: set[Path] = set()
    for label, directory in candidates:
        if not sanitizer.is_allowed_path(directory):
            entries.append(
                {
                    "label": label,
                    "name": None,
                    "path": "<external-path>",
                    "exists": False,
                    "bytes": None,
                    "sha256": None,
                    "reason": "skipped path outside allowed roots",
                }
            )
            continue
        dir_resolved = resolve_safe(directory)
        if dir_resolved in seen_paths:
            continue
        seen_paths.add(dir_resolved)
        for name in BINARY_NAMES:
            bin_path = dir_resolved / f"{name}{ext}"
            exists = bin_path.is_file() and not bin_path.is_symlink()
            size = None
            digest = None
            reason = None
            if exists:
                try:
                    size = bin_path.stat().st_size
                except OSError as exc:
                    reason = sanitizer.sanitize_text(str(exc))
                digest = sha256_file(bin_path)
            else:
                reason = "not found"
            entries.append(
                {
                    "label": label,
                    "name": name,
                    "path": sanitizer.sanitize_path(bin_path),
                    "exists": exists,
                    "bytes": size,
                    "sha256": digest,
                    "reason": reason,
                }
            )
    return {"executables": entries}


def _find_lab_binary(
    repo_root: Path, family: str, sanitizer: PathSanitizer
) -> Path | None:
    ext = exe_ext(family)
    name = f"stash-sqlite-lab{ext}"
    candidates = [repo_root / "target" / "release" / name]
    cargo_target_raw = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target_raw:
        candidates.insert(0, Path(cargo_target_raw) / "release" / name)
    for cand in candidates:
        if sanitizer.is_allowed_path(cand) and cand.is_file() and not cand.is_symlink():
            return resolve_safe(cand)
    return None


def _parse_rustc_verbose(text: str, sanitizer: PathSanitizer) -> dict[str, Any]:
    fields: dict[str, str] = {}
    lines: list[str] = []
    for raw in text.splitlines():
        line = sanitizer.sanitize_text(raw)
        if not line:
            continue
        lines.append(line)
        if ":" in line:
            key, val = line.split(":", 1)
            norm_key = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
            if norm_key:
                fields[norm_key] = val.strip()
    return {"fields": fields, "lines": lines}


def _redact_secrets(text: str) -> str:
    text = _SECRET_AUTH_RE.sub(r"\1 <redacted>", text)
    text = _SECRET_KV_RE.sub(r"\1\2<redacted>", text)
    text = _SECRET_PREFIX_RE.sub("<redacted>", text)
    return text


def _normalize_arch(raw: str | None) -> str | None:
    if not raw:
        return None
    low = raw.strip().lower()
    if not low:
        return None
    head = low.split("-", 1)[0]
    if head in ("arm64", "aarch64") or "arm64" in low or "aarch64" in low:
        return "arm64"
    if head in ("x86_64", "amd64", "x64") or "x86_64" in low or "amd64" in low:
        return "x64"
    if head in ("i386", "i486", "i586", "i686", "x86") or "i686" in low or "i386" in low:
        return "x86"
    return head


def _is_file(path: str) -> bool:
    try:
        return Path(path).is_file()
    except OSError:
        return False


def _windows_program_files_roots() -> list[Path]:
    roots: list[Path] = []
    seen: set[str] = set()
    for key in ("ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"):
        raw = os.environ.get(key)
        if not raw:
            continue
        norm = raw.strip().rstrip("\\/")
        if not norm:
            continue
        low = norm.lower()
        if low in seen:
            continue
        seen.add(low)
        roots.append(Path(norm))
    return roots


def _debugger_candidates(
    tool: str,
    family: str,
    *,
    host_arch: str | None = None,
    rustc_host: str | None = None,
) -> list[tuple[str, str]]:
    """Return ordered (path, source_label) candidates for a debugger."""
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(path: str | None, source: str) -> None:
        if not path:
            return
        norm = path.lower() if family == "windows" else path
        if norm in seen:
            return
        seen.add(norm)
        candidates.append((path, source))

    if family == "windows":
        norm_arch = _normalize_arch(rustc_host) or _normalize_arch(host_arch) or _normalize_arch(platform.machine())
        if tool == "cdb":
            if norm_arch == "arm64":
                arch_dirs: tuple[str, ...] = ("arm64",)
            elif norm_arch == "x64":
                arch_dirs = ("x64",)
            else:
                arch_dirs = ("x64", "arm64")
            for root in _windows_program_files_roots():
                for arch_dir in arch_dirs:
                    _add(
                        str(root / "Windows Kits" / "10" / "Debuggers" / arch_dir / "cdb.exe"),
                        f"windows-kits-{arch_dir}",
                    )
            _add(shutil.which("cdb"), "path")
            return candidates
        if tool == "lldb":
            _add(shutil.which("lldb"), "path")
            for root in _windows_program_files_roots():
                _add(str(root / "LLVM" / "bin" / "lldb.exe"), "llvm-program-files")
            return candidates

    _add(shutil.which(tool), "path")
    return candidates


def _find_debugger_executable(
    tool: str,
    family: str,
    *,
    host_arch: str | None = None,
    rustc_host: str | None = None,
) -> tuple[str | None, str | None]:
    for path, source in _debugger_candidates(
        tool, family, host_arch=host_arch, rustc_host=rustc_host
    ):
        if source == "path" or _is_file(path):
            return path, source
    return None, None


def _probe_version(
    tool: str,
    args: list[str],
    sanitizer: PathSanitizer,
    *,
    stderr_ok: bool = False,
    executable: str | None = None,
    not_found_reason: str = "not found on PATH",
) -> dict[str, Any]:
    exe = executable if executable is not None else shutil.which(tool)
    if not exe:
        return {"available": False, "version": None, "reason": not_found_reason}
    res = run_cmd([exe, *args], sanitizer=sanitizer, timeout=10)
    raw = (res["stdout"] or "").strip()
    if not raw and stderr_ok:
        raw = (res["stderr"] or "").strip()
    first = sanitizer.sanitize_text(raw.splitlines()[0]) if raw else None
    if res["status"] == "ok" or (stderr_ok and first):
        return {"available": True, "version": first, "reason": None}
    return {
        "available": False,
        "version": first,
        "reason": res["reason"] or f"exit code {res['returncode']}",
    }


def collect_toolchains(sanitizer: PathSanitizer) -> dict[str, Any]:
    """Collect toolchain versions and `rustc -vV`. Call only in `after` phase."""
    tools: dict[str, Any] = {
        "python": {
            "available": True,
            "version": f"{platform.python_implementation()} {platform.python_version()}",
            "reason": None,
        },
        "git": _probe_version("git", ["--version"], sanitizer),
        "rustc": _probe_version("rustc", ["--version"], sanitizer),
        "cargo": _probe_version("cargo", ["--version"], sanitizer),
        "rustup": _probe_version("rustup", ["--version"], sanitizer),
    }

    rustc_exe = shutil.which("rustc")
    if rustc_exe:
        rv = run_cmd([rustc_exe, "-vV"], sanitizer=sanitizer, timeout=10)
        if rv["status"] == "ok":
            tools["rustc_verbose"] = {
                "available": True,
                **_parse_rustc_verbose(rv["stdout"], sanitizer),
                "reason": None,
            }
        else:
            tools["rustc_verbose"] = {
                "available": False,
                "fields": {},
                "lines": [],
                "reason": rv["reason"],
            }
    else:
        tools["rustc_verbose"] = {
            "available": False,
            "fields": {},
            "lines": [],
            "reason": "rustc not found on PATH",
        }

    rustup_exe = shutil.which("rustup")
    if rustup_exe:
        active = run_cmd([rustup_exe, "show", "active-toolchain"], sanitizer=sanitizer, timeout=10)
        tools["rustup_active_toolchain"] = {
            "available": active["status"] == "ok",
            "value": sanitizer.sanitize_text(active["stdout"]) if active["status"] == "ok" else None,
            "reason": None if active["status"] == "ok" else active["reason"],
        }
    else:
        tools["rustup_active_toolchain"] = {
            "available": False,
            "value": None,
            "reason": "rustup not found on PATH",
        }

    c_compilers: dict[str, Any] = {}
    for cc in ("cc", "clang", "gcc"):
        if shutil.which(cc):
            c_compilers[cc] = _probe_version(cc, ["--version"], sanitizer)
    if shutil.which("cl"):
        c_compilers["cl"] = _probe_version("cl", [], sanitizer, stderr_ok=True)
    tools["c_compilers"] = c_compilers
    return tools


def collect_cargo_dependency_data(
    repo_root: Path,
    diag_dir: Path,
    sanitizer: PathSanitizer,
    *,
    rustc_host: str | None = None,
) -> dict[str, Any]:
    """Capture locked post-run cargo metadata and tree. Call only in `after` phase.

    Normal Cargo network access is allowed here (no `--offline`) because this runs
    strictly after benchmark measurements so CI can resolve locked metadata and
    platform-filtered dependency graphs reliably.
    """
    cargo_exe = shutil.which("cargo")
    if not cargo_exe:
        reason = "cargo not found on PATH"
        return {
            "metadata": {"status": "unavailable", "reason": reason},
            "tree": {"status": "unavailable", "reason": reason},
        }

    limitations: list[str] = []
    meta_cmd = [cargo_exe, "metadata", "--locked", "--format-version", "1"]
    filter_platform: str | None = None
    if rustc_host and _TRIPLE_TOKEN_RE.match(rustc_host.strip()):
        filter_platform = rustc_host.strip()
        meta_cmd.extend(["--filter-platform", filter_platform])
    else:
        limitations.append(
            "rustc host triple unavailable; ran cargo metadata without --filter-platform"
        )

    # cargo metadata --locked --format-version 1 [--filter-platform <rustc-host>]
    meta_res = run_cmd(
        meta_cmd,
        cwd=repo_root,
        timeout=DEFAULT_CARGO_TIMEOUT,
        sanitizer=sanitizer,
    )
    meta_summary: dict[str, Any]
    if meta_res["status"] == "ok":
        try:
            raw_meta = json.loads(meta_res["stdout"])
            clean_meta = sanitizer.sanitize_json(raw_meta)
            out_path = diag_dir / "cargo-metadata.json"
            payload = json.dumps(clean_meta, indent=2, sort_keys=True) + "\n"
            out_path.write_text(payload, encoding="utf-8")
            packages = clean_meta.get("packages") if isinstance(clean_meta, dict) else []
            resolve_obj = clean_meta.get("resolve") if isinstance(clean_meta, dict) else None
            nodes = resolve_obj.get("nodes") if isinstance(resolve_obj, dict) else []
            meta_summary = {
                "status": "ok",
                "file": "diagnostics/cargo-metadata.json",
                "bytes": out_path.stat().st_size,
                "sha256": sha256_file(out_path),
                "package_count": len(packages) if isinstance(packages, list) else None,
                "resolve_node_count": len(nodes) if isinstance(nodes, list) else None,
                "filter_platform": filter_platform,
                "offline": False,
                "duration_s": meta_res["duration_s"],
                "reason": None,
                "limitations": limitations,
            }
        except (json.JSONDecodeError, OSError) as exc:
            meta_summary = {
                "status": "error",
                "file": None,
                "filter_platform": filter_platform,
                "offline": False,
                "duration_s": meta_res["duration_s"],
                "reason": sanitizer.sanitize_text(f"failed to process metadata: {exc}"),
                "limitations": limitations,
            }
    else:
        meta_summary = {
            "status": meta_res["status"],
            "file": None,
            "filter_platform": filter_platform,
            "offline": False,
            "duration_s": meta_res["duration_s"],
            "reason": sanitizer.sanitize_text(_redact_secrets(meta_res["reason"] or "")),
            "limitations": limitations,
        }

    # cargo tree --locked
    tree_res = run_cmd(
        [cargo_exe, "tree", "--locked"],
        cwd=repo_root,
        timeout=DEFAULT_CARGO_TIMEOUT,
        sanitizer=sanitizer,
    )
    tree_summary: dict[str, Any]
    if tree_res["status"] == "ok":
        try:
            clean_tree = (
                sanitizer.sanitize_text(tree_res["stdout"], multiline=True) or ""
            ).rstrip("\n") + "\n"
            out_path = diag_dir / "cargo-tree.txt"
            out_path.write_text(clean_tree, encoding="utf-8")
            tree_summary = {
                "status": "ok",
                "file": "diagnostics/cargo-tree.txt",
                "bytes": out_path.stat().st_size,
                "sha256": sha256_file(out_path),
                "line_count": len(clean_tree.splitlines()),
                "offline": False,
                "duration_s": tree_res["duration_s"],
                "reason": None,
            }
        except OSError as exc:
            tree_summary = {
                "status": "error",
                "file": None,
                "offline": False,
                "duration_s": tree_res["duration_s"],
                "reason": sanitizer.sanitize_text(f"failed to write tree: {exc}"),
            }
    else:
        tree_summary = {
            "status": tree_res["status"],
            "file": None,
            "offline": False,
            "duration_s": tree_res["duration_s"],
            "reason": sanitizer.sanitize_text(_redact_secrets(tree_res["reason"] or "")),
        }

    return {"metadata": meta_summary, "tree": tree_summary}


def _check_gdb_target_compatibility(
    executable: str,
    version_text: str | None,
    family: str,
    *,
    host_arch: str | None,
    rustc_host: str | None,
    sanitizer: PathSanitizer,
) -> dict[str, Any]:
    """Inspect gdb target/host architecture so we never force wrong-arch gdb on Windows ARM."""
    norm_host = _normalize_arch(rustc_host) or _normalize_arch(host_arch) or _normalize_arch(platform.machine())
    cfg_res = run_cmd(
        [executable, "--configuration"],
        timeout=DEFAULT_DEBUGGER_CFG_TIMEOUT,
        sanitizer=sanitizer,
    )
    cfg_text = f"{cfg_res['stdout']}\n{cfg_res['stderr']}" if cfg_res["status"] == "ok" else ""
    target_match = _GDB_CONFIG_TARGET_RE.search(cfg_text)
    host_match = _GDB_CONFIG_HOST_RE.search(cfg_text)
    target_triple = target_match.group(1) if target_match else None
    host_triple = host_match.group(1) if host_match else None
    target_arch = _normalize_arch(target_triple)

    if target_arch is None:
        hint_source = f"{executable} {version_text or ''}".lower()
        if any(tok in hint_source for tok in ("mingw64", "x86_64", "amd64", "win64")):
            target_arch = "x64"
        elif any(tok in hint_source for tok in ("i686", "i386", "win32")):
            target_arch = "x86"
        elif any(tok in hint_source for tok in ("aarch64", "arm64", "clangarm64")):
            target_arch = "arm64"

    compatible: bool | None = True
    note: str | None = None
    if family == "windows" and norm_arch_is_arm64(norm_host):
        if target_arch == "arm64":
            compatible = True
            note = "gdb reports arm64 target; MSVC PDB symbol support may still be limited"
        elif target_arch is not None:
            compatible = False
            note = (
                f"gdb target arch ({target_arch}) does not match Windows arm64 host; "
                "refusing to force wrong-arch gdb"
            )
        else:
            compatible = None
            note = (
                "gdb target arch could not be verified as arm64 on Windows ARM; "
                "refusing to force potentially wrong-arch gdb"
            )
    elif norm_host and target_arch and target_arch != norm_host:
        compatible = False
        note = f"gdb target arch ({target_arch}) does not match host arch ({norm_host})"

    return {
        "target_triple": target_triple,
        "host_triple": host_triple,
        "target_arch": target_arch,
        "arch_compatible": compatible,
        "compatibility_note": note,
    }


def norm_arch_is_arm64(norm_arch: str | None) -> bool:
    return norm_arch == "arm64"


def collect_debugger_versions(
    sanitizer: PathSanitizer,
    *,
    family: str | None = None,
    host_arch: str | None = None,
    rustc_host: str | None = None,
    resolved_paths: dict[str, tuple[str, str]] | None = None,
) -> dict[str, Any]:
    fam = detect_family(family)
    norm_host = _normalize_arch(rustc_host) or _normalize_arch(host_arch) or _normalize_arch(platform.machine())
    specs = (
        ("gdb", ["--version"], False, "not found on PATH"),
        (
            "lldb",
            ["--version"],
            False,
            "not found on PATH or standard LLVM install paths"
            if fam == "windows"
            else "not found on PATH",
        ),
        (
            "cdb",
            ["-version"],
            True,
            "not found on PATH or Windows Kits/10/Debuggers"
            if fam == "windows"
            else "not found on PATH",
        ),
    )
    out: dict[str, Any] = {}
    for tool, args, stderr_ok, missing_reason in specs:
        if resolved_paths is not None and tool in resolved_paths:
            exe, source = resolved_paths[tool]
        else:
            found_exe, found_source = _find_debugger_executable(
                tool, fam, host_arch=host_arch, rustc_host=rustc_host
            )
            exe, source = found_exe, found_source

        info = _probe_version(
            tool,
            args,
            sanitizer,
            stderr_ok=stderr_ok,
            executable=exe,
            not_found_reason=missing_reason,
        )
        info["source"] = source if exe else None
        info["path"] = sanitizer.sanitize_path(exe) if exe else None
        if tool == "gdb" and info.get("available") and exe:
            info.update(
                _check_gdb_target_compatibility(
                    exe,
                    info.get("version"),
                    fam,
                    host_arch=host_arch,
                    rustc_host=rustc_host,
                    sanitizer=sanitizer,
                )
            )
        elif tool == "cdb" and info.get("available"):
            if source == "windows-kits-arm64":
                info["target_arch"] = "arm64"
                info["arch_compatible"] = norm_arch_is_arm64(norm_host) if norm_host else True
            elif source == "windows-kits-x64":
                info["target_arch"] = "x64"
                info["arch_compatible"] = (norm_host == "x64") if norm_host else True
        out[tool] = info
    return out


def _clean_module_name(raw: str) -> str | None:
    base = Path(raw.replace("\\", "/")).name.strip()
    if not base or not _MODULE_TOKEN_RE.match(base):
        return None
    return base


def _parse_int_exit_code(raw: str, *, default_base: int) -> int | None:
    token = raw.strip()
    if not token:
        return None
    low = token.lower()
    try:
        if low.startswith("0x"):
            return int(low, 16)
        if low.startswith("0n"):
            return int(low[2:], 10)
        if default_base == 8:
            if len(token) > 1 and token.startswith("0") and all(ch in "01234567" for ch in token):
                return int(token, 8)
            return int(token, 10)
        return int(token, default_base)
    except ValueError:
        return None


def _format_debugger_diagnostic(
    stdout: str,
    stderr: str,
    sanitizer: PathSanitizer | None,
) -> tuple[str | None, bool]:
    """Return a bounded, sanitized, secret-redacted diagnostic snippet."""
    raw_lines: list[str] = []
    for chunk in (stderr, stdout):
        if not chunk:
            continue
        for line in chunk.replace("\r\n", "\n").replace("\r", "\n").splitlines():
            stripped = line.strip()
            if stripped:
                raw_lines.append(stripped)
    if not raw_lines:
        return None, False

    truncated = len(raw_lines) > MAX_DEBUGGER_DIAG_LINES
    if truncated:
        priority = [ln for ln in raw_lines if _DIAG_PRIORITY_RE.search(ln)]
        if priority:
            selected = priority[:MAX_DEBUGGER_DIAG_LINES]
        else:
            half = MAX_DEBUGGER_DIAG_LINES // 2
            selected = raw_lines[:half] + raw_lines[-(MAX_DEBUGGER_DIAG_LINES - half) :]
    else:
        selected = raw_lines

    cleaned_lines: list[str] = []
    for line in selected:
        text = _redact_secrets(line)
        if sanitizer is not None:
            text = sanitizer.sanitize_text(text) or ""
        else:
            text = _USER_POSIX_RE.sub("/<user>", text)
            text = _USER_WIN_RE.sub(r"<drive>\\Users\\<user>", text)
        text = _PID_INLINE_RE.sub(r"\1 <pid>", text)
        text = _ABS_WIN_PATH_RE.sub("<external-path>", text)
        text = _ABS_UNIX_PATH_RE.sub("<external-path>", text)
        if text:
            cleaned_lines.append(text)

    if not cleaned_lines:
        return None, False

    joined = "\n".join(cleaned_lines)
    if len(joined) > MAX_DEBUGGER_DIAG_CHARS:
        suffix = " ...[truncated]"
        joined = joined[: MAX_DEBUGGER_DIAG_CHARS - len(suffix)].rstrip() + suffix
        truncated = True
    return joined, truncated


def _parse_debugger_evidence(
    tool: str,
    stdout: str,
    stderr: str,
    *,
    sanitizer: PathSanitizer | None = None,
    include_diagnostics: bool = False,
) -> dict[str, Any]:
    """Extract non-secret exit status, module basenames, and bounded failure diagnostics."""
    combined = f"{stdout}\n{stderr}"
    exit_code: int | None = None
    exit_evidence: str | None = None
    modules: set[str] = set()

    if tool == "lldb":
        match = _LLDB_EXIT_RE.search(combined)
        if match:
            exit_code = _parse_int_exit_code(match.group(1), default_base=10)
            if exit_code is not None:
                exit_evidence = "lldb_exited_with_status"
        for line in stdout.splitlines():
            m_img = _LLDB_IMAGE_RE.match(line.strip())
            if m_img:
                name = _clean_module_name(m_img.group(1))
                if name:
                    modules.add(name)
    elif tool == "gdb":
        if _GDB_EXIT_NORMAL_RE.search(combined):
            exit_code = 0
            exit_evidence = "gdb_exited_normally"
        else:
            match = _GDB_EXIT_CODE_RE.search(combined)
            if match:
                # GDB emits hex with 0x prefix, octal with leading 0 (e.g. 012 -> 10),
                # or plain decimal on some Win32/MinGW builds.
                exit_code = _parse_int_exit_code(match.group(1), default_base=8)
                if exit_code is not None:
                    exit_evidence = "gdb_exited_with_code"
    elif tool == "cdb":
        match = _CDB_EXIT_EVENT_RE.search(combined)
        if match:
            exit_code = _parse_int_exit_code(match.group(1), default_base=16)
            if exit_code is not None:
                exit_evidence = "cdb_exit_event"
        else:
            match = _CDB_EXIT_RE.search(combined)
            if match:
                exit_code = _parse_int_exit_code(match.group(1), default_base=16)
                if exit_code is not None:
                    exit_evidence = "cdb_exited_with_code"
        for line in stdout.splitlines():
            stripped = line.strip()
            m_lm = _CDB_LM_RE.match(stripped)
            if m_lm:
                name = _clean_module_name(m_lm.group(1))
                if name:
                    modules.add(name)
                continue
            m_mod = _CDB_MODLOAD_RE.match(stripped)
            if m_mod:
                name = _clean_module_name(m_mod.group(1))
                if name:
                    modules.add(name)

    sorted_mods = sorted(modules)
    perm_match = _PERMISSION_HINT_RE.search(combined)
    prob_match = _PROBLEM_HINT_RE.search(combined)
    perm_hint = perm_match.group(1).lower() if perm_match else None
    prob_hint = prob_match.group(1).lower() if prob_match else None

    diag_text: str | None = None
    diag_truncated = False
    if (
        include_diagnostics
        or exit_code is None
        or exit_code != 0
        or perm_hint is not None
        or prob_hint is not None
    ):
        diag_text, diag_truncated = _format_debugger_diagnostic(stdout, stderr, sanitizer)

    return {
        "target_exit_code": exit_code,
        "exit_evidence": exit_evidence,
        "module_count": len(sorted_mods),
        "module_basenames": sorted_mods[:MAX_MODULES],
        "modules_truncated": len(sorted_mods) > MAX_MODULES,
        "permission_hint": perm_hint,
        "problem_hint": prob_hint,
        "diagnostics_text": diag_text,
        "diagnostics_truncated": diag_truncated,
    }


def _debugger_command(tool: str, binary: Path) -> list[str]:
    if tool == "lldb":
        return [
            tool,
            "-b",
            "-Q",
            "-o",
            "image list -b",
            "-o",
            f"run {' '.join(DEFAULT_PROBE_ARGS)}",
            "-o",
            "quit",
            "--",
            str(binary),
        ]
    if tool == "gdb":
        return [
            tool,
            "-batch",
            "-nx",
            "-ex",
            "set confirm off",
            "-ex",
            "set pagination off",
            "-ex",
            "run",
            "-ex",
            "quit",
            "--args",
            str(binary),
            *DEFAULT_PROBE_ARGS,
        ]
    if tool == "cdb":
        return [tool, "-c", "lm;g;.lastevent;q", str(binary), *DEFAULT_PROBE_ARGS]
    raise ValueError(f"unsupported debugger: {tool}")


def _preferred_debuggers(family: str) -> tuple[str, ...]:
    if family == "windows":
        return ("cdb", "lldb", "gdb")
    if family == "macos":
        return ("lldb", "gdb")
    return ("gdb", "lldb")


def run_debugger_smoke_probe(
    family: str,
    lab_binary: Path | None,
    debuggers: dict[str, Any],
    *,
    enabled: bool,
    sanitizer: PathSanitizer,
    timeout: int = DEFAULT_PROBE_TIMEOUT,
    host_arch: str | None = None,
    rustc_host: str | None = None,
    resolved_paths: dict[str, tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Run an opt-in, post-measurement tiny batch run under a compatible debugger."""
    if not enabled:
        return {
            "status": "skipped",
            "reason": "disabled (opt-in via LAB_DEBUG_PROBE=1 or --debug-probe)",
        }
    if lab_binary is None:
        return {
            "status": "unavailable",
            "reason": "built stash-sqlite-lab executable not found",
        }

    norm_host = _normalize_arch(rustc_host) or _normalize_arch(host_arch) or _normalize_arch(platform.machine())
    skipped_debuggers: list[dict[str, str]] = []
    limitations: list[str] = []
    chosen: str | None = None

    for name in _preferred_debuggers(family):
        info = debuggers.get(name) or {}
        if not info.get("available"):
            continue
        compat = info.get("arch_compatible")
        if name == "gdb" and family == "windows" and norm_arch_is_arm64(norm_host):
            if compat is not True:
                note = info.get("compatibility_note") or (
                    "gdb target arch could not be verified as arm64 on Windows ARM; "
                    "refusing to force potentially wrong-arch gdb"
                )
                skipped_debuggers.append({"debugger": name, "reason": note})
                limitations.append(note)
                continue
        if compat is False:
            note = info.get("compatibility_note") or f"{name} architecture incompatible with host"
            skipped_debuggers.append({"debugger": name, "reason": note})
            limitations.append(note)
            continue
        chosen = name
        break

    if not chosen:
        if skipped_debuggers:
            skipped_names = ", ".join(item["debugger"] for item in skipped_debuggers)
            reason = f"no compatible debugger available; skipped {skipped_names}"
        elif family == "windows":
            reason = "no supported debugger (cdb/lldb/gdb) found on PATH or standard install paths"
        else:
            reason = "no supported debugger (gdb/lldb) found on PATH"
        return {
            "status": "unavailable",
            "reason": reason,
            "target_exit_code": None,
            "skipped_debuggers": skipped_debuggers,
            "limitations": limitations,
        }

    chosen_info = debuggers.get(chosen) or {}
    if chosen_info.get("compatibility_note"):
        limitations.append(str(chosen_info["compatibility_note"]))

    cmd = _debugger_command(chosen, lab_binary)
    exe: str | None = None
    if resolved_paths is not None and chosen in resolved_paths:
        exe = resolved_paths[chosen][0]
    else:
        exe, _ = _find_debugger_executable(
            chosen, family, host_arch=host_arch, rustc_host=rustc_host
        )
    if exe:
        cmd[0] = exe

    res = run_cmd(
        cmd,
        env=minimal_env(),
        timeout=timeout,
        sanitizer=sanitizer,
    )
    if res["status"] == "timeout":
        limitations.append(f"{chosen} probe exceeded {timeout}s timeout; no exit status assumed")
        return {
            "status": "unavailable",
            "debugger": chosen,
            "duration_s": res["duration_s"],
            "target_exit_code": None,
            "reason": f"{chosen} probe timed out after {timeout}s (debugger attach may be restricted)",
            "skipped_debuggers": skipped_debuggers,
            "limitations": limitations,
        }
    if res["status"] == "unavailable":
        return {
            "status": "unavailable",
            "debugger": chosen,
            "duration_s": res["duration_s"],
            "target_exit_code": None,
            "reason": res["reason"],
            "skipped_debuggers": skipped_debuggers,
            "limitations": limitations,
        }

    evidence = _parse_debugger_evidence(
        chosen,
        res["stdout"],
        res["stderr"],
        sanitizer=sanitizer,
        include_diagnostics=(res["returncode"] != 0),
    )
    perm_hint = evidence.pop("permission_hint")
    prob_hint = evidence.pop("problem_hint")
    if evidence["target_exit_code"] is None:
        limitations.append(
            "target exit status could not be determined from debugger output; no exit code assumed"
        )
        if perm_hint:
            reason = f"{chosen} launch restricted ({perm_hint})"
        elif prob_hint:
            reason = f"{chosen} did not report target exit status ({prob_hint})"
        elif res["returncode"] != 0:
            reason = f"{chosen} exited with code {res['returncode']} without target exit status"
        else:
            reason = f"{chosen} exited with code 0 without reporting a target exit status"
        return {
            "status": "unavailable",
            "debugger": chosen,
            "debugger_returncode": res["returncode"],
            "duration_s": res["duration_s"],
            "args": list(DEFAULT_PROBE_ARGS),
            "reason": reason,
            "skipped_debuggers": skipped_debuggers,
            "limitations": limitations,
            **evidence,
        }

    if perm_hint:
        limitations.append(f"debugger emitted permission hint: {perm_hint}")
    if prob_hint:
        limitations.append(f"debugger emitted problem hint: {prob_hint}")

    return {
        "status": "ok" if evidence["target_exit_code"] == 0 else "error",
        "debugger": chosen,
        "debugger_returncode": res["returncode"],
        "duration_s": res["duration_s"],
        "args": list(DEFAULT_PROBE_ARGS),
        "reason": (
            None
            if evidence["target_exit_code"] == 0
            else f"target exit code {evidence['target_exit_code']}"
        ),
        "skipped_debuggers": skipped_debuggers,
        "limitations": limitations,
        **evidence,
    }


def compute_system_delta(
    before_doc: dict[str, Any] | None, after_doc: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(before_doc, dict):
        return {"available": False, "reason": "diagnostics/before.json not found"}

    delta: dict[str, Any] = {"available": True, "reason": None}
    try:
        t0 = datetime.fromisoformat(before_doc["timestamp_utc"])
        t1 = datetime.fromisoformat(after_doc["timestamp_utc"])
        delta["elapsed_s"] = round((t1 - t0).total_seconds(), 3)
    except (KeyError, TypeError, ValueError):
        delta["elapsed_s"] = None

    b_sys = before_doc.get("system") or {}
    a_sys = after_doc.get("system") or {}

    b_load = b_sys.get("load_avg") or {}
    a_load = a_sys.get("load_avg") or {}
    if b_load.get("available") and a_load.get("available"):
        delta["load_avg_delta"] = {
            k: round(a_load[k] - b_load[k], 4)
            for k in ("load_1m", "load_5m", "load_15m")
            if isinstance(a_load.get(k), (int, float)) and isinstance(b_load.get(k), (int, float))
        }
    else:
        delta["load_avg_delta"] = None

    b_mem = (b_sys.get("memory") or {}).get("available_bytes")
    a_mem = (a_sys.get("memory") or {}).get("available_bytes")
    if isinstance(b_mem, int) and isinstance(a_mem, int):
        delta["memory_available_delta_bytes"] = a_mem - b_mem
    else:
        delta["memory_available_delta_bytes"] = None

    b_fs = b_sys.get("filesystem") or {}
    a_fs = a_sys.get("filesystem") or {}
    fs_delta: dict[str, int] = {}
    for label in sorted(set(b_fs) & set(a_fs)):
        b_free = (b_fs.get(label) or {}).get("free_bytes")
        a_free = (a_fs.get(label) or {}).get("free_bytes")
        if isinstance(b_free, int) and isinstance(a_free, int):
            fs_delta[label] = a_free - b_free
    delta["filesystem_free_delta_bytes"] = fs_delta

    b_tree = (before_doc.get("source_checksums") or {}).get("tree_sha256")
    a_tree = (after_doc.get("source_checksums") or {}).get("tree_sha256")
    delta["source_unchanged"] = (b_tree == a_tree) if (b_tree and a_tree) else None
    return delta


def build_artifact_manifest(results_dir: Path, manifest_path: Path) -> dict[str, Any]:
    root = resolve_safe(results_dir)
    manifest_resolved = resolve_safe(manifest_path)
    entries: list[dict[str, Any]] = []
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            resolved = resolve_safe(fpath)
            if resolved == manifest_resolved or not is_within(resolved, root):
                continue
            digest = sha256_file(resolved)
            if digest is None:
                continue
            try:
                size = resolved.stat().st_size
            except OSError:
                continue
            total_bytes += size
            entries.append(
                {
                    "path": resolved.relative_to(root).as_posix(),
                    "bytes": size,
                    "sha256": digest,
                }
            )

    entries.sort(key=lambda item: item["path"])
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": utc_now(),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "manifest_sha256": aggregate_file_hash(entries),
        "files": entries,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {
        "file": "diagnostics/manifest.json",
        "file_count": manifest["file_count"],
        "total_bytes": manifest["total_bytes"],
        "manifest_sha256": manifest["manifest_sha256"],
    }


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect reproducible, sanitized diagnostics before or after lab runs."
    )
    parser.add_argument("phase", choices=("before", "after"))
    parser.add_argument(
        "--debug-probe",
        action="store_true",
        help="Opt in to a tiny post-measurement batch run under gdb/lldb/cdb (after phase only).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    phase: str = args.phase

    repo_root = Path.cwd()
    results_dir = Path(
        os.environ.get("RESULTS_DIR") or Path(tempfile.gettempdir()) / "lab-results"
    )
    diag_dir = results_dir / "diagnostics"
    diag_dir.mkdir(parents=True, exist_ok=True)

    runner_temp_raw = os.environ.get("RUNNER_TEMP")
    runner_temp = Path(runner_temp_raw) if runner_temp_raw else None
    family = detect_family(os.environ.get("CELL_FAMILY"))
    sanitizer = PathSanitizer.from_env(repo_root, results_dir)

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": utc_now(),
        "run": collect_run_context(phase, family),
        "git": collect_git_identity(repo_root, sanitizer),
        "system": collect_system_snapshot(
            family, repo_root, results_dir, runner_temp, sanitizer
        ),
        "source_checksums": collect_source_checksums(repo_root, results_dir),
        "executables": collect_executable_checksums(
            repo_root, runner_temp, family, sanitizer
        ),
    }

    if phase == "before":
        report["note"] = (
            "Toolchains, cargo metadata/tree, and debugger checks deferred to 'after' "
            "to avoid warming Cargo caches before compilation."
        )
        out_path = diag_dir / "before.json"
        _write_json(out_path, report)
        print(f"Wrote diagnostics to {sanitizer.sanitize_path(out_path)}")
        return 0

    # `after` phase: safe to query toolchains, Cargo metadata/tree, debuggers, and manifest.
    before_doc = _load_json(diag_dir / "before.json")
    report["delta_vs_before"] = compute_system_delta(before_doc, report)
    toolchains = collect_toolchains(sanitizer)
    report["toolchains"] = toolchains
    rustc_host = ((toolchains.get("rustc_verbose") or {}).get("fields") or {}).get("host")
    host_arch = report["run"].get("host_arch")
    report["cargo"] = collect_cargo_dependency_data(
        repo_root, diag_dir, sanitizer, rustc_host=rustc_host
    )

    resolved_debuggers: dict[str, tuple[str, str]] = {}
    for tool in ("gdb", "lldb", "cdb"):
        exe, source = _find_debugger_executable(
            tool, family, host_arch=host_arch, rustc_host=rustc_host
        )
        if exe and source:
            resolved_debuggers[tool] = (exe, source)

    debuggers = collect_debugger_versions(
        sanitizer,
        family=family,
        host_arch=host_arch,
        rustc_host=rustc_host,
        resolved_paths=resolved_debuggers,
    )
    report["debuggers"] = debuggers

    probe_enabled = args.debug_probe or is_truthy(os.environ.get("LAB_DEBUG_PROBE"))
    lab_bin = _find_lab_binary(repo_root, family, sanitizer)
    report["debugger_probe"] = run_debugger_smoke_probe(
        family,
        lab_bin,
        debuggers,
        enabled=probe_enabled,
        sanitizer=sanitizer,
        host_arch=host_arch,
        rustc_host=rustc_host,
        resolved_paths=resolved_debuggers,
    )

    out_path = diag_dir / "after.json"
    _write_json(out_path, report)
    manifest_summary = build_artifact_manifest(results_dir, diag_dir / "manifest.json")
    report["artifact_manifest"] = manifest_summary
    _write_json(out_path, report)
    print(f"Wrote diagnostics to {sanitizer.sanitize_path(out_path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
