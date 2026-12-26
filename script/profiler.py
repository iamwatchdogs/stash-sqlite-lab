"""Run a single stash-sqlite-lab matrix cell (build, test, rebuild, bench, stress)."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

if __package__:
    from . import common, diagnostics
else:
    import common
    import diagnostics

VARIANTS_10K = [
    "baseline",
    "covering",
    "seek",
    "prepared",
    "mapped",
    "metadata",
    "normal",
    "checkpoint",
    "rollback",
    "secure",
    "prefix",
    "bounded",
    "incremental",
]
EXTRA_BASELINES = [0, 1000, 50000]
DEFAULT_REPS = 30
STRESS_ITERS = 100

TEST_RESULT_RE = re.compile(
    r"test result:\s+(ok|FAILED)\.\s+"
    r"(\d+)\s+passed;\s+"
    r"(\d+)\s+failed;\s+"
    r"(\d+)\s+ignored;\s+"
    r"(\d+)\s+measured;\s+"
    r"(\d+)\s+filtered out"
)

FORGE_INSTALL_ERROR_RE = re.compile(r"(forge-install:\s*error:\s*[^\r\n]+)", re.IGNORECASE)

AUDITED_FORGE_VERSION = "v0.2.4"
AUDITED_FORGE_MANIFEST_URL = (
    "https://github.com/0xtlt/forge/releases/download/v0.2.4/manifest.json"
)
AUDITED_FORGE_MANIFEST_SHA256 = (
    "695e6cec11ad6b0f7a65de43ad45afd9b0edaebf1300a506e3c7f3cbea177cab"
)
UNSUPPORTED_FORGE_TARGETS: dict[str, str] = {
    "macos-intel": "x86_64-apple-darwin",
    "windows-arm64": "aarch64-pc-windows-msvc",
}


def evaluate_forge_policy(*, method: str, platform_name: str, forge_version: str) -> dict | None:
    """Return skip or review-required policy decision for unsupported Forge targets.

    Returns None when normal execution should proceed (default method or one of
    the four supported Forge platforms).
    """
    if method != "forge":
        return None
    target = UNSUPPORTED_FORGE_TARGETS.get(platform_name)
    if target is None:
        return None
    if forge_version == AUDITED_FORGE_VERSION:
        reason = (
            f"No prebuilt Forge {forge_version} artifact for target {target} "
            f"({platform_name}) in audited official manifest; source fallback is "
            "disabled and manual review is required before enabling a new version."
        )
        return {
            "action": "skip",
            "version": forge_version,
            "target": target,
            "reason": reason,
            "evidence": {
                "version": forge_version,
                "target": target,
                "manifest_url": AUDITED_FORGE_MANIFEST_URL,
                "manifest_sha256": AUDITED_FORGE_MANIFEST_SHA256,
                "manifest_has_target": False,
                "source": "audited_static_manifest",
                "network_checked": False,
                "manual_review_required": True,
            },
        }
    reason = (
        f"Forge version {forge_version!r} has not been manually reviewed for "
        f"{platform_name} ({target}); audited manifest gate is {AUDITED_FORGE_VERSION} "
        f"({AUDITED_FORGE_MANIFEST_URL}). Source fallback is disabled; manually review "
        "the new release manifest before updating the gate."
    )
    return {
        "action": "require_review",
        "version": forge_version,
        "target": target,
        "audited_version": AUDITED_FORGE_VERSION,
        "reason": reason,
        "evidence": {
            "requested_version": forge_version,
            "audited_version": AUDITED_FORGE_VERSION,
            "audited_manifest_url": AUDITED_FORGE_MANIFEST_URL,
            "audited_manifest_sha256": AUDITED_FORGE_MANIFEST_SHA256,
            "target": target,
            "network_checked": False,
            "manual_review_required": True,
        },
    }


def parse_test_outcomes(stdout: str, stderr: str) -> dict:
    """Parse Rust test runner summary lines from stdout/stderr."""
    combined = f"{stdout}\n{stderr}"
    suites = []
    totals = {"passed": 0, "failed": 0, "ignored": 0, "measured": 0, "filtered_out": 0}
    all_ok = True
    for m in TEST_RESULT_RE.finditer(combined):
        status, passed, failed, ignored, measured, filtered = m.groups()
        if status != "ok":
            all_ok = False
        entry = {
            "status": status,
            "passed": int(passed),
            "failed": int(failed),
            "ignored": int(ignored),
            "measured": int(measured),
            "filtered_out": int(filtered),
        }
        suites.append(entry)
        for key in totals:
            totals[key] += entry[key]
    return {
        "suite_count": len(suites),
        "all_suites_ok": all_ok if suites else None,
        "totals": totals,
        "suites": suites,
    }


def extract_installer_error(stdout: str, stderr: str, returncode: int) -> tuple[str | None, bool]:
    """Detect Forge installer failures including exit-0 stderr errors.

    Returns (error_message, is_upstream_error). If an explicit
    ``forge-install: error: ...`` line appears on stderr or stdout, it is
    returned verbatim even when ``returncode == 0`` so upstream failures are
    never silently ignored.
    """
    for stream in (stderr or "", stdout or ""):
        match = FORGE_INSTALL_ERROR_RE.search(stream)
        if match:
            return match.group(1).strip(), True

    if returncode != 0:
        lines = (stderr or stdout or "").strip().splitlines()
        tail = lines[-1].strip() if lines else f"exit code {returncode}"
        return tail, False

    return None, False


def detect_host_arch(
    *,
    family: str,
    expected_arch: str,
    results_dir: Path,
    commands: list[dict],
) -> dict:
    """Probe and validate the runner CPU architecture and emulation state."""
    py_machine = platform.machine()
    env_arch = os.environ.get("PROCESSOR_ARCHITECTURE", "")
    env_wow64 = os.environ.get("PROCESSOR_ARCHITEW6432", "")
    uname_m = hw_arm64 = proc_translated = ""

    def probe(label: str, cmd: list[str]) -> str:
        res = common.run_cmd(label, cmd, results_dir=results_dir, timeout=30, tag="lab")
        commands.append(common.command_record(res))
        return res["stdout"].strip() if res["returncode"] == 0 else ""

    if family != "windows":
        uname_m = probe("host_uname_m", ["uname", "-m"])
    if family == "macos":
        hw_arm64 = probe("host_sysctl_arm64", ["sysctl", "-n", "hw.optional.arm64"])
        proc_translated = probe("host_sysctl_translated", ["sysctl", "-n", "sysctl.proc_translated"])

    raw_primary = (env_wow64 or env_arch or py_machine) if family == "windows" else (uname_m or py_machine)
    normalized = common.normalize_arch(raw_primary)
    emulation_mismatch = (
        (family == "windows" and bool(env_wow64) and common.normalize_arch(env_wow64) != common.normalize_arch(env_arch))
        or (family == "macos" and proc_translated == "1")
        or (family == "macos" and expected_arch == "x86_64" and hw_arm64 == "1")
    )

    return {
        "expected_arch": expected_arch,
        "observed_raw": raw_primary,
        "observed_arch": normalized,
        "platform_machine": py_machine,
        "uname_m": uname_m,
        "processor_architecture": env_arch,
        "processor_architew6432": env_wow64,
        "macos_hw_optional_arm64": hw_arm64,
        "macos_proc_translated": proc_translated,
        "emulation_mismatch": emulation_mismatch,
        "arch_match": (normalized == expected_arch) and not emulation_mismatch,
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
    }


def setup_rustup(
    base_env: dict[str, str],
    *,
    toolchain: str,
    results_dir: Path,
    commands: list[dict],
    failures: list[str],
) -> dict:
    """Install the pinned Rust toolchain and record rustup/rustc/cargo versions."""
    cargo_bin = Path.home() / ".cargo" / "bin"
    env = common.prepend_path(base_env, cargo_bin) if cargo_bin.is_dir() else base_env.copy()
    env["RUSTUP_TOOLCHAIN"] = toolchain

    rustup_exe = shutil.which("rustup", path=env.get("PATH"))
    info = {
        "toolchain": toolchain,
        "rustup_path": rustup_exe,
        "install_ok": False,
        "rustup_version": None,
        "rustc_version": None,
        "cargo_version": None,
        "rustc_host": None,
    }
    if not rustup_exe:
        msg = "rustup not found on PATH"
        failures.append(msg)
        info["error"] = msg
        return {"env": env, "info": info}

    r_inst = common.run_cmd(
        "rustup_install",
        [rustup_exe, "toolchain", "install", toolchain, "--profile", "minimal", "--no-self-update"],
        results_dir=results_dir,
        env=env,
        timeout=600,
        tag="lab",
    )
    commands.append(common.command_record(r_inst))
    info["install_ok"] = r_inst["returncode"] == 0
    if not info["install_ok"]:
        failures.append(f"rustup toolchain install {toolchain} failed (rc={r_inst['returncode']})")

    r_rv = common.run_cmd("rustup_version", [rustup_exe, "--version"], results_dir=results_dir, env=env, timeout=30, tag="lab")
    commands.append(common.command_record(r_rv))
    if r_rv["returncode"] == 0:
        info["rustup_version"] = r_rv["stdout"].strip()

    rustc_exe = shutil.which("rustc", path=env.get("PATH")) or "rustc"
    r_cv = common.run_cmd("rustc_vv", [rustc_exe, "-vV"], results_dir=results_dir, env=env, timeout=30, tag="lab")
    commands.append(common.command_record(r_cv))
    if r_cv["returncode"] == 0:
        lines = [ln.strip() for ln in r_cv["stdout"].splitlines() if ln.strip()]
        info["rustc_version"] = lines[0] if lines else None
        for ln in lines:
            if ln.startswith("host:"):
                info["rustc_host"] = ln.split(":", 1)[1].strip()
    else:
        failures.append(f"rustc -vV failed (rc={r_cv['returncode']})")

    cargo_exe = shutil.which("cargo", path=env.get("PATH")) or "cargo"
    r_cg = common.run_cmd("cargo_version", [cargo_exe, "--version"], results_dir=results_dir, env=env, timeout=30, tag="lab")
    commands.append(common.command_record(r_cg))
    if r_cg["returncode"] == 0:
        info["cargo_version"] = r_cg["stdout"].strip()
    else:
        failures.append(f"cargo --version failed (rc={r_cg['returncode']})")

    return {"env": env, "info": info}


def install_forge(
    base_env: dict[str, str],
    *,
    platform_name: str,
    family: str,
    forge_version: str,
    toolchain: str,
    runner_temp: Path,
    results_dir: Path,
    commands: list[dict],
    failures: list[str],
) -> dict:
    """Install Forge using the official installer (no source fallback)."""
    del toolchain, runner_temp  # retained for caller signature compatibility
    env = base_env.copy()
    env["FORGE_VERSION"] = forge_version
    env["FORGE_EXPERIMENTAL_WINDOWS"] = "1"
    env["FORGE_NO_LLVM_FALLBACK"] = "1"
    forge_home = Path(env.get("FORGE_HOME") or str(Path.home() / ".forge"))
    forge_bin = forge_home / "bin"

    policy = evaluate_forge_policy(method="forge", platform_name=platform_name, forge_version=forge_version)
    if policy is not None:
        is_skip = policy["action"] == "skip"
        state = {
            "requested_version": forge_version,
            "target": policy["target"],
            "forge_home": str(forge_home),
            "forge_bin": str(forge_bin),
            "status": "skipped_unsupported_target" if is_skip else "unreviewed_version",
            "skipped": is_skip,
            "installer_mode": None,
            "installer_ok": False,
            "installer_returncode": None,
            "upstream_failure": False,
            "upstream_error": None,
            "source_fallback_disabled": True,
            "manual_review_required": True,
            "forge_path": None,
            "forge_in_home_bin": False,
            "version": None,
            "version_ok": False,
            "doctor_ok": False,
            "reason": policy["reason"],
            "evidence": policy["evidence"],
            "error": None if is_skip else policy["reason"],
        }
        if not is_skip:
            failures.append(policy["reason"])
        return {"env": env, "state": state, "available": False}

    state = {
        "requested_version": forge_version,
        "forge_home": str(forge_home),
        "forge_bin": str(forge_bin),
        "status": "not_started",
        "installer_mode": None,
        "installer_ok": False,
        "installer_returncode": None,
        "upstream_failure": False,
        "upstream_error": None,
        "source_fallback_disabled": True,
        "forge_path": None,
        "forge_in_home_bin": False,
        "version": None,
        "version_ok": False,
        "doctor_ok": False,
        "error": None,
    }

    if family == "windows":
        state["installer_mode"] = "official_ps1"
        pwsh_exe = shutil.which("pwsh", path=env.get("PATH")) or shutil.which("powershell", path=env.get("PATH"))
        if not pwsh_exe:
            msg = "Neither pwsh nor powershell found to run install.ps1"
            state["status"] = "installer_failed"
            state["error"] = msg
            failures.append(msg)
            return {"env": env, "state": state, "available": False}
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "$ProgressPreference = 'SilentlyContinue'; "
            "irm https://raw.githubusercontent.com/0xtlt/forge/main/install.ps1 | iex"
        )
        r_inst = common.run_cmd(
            "forge_install_windows",
            [pwsh_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            results_dir=results_dir,
            env=env,
            timeout=600,
            tag="lab",
        )
    else:
        state["installer_mode"] = "official_sh"
        sh_cmd = (
            "set -euo pipefail; "
            "curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/0xtlt/forge/main/install.sh | sh"
        )
        r_inst = common.run_cmd(
            "forge_install_unix",
            ["bash", "-c", sh_cmd],
            results_dir=results_dir,
            env=env,
            timeout=600,
            tag="lab",
        )

    commands.append(common.command_record(r_inst))
    state["installer_returncode"] = r_inst["returncode"]
    err_detail, is_upstream = extract_installer_error(r_inst["stdout"], r_inst["stderr"], r_inst["returncode"])
    state["installer_ok"] = err_detail is None

    if not state["installer_ok"]:
        state["installer_error"] = err_detail
        if is_upstream:
            state["upstream_failure"] = True
            state["upstream_error"] = err_detail
        state["status"] = "installer_failed"
        state["error"] = err_detail
        label = "upstream failure" if is_upstream else "installer failed"
        failures.append(f"Forge {label} on {platform_name}: {err_detail}")
        return {"env": env, "state": state, "available": False}
    else:
        state["status"] = "installed_official"

    env = common.prepend_path(env, forge_bin)
    resolved = shutil.which("forge", path=env.get("PATH"))
    state["forge_path"] = resolved
    if resolved:
        try:
            state["forge_in_home_bin"] = Path(resolved).resolve().parent == forge_bin.resolve()
        except OSError:
            state["forge_in_home_bin"] = False

    if not resolved:
        msg = f"forge binary not found on PATH after install (expected in {forge_bin})"
        state["status"] = "forge_missing_after_install"
        state["error"] = msg
        failures.append(msg)
        return {"env": env, "state": state, "available": False}

    if not state["forge_in_home_bin"]:
        failures.append(f"Resolved forge ({resolved}) is not under {forge_bin}")

    r_ver = common.run_cmd("forge_version", [resolved, "--version"], results_dir=results_dir, env=env, timeout=60, tag="lab")
    commands.append(common.command_record(r_ver))
    state["version_ok"] = r_ver["returncode"] == 0
    if state["version_ok"]:
        state["version"] = r_ver["stdout"].strip()
    else:
        failures.append(f"forge --version failed (rc={r_ver['returncode']})")

    r_doc = common.run_cmd("forge_doctor", [resolved, "doctor"], results_dir=results_dir, env=env, timeout=120, tag="lab")
    commands.append(common.command_record(r_doc))
    state["doctor_ok"] = r_doc["returncode"] == 0
    if not state["doctor_ok"]:
        failures.append(f"forge doctor failed (rc={r_doc['returncode']})")

    return {"env": env, "state": state, "available": True}


def _run_benchmarks(
    lab_bin: Path,
    *,
    env: dict[str, str],
    results_dir: Path,
    commands: list[dict],
    failures: list[str],
) -> list[dict]:
    bench_plan = [(10000, DEFAULT_REPS, v) for v in VARIANTS_10K] + [
        (n, DEFAULT_REPS, "baseline") for n in EXTRA_BASELINES
    ]
    results = []
    for n, reps, variant in bench_plan:
        r_b = common.run_cmd(
            f"bench_{variant}_{n}_{reps}",
            [str(lab_bin), str(n), str(reps), variant],
            results_dir=results_dir,
            env=env,
            timeout=600,
            tag="lab",
        )
        commands.append(common.command_record(r_b))
        parsed, parse_error = common.parse_json_stdout(r_b)
        b_ok = r_b["returncode"] == 0 and parse_error is None
        results.append({
            "n": n,
            "reps": reps,
            "variant": variant,
            "status": "ok" if b_ok else "failed",
            "returncode": r_b["returncode"],
            "duration_s": r_b["duration_s"],
            "parse_error": parse_error,
            "result": parsed,
            "stdout_log": r_b["stdout_log"],
            "stderr_log": r_b["stderr_log"],
        })
        if not b_ok:
            reason = parse_error or f"rc={r_b['returncode']}"
            failures.append(f"benchmark {variant} ({n}, {reps}) failed: {reason}")
    return results


def _run_stress(
    stress_bin: Path,
    *,
    env: dict[str, str],
    results_dir: Path,
    commands: list[dict],
    failures: list[str],
) -> dict:
    r_s = common.run_cmd(
        f"stress_{STRESS_ITERS}",
        [str(stress_bin), str(STRESS_ITERS)],
        results_dir=results_dir,
        env=env,
        timeout=600,
        tag="lab",
    )
    commands.append(common.command_record(r_s))
    parsed, parse_error = common.parse_json_stdout(r_s)
    s_ok = r_s["returncode"] == 0 and parse_error is None
    if not s_ok:
        reason = parse_error or f"rc={r_s['returncode']}"
        failures.append(f"stress {STRESS_ITERS} failed: {reason}")
    return {
        "iters": STRESS_ITERS,
        "status": "ok" if s_ok else "failed",
        "returncode": r_s["returncode"],
        "duration_s": r_s["duration_s"],
        "parse_error": parse_error,
        "result": parsed,
        "stdout_log": r_s["stdout_log"],
        "stderr_log": r_s["stderr_log"],
    }


def build_initial_command(tool_name: str, tool_exe: str, *, env: dict[str, str], cwd: Path) -> tuple[list[str], bool]:
    """Return the initial build command and whether cargo --timings was enabled.

    Forge builds strictly remain ``forge build --release --locked``.
    """
    cmd = [tool_exe, "build", "--release", "--locked"]
    timings_enabled = False
    if tool_name == "cargo" and common.cargo_supports_timings(tool_exe, env=env, cwd=cwd):
        cmd.append("--timings")
        timings_enabled = True
    return cmd, timings_enabled


def write_step_summary(summary: dict, *, platform_name: str, runner_os_label: str, method: str) -> None:
    """Append a Markdown summary of the matrix cell to GITHUB_STEP_SUMMARY."""
    if summary.get("status") == "skipped" and isinstance(summary.get("skip"), dict):
        sk = summary["skip"]
        ev = sk.get("evidence") or {}
        lines = [
            f"## {platform_name} / `{method}` — SKIPPED (UNMEASURED)",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Evidence runner | `{runner_os_label}` |",
            f"| Target runner | `{summary.get('target_runner_os') or runner_os_label}` |",
            f"| Status | `skipped` (`{sk.get('measurement_status', 'unmeasured')}`) |",
            f"| Forge version | `{sk.get('version', '-')}` |",
            f"| Target triple | `{sk.get('target', '-')}` |",
            f"| Reason | {str(sk.get('reason', '-')).replace('|', '/')} |",
            f"| Manifest URL | `{ev.get('manifest_url', '-')}` |",
            f"| Manifest SHA-256 | `{ev.get('manifest_sha256', '-')}` |",
            f"| Manifest has target | `{ev.get('manifest_has_target')}` |",
            f"| Network check | `skipped (audited static evidence)` |",
            f"| Source fallback | `disabled` |",
            f"| Manual review required | `{sk.get('manual_review_required')}` |",
            "| Build / tests / benchmarks / stress / paired / diagnostics | `skipped` |",
            "",
        ]
        common.append_github_summary(lines)
        return

    host = summary.get("host", {})
    rust = summary.get("rust", {})
    lines = [
        f"## {platform_name} / `{method}` — {summary['status'].upper()}",
        "",
        "### Environment",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Runner | `{runner_os_label}` |",
        f"| Host arch | `{host.get('observed_arch', '-')}` (expected `{host.get('expected_arch', '-')}`, match=`{host.get('arch_match')}`) |",
        f"| Rust | `{rust.get('rustc_version', '-')}` (host `{rust.get('rustc_host', '-')}`) |",
        f"| Cargo | `{rust.get('cargo_version', '-')}` |",
    ]
    fg = summary.get("forge")
    if fg:
        lines.append(f"| Forge status | `{fg.get('status')}` |")
        lines.append(f"| Forge version | `{fg.get('version') or '-'}` |")
        lines.append(f"| Forge doctor ok | `{fg.get('doctor_ok')}` |")
        if fg.get("upstream_failure"):
            lines.append(f"| Forge upstream failure | `True` (installer rc=`{fg.get('installer_returncode')}`) |")
        if fg.get("error"):
            lines.append(f"| Forge error | {str(fg['error']).replace('|', '/')} |")
    lines.append("")

    build = summary.get("build", {})
    cache_rb = summary.get("cache_rebuild", {})
    tests = summary.get("tests", {})
    bins = build.get("binaries", {})
    totals = (tests.get("outcomes") or {}).get("totals") or {}
    lines.extend([
        "### Build, Size & Tests",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Initial build (`{build.get('tool', '-')}`) | `{build.get('status', '-')}` ({common.fmt_num(build.get('duration_s'))} s) |",
        f"| `stash-sqlite-lab` bytes | `{common.fmt_bytes(bins.get('stash-sqlite-lab'))}` |",
        f"| `stress` bytes | `{common.fmt_bytes(bins.get('stress'))}` |",
        f"| Cache rebuild (2nd target) | `{cache_rb.get('status', '-')}` ({common.fmt_num(cache_rb.get('duration_s'))} s) |",
        f"| Release tests | `{tests.get('status', '-')}` ({common.fmt_num(tests.get('duration_s'))} s, "
        f"passed={totals.get('passed', '-')}, failed={totals.get('failed', '-')}, ignored={totals.get('ignored', '-')}) |",
    ])
    if build.get("timings_collected"):
        lines.append(f"| Cargo timings | `{build.get('timings_dir')}` ({len(build.get('timings_files') or [])} files) |")
    lines.append("")

    benches = summary.get("benchmarks", [])
    if benches:
        lines.extend([
            "### Benchmarks",
            "",
            "| n | reps | variant | status | wall s | RSS start | RSS end | list plan | search plan |",
            "|---:|---:|---|---|---:|---:|---:|---|---|",
        ])
        for b in benches:
            parsed = b.get("result") or {}
            lp = ("; ".join(parsed["list_plan"]) if isinstance(parsed.get("list_plan"), list) else "-").replace("|", "/")
            sp = ("; ".join(parsed["search_plan"]) if isinstance(parsed.get("search_plan"), list) else "-").replace("|", "/")
            lines.append(
                f"| {b['n']} | {b['reps']} | `{b['variant']}` | `{b['status']}` | "
                f"{common.fmt_num(b.get('duration_s'))} | {common.fmt_bytes(parsed.get('rss_start'))} | "
                f"{common.fmt_bytes(parsed.get('rss_end'))} | {lp} | {sp} |"
            )
        lines.append("")

    stress = summary.get("stress", {})
    if stress:
        lines.extend(["### Stress", "", f"- Status: `{stress.get('status', '-')}` ({common.fmt_num(stress.get('duration_s'))} s)"])
        if stress.get("result") is not None:
            lines.extend(["", "```json", json.dumps(stress["result"], indent=2), "```"])
        lines.append("")

    if summary.get("failures"):
        lines.extend(["### Failures", ""])
        lines.extend(f"- {item}" for item in summary["failures"])
        lines.append("")

    common.append_github_summary(lines)


def main() -> int:
    """Execute the lab matrix cell, write summary.json, and return exit code."""
    toolchain = os.environ.get("RUSTUP_TOOLCHAIN", common.DEFAULT_TOOLCHAIN)
    forge_version = os.environ.get("FORGE_VERSION", common.DEFAULT_FORGE_VERSION)
    platform_name = os.environ["CELL_PLATFORM_NAME"]
    runner_os_label = os.environ["CELL_RUNNER_OS"]
    target_runner_os = os.environ.get("CELL_TARGET_RUNNER_OS") or runner_os_label
    family = os.environ["CELL_FAMILY"]
    expected_arch = os.environ["CELL_EXPECTED_ARCH"]
    method = os.environ["CELL_METHOD"]
    results_dir = Path(os.environ["RESULTS_DIR"])
    runner_temp = Path(os.environ.get("RUNNER_TEMP", str(results_dir.parent)))
    repo_root = Path.cwd()
    ext = common.exe_ext(family)

    results_dir.mkdir(parents=True, exist_ok=True)

    commands: list[dict] = []
    failures: list[str] = []
    summary: dict = {
        "schema_version": 1,
        "timestamp_utc": common.utc_now(),
        "platform": platform_name,
        "runner_os": runner_os_label,
        "target_runner_os": target_runner_os,
        "family": family,
        "method": method,
        "status": "failed",
        "host": {},
        "rust": {},
        "forge": None,
        "build": {"status": "skipped"},
        "tests": {"status": "skipped"},
        "cache_rebuild": {"status": "skipped"},
        "benchmarks": [],
        "stress": {"status": "skipped"},
        "failures": failures,
        "commands": commands,
    }

    policy = evaluate_forge_policy(method=method, platform_name=platform_name, forge_version=forge_version)
    if policy is not None:
        is_skip = policy["action"] == "skip"
        reason = policy["reason"]
        summary["status"] = "skipped" if is_skip else "failed"
        summary["measured"] = False
        summary["measurement_status"] = "unmeasured"
        summary["forge"] = {
            "requested_version": forge_version,
            "target": policy["target"],
            "status": "skipped_unsupported_target" if is_skip else "unreviewed_version",
            "skipped": is_skip,
            "upstream_failure": False,
            "source_fallback_disabled": True,
            "manual_review_required": True,
            "reason": reason,
            "evidence": policy["evidence"],
            "error": None if is_skip else reason,
        }
        summary["build"] = {"tool": "forge", "status": "skipped", "reason": reason}
        summary["tests"] = {"tool": "forge", "status": "skipped", "reason": reason}
        summary["cache_rebuild"] = {"tool": "forge", "status": "skipped", "reason": reason}
        summary["stress"] = {"iters": STRESS_ITERS, "status": "skipped", "reason": reason}
        if is_skip:
            summary["skip_reason"] = reason
            summary["skip"] = {
                "status": "skipped",
                "reason": reason,
                "version": policy["version"],
                "target": policy["target"],
                "measurement_status": "unmeasured",
                "measured": False,
                "source_fallback_disabled": True,
                "manual_review_required": True,
                "evidence": policy["evidence"],
            }
            notice = (
                f"Skipped {platform_name} (forge {policy['version']}, target {policy['target']}, unmeasured): "
                f"{reason} manifest_sha256={policy['evidence']['manifest_sha256']}"
            )
            print(notice, flush=True)
            if os.environ.get("GITHUB_ACTIONS") == "true":
                safe_notice = notice.replace("%", "%25").replace("\r", " ").replace("\n", " ")
                print(f"::notice title=Forge {platform_name} skipped (unmeasured)::{safe_notice}", flush=True)
        else:
            summary["forge"]["audited_version"] = policy["audited_version"]
            failures.append(reason)
            print(f"error: {reason}", file=sys.stderr, flush=True)

        (results_dir / "summary.json").write_bytes((json.dumps(summary, indent=2) + "\n").encode("utf-8"))
        diag_dir = results_dir / "diagnostics"
        diag_dir.mkdir(parents=True, exist_ok=True)
        diagnostics.build_artifact_manifest(results_dir, diag_dir / "manifest.json")
        try:
            write_step_summary(summary, platform_name=platform_name, runner_os_label=runner_os_label, method=method)
        except Exception as exc:
            print(f"[lab] failed to write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr, flush=True)
        return 0 if is_skip else 1

    (results_dir / "logs").mkdir(parents=True, exist_ok=True)

    try:
        host = detect_host_arch(family=family, expected_arch=expected_arch, results_dir=results_dir, commands=commands)
        summary["host"] = host
        if not host["arch_match"]:
            failures.append(
                f"Host arch mismatch: expected {expected_arch}, observed {host['observed_arch']} "
                f"(raw={host['observed_raw']}, emulation_mismatch={host['emulation_mismatch']})"
            )

        rust_res = setup_rustup(os.environ, toolchain=toolchain, results_dir=results_dir, commands=commands, failures=failures)
        work_env = rust_res["env"]
        summary["rust"] = rust_res["info"]

        tool_name = "cargo"
        tool_exe = shutil.which("cargo", path=work_env.get("PATH")) or "cargo"
        tool_available = rust_res["info"]["install_ok"]

        if method == "forge":
            forge_res = install_forge(
                work_env,
                platform_name=platform_name,
                family=family,
                forge_version=forge_version,
                toolchain=toolchain,
                runner_temp=runner_temp,
                results_dir=results_dir,
                commands=commands,
                failures=failures,
            )
            summary["forge"] = forge_res["state"]
            work_env = forge_res["env"]
            tool_name = "forge"
            tool_exe = forge_res["state"]["forge_path"] or "forge"
            tool_available = forge_res["available"]

        if tool_available:
            build_cmd, timings_enabled = build_initial_command(tool_name, tool_exe, env=work_env, cwd=repo_root)
            r_build = common.run_cmd(f"{tool_name}_build_release", build_cmd, results_dir=results_dir, cwd=repo_root, env=work_env, timeout=1200, tag="lab")
            commands.append(common.command_record(r_build))
            timings_info = common.collect_cargo_timings(repo_root / "target", results_dir / "cargo-timings", results_dir)

            lab_bin = repo_root / "target" / "release" / f"stash-sqlite-lab{ext}"
            stress_bin = repo_root / "target" / "release" / f"stress{ext}"
            lab_bytes = common.binary_size(lab_bin)
            stress_bytes = common.binary_size(stress_bin)
            build_ok = r_build["returncode"] == 0
            summary["build"] = {
                "tool": tool_name,
                "status": "ok" if build_ok else "failed",
                "returncode": r_build["returncode"],
                "start_utc": r_build["start_utc"],
                "end_utc": r_build["end_utc"],
                "duration_s": r_build["duration_s"],
                "timings_enabled": timings_enabled,
                **timings_info,
                "binaries": {"stash-sqlite-lab": lab_bytes, "stress": stress_bytes},
            }
            if not build_ok:
                failures.append(f"{tool_name} build --release --locked failed (rc={r_build['returncode']})")
            else:
                if lab_bytes is None:
                    failures.append(f"Expected binary missing after build: {lab_bin}")
                if stress_bytes is None:
                    failures.append(f"Expected binary missing after build: {stress_bin}")

            r_test = common.run_cmd(
                f"{tool_name}_test_release",
                [tool_exe, "test", "--release", "--locked"],
                results_dir=results_dir,
                cwd=repo_root,
                env=work_env,
                timeout=900,
                tag="lab",
            )
            commands.append(common.command_record(r_test))
            test_ok = r_test["returncode"] == 0
            summary["tests"] = {
                "tool": tool_name,
                "status": "ok" if test_ok else "failed",
                "returncode": r_test["returncode"],
                "duration_s": r_test["duration_s"],
                "outcomes": parse_test_outcomes(r_test["stdout"], r_test["stderr"]),
            }
            if not test_ok:
                failures.append(f"{tool_name} test --release --locked failed (rc={r_test['returncode']})")

            second_target = runner_temp / f"target-cache-{platform_name}-{method}"
            if second_target.exists():
                shutil.rmtree(second_target)
            cache_env = work_env.copy()
            cache_env["CARGO_TARGET_DIR"] = str(second_target)
            r_cache = common.run_cmd(
                f"{tool_name}_cache_rebuild",
                [tool_exe, "build", "--release", "--locked"],
                results_dir=results_dir,
                cwd=repo_root,
                env=cache_env,
                timeout=1200,
                tag="lab",
            )
            commands.append(common.command_record(r_cache))
            cache_ok = r_cache["returncode"] == 0
            speedup = round(r_build["duration_s"] / r_cache["duration_s"], 3) if build_ok and cache_ok and r_cache["duration_s"] > 0 else None
            summary["cache_rebuild"] = {
                "tool": tool_name,
                "target_dir": str(second_target),
                "status": "ok" if cache_ok else "failed",
                "returncode": r_cache["returncode"],
                "duration_s": r_cache["duration_s"],
                "speedup_vs_initial": speedup,
                "binaries": {
                    "stash-sqlite-lab": common.binary_size(second_target / "release" / f"stash-sqlite-lab{ext}"),
                    "stress": common.binary_size(second_target / "release" / f"stress{ext}"),
                },
            }
            if not cache_ok:
                failures.append(f"{tool_name} cache rebuild failed (rc={r_cache['returncode']})")

            if build_ok and lab_bytes is not None:
                summary["benchmarks"] = _run_benchmarks(lab_bin, env=work_env, results_dir=results_dir, commands=commands, failures=failures)
            else:
                summary["benchmarks"].append({
                    "n": None,
                    "reps": None,
                    "variant": "ALL",
                    "status": "skipped",
                    "reason": "stash-sqlite-lab binary unavailable",
                })

            if build_ok and stress_bin.is_file():
                summary["stress"] = _run_stress(stress_bin, env=work_env, results_dir=results_dir, commands=commands, failures=failures)
            else:
                summary["stress"] = {"iters": STRESS_ITERS, "status": "skipped", "reason": "stress binary unavailable"}
        else:
            reason = f"{tool_name} unavailable"
            summary["build"] = {"tool": tool_name, "status": "skipped", "reason": reason}
            summary["tests"] = {"tool": tool_name, "status": "skipped", "reason": reason}
            summary["cache_rebuild"] = {"tool": tool_name, "status": "skipped", "reason": reason}
            summary["stress"] = {"iters": STRESS_ITERS, "status": "skipped", "reason": reason}

        summary["status"] = "ok" if not failures else "failed"
    except Exception as exc:
        msg = f"Unhandled lab runner error: {type(exc).__name__}: {exc}"
        failures.append(msg)
        summary["status"] = "failed"
        print(msg, file=sys.stderr, flush=True)
    finally:
        (results_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        try:
            write_step_summary(summary, platform_name=platform_name, runner_os_label=runner_os_label, method=method)
        except Exception as exc:
            print(f"[lab] failed to write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr, flush=True)

    if failures:
        print("\n=== LAB CELL FAILURES ===", file=sys.stderr, flush=True)
        for item in failures:
            print(f"- {item}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
