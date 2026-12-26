"""Focused stdlib unittest coverage for script/{common,hardware,profiler,paired}.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import common  # noqa: E402
import hardware  # noqa: E402
import paired  # noqa: E402
import profiler  # noqa: E402


class CommonTests(unittest.TestCase):
    def test_safe_name_and_normalize_arch(self) -> None:
        self.assertEqual(common.safe_name("bench baseline (10k)"), "bench_baseline_10k")
        self.assertEqual(common.safe_name("!!!"), "cmd")
        self.assertEqual(common.normalize_arch("amd64"), "x86_64")
        self.assertEqual(common.normalize_arch("x64"), "x86_64")
        self.assertEqual(common.normalize_arch("aarch64"), "arm64")
        self.assertEqual(common.normalize_arch("ARM64"), "arm64")

    def test_parse_json_stdout(self) -> None:
        val, err = common.parse_json_stdout({"returncode": 0, "stdout": '  {"ok": true}\n'})
        self.assertEqual(val, {"ok": True})
        self.assertIsNone(err)

        val, err = common.parse_json_stdout({"returncode": 0, "stdout": "{bad json"})
        self.assertIsNone(val)
        self.assertIn("invalid JSON", err)

        val, err = common.parse_json_stdout({"returncode": 2, "stdout": '{"ignored": true}'})
        self.assertIsNone(val)
        self.assertIsNone(err)

    def test_run_cmd_retains_logs_and_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp) / "results"
            res = common.run_cmd(
                "echo_check",
                [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"],
                results_dir=results_dir,
                timeout=30,
            )
            self.assertEqual(res["returncode"], 0)
            self.assertTrue(res["start_utc"].endswith("+00:00") or res["start_utc"].endswith("Z"))
            self.assertTrue(res["end_utc"].endswith("+00:00") or res["end_utc"].endswith("Z"))
            self.assertEqual((results_dir / res["stdout_log"]).read_text().strip(), "out")
            self.assertEqual((results_dir / res["stderr_log"]).read_text().strip(), "err")
            rec = common.command_record(res)
            self.assertNotIn("stdout", rec)
            self.assertNotIn("stderr", rec)
            self.assertIn("start_utc", rec)
            self.assertIn("end_utc", rec)

    def test_collect_cargo_timings_copies_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results_dir = root / "results"
            target_dir = root / "target"
            missing = common.collect_cargo_timings(target_dir, results_dir / "cargo-timings", results_dir)
            self.assertFalse(missing["timings_collected"])
            self.assertIsNone(missing["timings_dir"])
            self.assertEqual(missing["timings_files"], [])

            src = target_dir / "cargo-timings"
            src.mkdir(parents=True)
            (src / "cargo-timing.html").write_text("<html></html>", encoding="utf-8")
            (src / "cargo-timing-2026.html").write_text("<html>2</html>", encoding="utf-8")
            copied = common.collect_cargo_timings(target_dir, results_dir / "cargo-timings", results_dir)
            self.assertTrue(copied["timings_collected"])
            self.assertEqual(copied["timings_dir"], "cargo-timings")
            self.assertEqual(copied["timings_files"], ["cargo-timing-2026.html", "cargo-timing.html"])
            self.assertTrue((results_dir / "cargo-timings" / "cargo-timing.html").is_file())


class HardwareTests(unittest.TestCase):
    def test_helpers_and_sanitization(self) -> None:
        self.assertEqual(hardware.f(None, "missing"), {"value": None, "reason": "missing"})
        self.assertEqual(hardware.f(42), {"value": 42, "reason": None})
        self.assertEqual(hardware.parse_size_bytes("32 KiB"), 32 * 1024)
        self.assertEqual(hardware.parse_size_bytes("16 MB (64 instances)"), 16 * 1_000_000)
        self.assertIsNone(hardware.parse_size_bytes("unknown"))
        self.assertEqual(hardware.sanitize_text("/Users/alice/work"), "/<user>/work")
        self.assertEqual(hardware.safe_mount("C:\\"), "C:")
        self.assertEqual(hardware.safe_mount("/home/alice/data"), "<user-mount>")
        self.assertIsNone(hardware.to_int(True))
        self.assertEqual(hardware.to_int(" 128 "), 128)
        self.assertEqual(hardware.fmt_gib(hardware.f(2 * 1024**3)), "2.00 GiB")
        self.assertEqual(hardware.val(hardware.f("a|b")), "a/b")


class ProfilerTests(unittest.TestCase):
    def test_parse_test_outcomes_ok_and_failed(self) -> None:
        ok_out = (
            "test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.1s\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.0s\n"
        )
        res = profiler.parse_test_outcomes(ok_out, "")
        self.assertEqual(res["suite_count"], 2)
        self.assertTrue(res["all_suites_ok"])
        self.assertEqual(res["totals"], {"passed": 15, "failed": 0, "ignored": 1, "measured": 0, "filtered_out": 2})

        fail_out = "test result: FAILED. 10 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n"
        res_fail = profiler.parse_test_outcomes("", fail_out)
        self.assertFalse(res_fail["all_suites_ok"])
        self.assertEqual(res_fail["totals"]["failed"], 2)

        res_empty = profiler.parse_test_outcomes("nothing here", "")
        self.assertIsNone(res_empty["all_suites_ok"])
        self.assertEqual(res_empty["suite_count"], 0)

    def test_extract_installer_error_handles_exit_zero_stderr(self) -> None:
        exact = "forge-install: error: no prebuilt Forge for this Windows (ARM64)"
        err, is_upstream = profiler.extract_installer_error("", f"checking arch...\n{exact}\n", 0)
        self.assertEqual(err, exact)
        self.assertTrue(is_upstream)

        err_nz, is_upstream_nz = profiler.extract_installer_error("", "network down\n", 22)
        self.assertEqual(err_nz, "network down")
        self.assertFalse(is_upstream_nz)

        err_ok, is_upstream_ok = profiler.extract_installer_error("installed ok", "", 0)
        self.assertIsNone(err_ok)
        self.assertFalse(is_upstream_ok)

    def test_install_forge_windows_arm64_exit_zero_does_not_silently_pass(self) -> None:
        exact = "forge-install: error: no prebuilt Forge for this Windows (ARM64)"
        fake_res = {
            "label": "forge_install_windows",
            "cmd": "pwsh ...",
            "cwd": ".",
            "start_utc": "2026-01-01T00:00:00+00:00",
            "end_utc": "2026-01-01T00:00:01+00:00",
            "duration_s": 1.0,
            "load_before": {"available": False},
            "load_after": {"available": False},
            "returncode": 0,
            "timed_out": False,
            "spawn_error": None,
            "stdout": "",
            "stderr": exact + "\n",
            "stdout_log": "logs/forge_install_windows.stdout.log",
            "stderr_log": "logs/forge_install_windows.stderr.log",
        }
        commands: list[dict] = []
        failures: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(profiler.shutil, "which", return_value="C:\\pwsh.exe"),
                mock.patch.object(profiler.common, "run_cmd", return_value=fake_res),
            ):
                out = profiler.install_forge(
                    {"PATH": "C:\\Windows"},
                    platform_name="windows-arm64",
                    family="windows",
                    forge_version="v0.2.4",
                    toolchain="1.100.1",
                    runner_temp=Path(tmp),
                    results_dir=Path(tmp),
                    commands=commands,
                    failures=failures,
                )
        self.assertFalse(out["available"])
        state = out["state"]
        self.assertEqual(state["status"], "unsupported_windows_arm64")
        self.assertEqual(state["installer_returncode"], 0)
        self.assertFalse(state["installer_ok"])
        self.assertTrue(state["upstream_failure"])
        self.assertEqual(state["upstream_error"], exact)
        self.assertEqual(state["error"], exact)
        self.assertEqual(len(failures), 1)
        self.assertIn(exact, failures[0])

    def test_build_initial_command_keeps_forge_exact_and_enables_cargo_timings(self) -> None:
        with mock.patch.object(profiler.common, "cargo_supports_timings", return_value=True):
            forge_cmd, forge_timings = profiler.build_initial_command("forge", "/bin/forge", env={}, cwd=Path.cwd())
            self.assertEqual(forge_cmd, ["/bin/forge", "build", "--release", "--locked"])
            self.assertFalse(forge_timings)

            cargo_cmd, cargo_timings = profiler.build_initial_command("cargo", "/bin/cargo", env={}, cwd=Path.cwd())
            self.assertEqual(cargo_cmd, ["/bin/cargo", "build", "--release", "--locked", "--timings"])
            self.assertTrue(cargo_timings)

        with mock.patch.object(profiler.common, "cargo_supports_timings", return_value=False):
            cargo_cmd, cargo_timings = profiler.build_initial_command("cargo", "/bin/cargo", env={}, cwd=Path.cwd())
            self.assertEqual(cargo_cmd, ["/bin/cargo", "build", "--release", "--locked"])
            self.assertFalse(cargo_timings)


class PairedTests(unittest.TestCase):
    @staticmethod
    def _make_trial(round_idx: int, order: str, arm: str, *, sqlite: str = "3.47.0", plan: str = "SCAN", prof_s: float = 1.0, p95: float = 100.0, stress_s: float = 2.0, tp: float = 500.0) -> dict:
        prof_raw = {
            "sqlite": sqlite,
            "settings": {"journal_mode": "wal"},
            "dest_settings": {"journal_mode": "wal"},
            "list_plan": [plan],
            "search_plan": ["SEARCH"],
            "short_plan": ["SCAN"],
            "rss_start": 1000,
            "rss_end": 2000,
            "rss_peak_after_probes": 2500,
            "list": {"n": 100, "p50_us": 50.0, "p95_us": p95, "p99_us": 120.0, "ops_s": 1000.0},
        }
        stress_raw = {
            "sqlite_version": sqlite,
            "iterations": 100,
            "seed_rows": 2000,
            "comparison": {},
            "modes": [
                {
                    "mode": "wal",
                    "elapsed_ms": 1000.0,
                    "throughput_ops_s": tp,
                    "rss_start_bytes": 1000,
                    "rss_end_bytes": 1500,
                    "save_latency": {"count": 10, "p50_us": 10.0, "p95_us": 20.0, "p99_us": 30.0, "max_us": 40.0},
                }
            ],
        }
        return {
            "round": round_idx,
            "order": order,
            "slot": 1,
            "arm_code": "A" if arm == "forge" else "B",
            "arm": arm,
            "profile": {
                "status": "ok",
                "duration_s": prof_s,
                "metrics": paired.extract_profile_metrics(prof_raw, prof_s),
                "raw": prof_raw,
            },
            "stress": {
                "status": "ok",
                "duration_s": stress_s,
                "metrics": paired.extract_stress_metrics(stress_raw, stress_s),
                "raw": stress_raw,
            },
        }

    def test_check_parity_matching_and_mismatches(self) -> None:
        t1 = self._make_trial(1, "AB", "forge")
        t2 = self._make_trial(1, "AB", "default")
        self.assertTrue(paired.check_parity([t1, t2])["ok"])

        t3 = self._make_trial(2, "BA", "default", plan="SEARCH_DIFFERENT")
        bad_plan = paired.check_parity([t1, t2, t3])
        self.assertFalse(bad_plan["ok"])
        self.assertTrue(any("profile.list_plan" in m for m in bad_plan["mismatches"]))

        t4 = self._make_trial(2, "BA", "forge", sqlite="3.46.0")
        bad_sqlite = paired.check_parity([t1, t4])
        self.assertFalse(bad_sqlite["ok"])
        self.assertTrue(any("stress.sqlite_version" in m for m in bad_sqlite["mismatches"]))

        missing = paired.check_parity([{"round": 1, "order": "AB", "arm": "forge", "profile": {"raw": None}, "stress": {"raw": None}}])
        self.assertFalse(missing["ok"])

    def test_compute_ratios_and_filter_invalid_pairs(self) -> None:
        trials = [
            self._make_trial(1, "AB", "forge", prof_s=1.5, p95=120.0, stress_s=3.0, tp=400.0),
            self._make_trial(1, "AB", "default", prof_s=1.0, p95=100.0, stress_s=2.0, tp=500.0),
            self._make_trial(2, "BA", "default", prof_s=2.0, p95=200.0, stress_s=4.0, tp=500.0),
            self._make_trial(2, "BA", "forge", prof_s=2.2, p95=220.0, stress_s=4.4, tp=450.0),
        ]
        binaries = {
            "forge": {"stash-sqlite-lab": {"bytes": 1200}, "stress": {"bytes": 900}},
            "default": {"stash-sqlite-lab": {"bytes": 1000}, "stress": {"bytes": 1000}},
        }
        ratios = paired.compute_ratios(trials, binaries)
        self.assertEqual(ratios["binary_sizes"]["stash-sqlite-lab"]["ratio_forge_over_default"], 1.2)
        wall = ratios["profile"]["wall_duration_s"]
        self.assertEqual(wall["n"], 2)
        self.assertEqual(wall["ratio_min"], 1.1)
        self.assertEqual(wall["ratio_max"], 1.5)
        self.assertEqual(wall["ratio_median"], 1.3)
        self.assertEqual(ratios["profile"]["phases"]["list"]["p95_us"]["ratio_median"], 1.15)
        self.assertEqual(ratios["stress"]["modes"]["wal"]["throughput_ops_s"]["ratio_median"], 0.85)

        self.assertIsNone(paired.summarize_ratio_pairs([
            {"round": 1, "order": "AB", "forge": True, "default": 1},
            {"round": 2, "order": "BA", "forge": 1.0, "default": 0},
            {"round": 3, "order": "BA", "forge": None, "default": 1.0},
        ]))

    def test_clean_default_env_strips_forge_and_wrappers(self) -> None:
        forge_bin = str((Path.home() / ".forge" / "bin").resolve())
        base = {
            "FORGE_VERSION": "v0.2.4",
            "FORGE_HOME": "/tmp/forge",
            "RUSTC_WRAPPER": "forge",
            "RUSTC_WORKSPACE_WRAPPER": "forge",
            "PATH": os.pathsep.join([forge_bin, "/usr/bin"]),
        }
        cleaned = paired.clean_default_env(Path("/tmp/default-target"), toolchain="1.100.1", base_env=base)
        for key in ("FORGE_VERSION", "FORGE_HOME", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            self.assertNotIn(key, cleaned)
        self.assertNotIn(forge_bin, cleaned["PATH"].split(os.pathsep))
        self.assertEqual(cleaned["RUSTUP_TOOLCHAIN"], "1.100.1")
        self.assertEqual(cleaned["CARGO_TARGET_DIR"], "/tmp/default-target")

    def test_write_step_summary_renders_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_file = Path(tmp) / "summary.md"
            report = {
                "status": "ok",
                "default_build": {"cmd": "cargo +1.100.1 build --release --locked --offline", "status": "ok", "duration_s": 12.3},
                "binaries": {"forge": {"stash-sqlite-lab": {"sha256": "abcdef1234567890"}}, "default": {"stash-sqlite-lab": {"sha256": "1234567890abcdef"}}},
                "parity": {"ok": True, "checked_profile_trials": 2, "checked_stress_trials": 2, "reference": {"sqlite": "3.47.0"}, "mismatches": []},
                "ratios": {"binary_sizes": {"stash-sqlite-lab": {"forge_bytes": 1200, "default_bytes": 1000, "ratio_forge_over_default": 1.2}}, "profile": {}, "stress": {}},
                "trials": [],
                "errors": [],
            }
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_file)}):
                paired.write_step_summary(report, platform_name="linux-x64")
            text = summary_file.read_text(encoding="utf-8")
            self.assertIn("Paired Forge vs Default — OK", text)
            self.assertIn("`abcdef123456`", text)
            json.dumps(report)


if __name__ == "__main__":
    unittest.main()
