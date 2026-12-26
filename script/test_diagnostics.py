#!/usr/bin/env python3
"""Unit tests for script/diagnostics.py (stdlib unittest with mocked CLIs)."""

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

import diagnostics as diag  # noqa: E402


class PathSanitizerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        self.results = root / "results"
        self.runner_temp = root / "runner_temp"
        self.cargo_home = root / "cargo"
        self.home = root / "home"
        for p in (self.repo, self.results, self.runner_temp, self.cargo_home, self.home):
            p.mkdir(parents=True, exist_ok=True)
        self.sanitizer = diag.PathSanitizer(
            repo_root=self.repo,
            results_dir=self.results,
            runner_temp=self.runner_temp,
            cargo_home=self.cargo_home,
            home_dir=self.home,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sanitize_path_replaces_known_and_redacts_external(self) -> None:
        self.assertEqual(
            self.sanitizer.sanitize_path(self.repo / "src" / "main.rs"),
            "<workspace>/src/main.rs",
        )
        self.assertEqual(
            self.sanitizer.sanitize_path(self.results / "diagnostics" / "after.json"),
            "<results>/diagnostics/after.json",
        )
        self.assertEqual(
            self.sanitizer.sanitize_path("/opt/private/secret/file"),
            "<external-path>",
        )

    def test_sanitize_text_scrubs_user_dirs_and_multiline_paths(self) -> None:
        text = "err in /Users/alice/proj and C:\\Users\\bob\\app"
        cleaned = self.sanitizer.sanitize_text(text)
        self.assertNotIn("alice", cleaned or "")
        self.assertNotIn("bob", cleaned or "")
        self.assertIn("/<user>/proj", cleaned or "")

        tree = "dep v1.0.0 (/opt/secret/dep)\n  sub v0.1.0\n"
        cleaned_tree = self.sanitizer.sanitize_text(tree, multiline=True)
        self.assertEqual(cleaned_tree, "dep v1.0.0 (<external-path>)\n  sub v0.1.0\n")

    def test_sanitize_json_redacts_manifest_and_file_url(self) -> None:
        raw = {
            "workspace_root": str(self.repo),
            "target_directory": "/outside/runner/target",
            "packages": [
                {
                    "id": "path+file:///outside/secret/pkg#0.1.0",
                    "manifest_path": str(self.repo / "Cargo.toml"),
                },
                {
                    "id": f"path+file://{self.repo}/sub#0.1.0",
                    "manifest_path": "/outside/other/Cargo.toml",
                },
            ],
        }
        clean = self.sanitizer.sanitize_json(raw)
        self.assertEqual(clean["workspace_root"], "<workspace>")
        self.assertEqual(clean["target_directory"], "<external-path>")
        self.assertEqual(clean["packages"][0]["id"], "path+file://<external-path>#0.1.0")
        self.assertEqual(clean["packages"][0]["manifest_path"], "<workspace>/Cargo.toml")
        self.assertEqual(clean["packages"][1]["id"], "path+file://<workspace>/sub#0.1.0")
        self.assertEqual(clean["packages"][1]["manifest_path"], "<external-path>")


class MemoryAndDebuggerParserTests(unittest.TestCase):
    def test_parse_proc_meminfo(self) -> None:
        sample = (
            "MemTotal:       16384000 kB\n"
            "MemFree:         2048000 kB\n"
            "MemAvailable:    8192000 kB\n"
            "SwapTotal:       1024000 kB\n"
            "SwapFree:         512000 kB\n"
        )
        parsed = diag._parse_proc_meminfo(sample)
        self.assertEqual(parsed["MemTotal"], 16384000 * 1024)
        self.assertEqual(parsed["MemAvailable"], 8192000 * 1024)

    def test_parse_vm_stat(self) -> None:
        sample = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free:                               1000.\n"
            "Pages active:                             2000.\n"
            "Pages inactive:                            500.\n"
            "Pages speculative:                         100.\n"
            "Pages wired down:                          300.\n"
            "Pages purgeable:                           200.\n"
        )
        parsed = diag._parse_vm_stat(sample)
        assert parsed is not None
        self.assertEqual(parsed["page_size_bytes"], 16384)
        self.assertEqual(parsed["available_bytes"], (1000 + 500 + 100 + 200) * 16384)

    def test_parse_debugger_evidence_lldb_gdb_cdb(self) -> None:
        lldb_out = (
            "[  0] /Users/alice/bin/stash-sqlite-lab\n"
            "[  1] libsystem_kernel.dylib\n"
            "Process 99999 exited with status = 0 (0x00000000)\n"
        )
        ev_lldb = diag._parse_debugger_evidence("lldb", lldb_out, "")
        self.assertEqual(ev_lldb["target_exit_code"], 0)
        self.assertEqual(ev_lldb["module_basenames"], ["libsystem_kernel.dylib", "stash-sqlite-lab"])
        self.assertNotIn("99999", json.dumps(ev_lldb))
        self.assertNotIn("alice", json.dumps(ev_lldb))

        ev_gdb_ok = diag._parse_debugger_evidence(
            "gdb", "[Inferior 1 (process 1234) exited normally]\n", ""
        )
        self.assertEqual(ev_gdb_ok["target_exit_code"], 0)

        # GDB prints exit code in octal (012 -> 10).
        ev_gdb_err = diag._parse_debugger_evidence(
            "gdb", "[Inferior 1 (process 1234) exited with code 012]\n", ""
        )
        self.assertEqual(ev_gdb_err["target_exit_code"], 10)

        cdb_out = (
            "00007ff7`10000000 00007ff7`10100000   stash_sqlite_lab   (deferred)\n"
            "00007ffb`20000000 00007ffb`20200000   ntdll      (pdb symbols)\n"
            "exited with code 0x0\n"
        )
        ev_cdb = diag._parse_debugger_evidence("cdb", cdb_out, "")
        self.assertEqual(ev_cdb["target_exit_code"], 0)
        self.assertEqual(ev_cdb["module_basenames"], ["ntdll", "stash_sqlite_lab"])


class WorkflowBehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        self.results = root / "results"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (self.repo / "Cargo.toml").write_text("[package]\nname='x'\nversion='0.1.0'\n", encoding="utf-8")
        (self.repo / "target" / "release").mkdir(parents=True)
        self.bin_path = self.repo / "target" / "release" / "stash-sqlite-lab"
        self.bin_path.write_bytes(b"fake-bin")
        self.results.mkdir(parents=True)
        self.old_cwd = Path.cwd()
        os.chdir(self.repo)

    def tearDown(self) -> None:
        os.chdir(self.old_cwd)
        self.tmp.cleanup()

    def test_before_phase_never_invokes_cargo_or_rustc(self) -> None:
        called: list[list[str]] = []

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            called.append(argv)
            if "rev-parse" in argv:
                return {"status": "ok", "returncode": 0, "stdout": "abc123\n", "stderr": "", "duration_s": 0.01, "reason": None}
            if "status" in argv:
                return {"status": "ok", "returncode": 0, "stdout": "", "stderr": "", "duration_s": 0.01, "reason": None}
            if "ls-files" in argv:
                return {"status": "ok", "returncode": 0, "stdout": "Cargo.toml\0src/main.rs\0", "stderr": "", "duration_s": 0.01, "reason": None}
            if argv[0] in ("sysctl", "vm_stat"):
                return {"status": "ok", "returncode": 0, "stdout": "1024\n", "stderr": "", "duration_s": 0.01, "reason": None}
            return {"status": "error", "returncode": 1, "stdout": "", "stderr": "unexpected", "duration_s": 0.01, "reason": "unexpected"}

        env = {
            "RESULTS_DIR": str(self.results),
            "CELL_PLATFORM_NAME": "linux-x64",
            "CELL_FAMILY": "linux",
            "CELL_METHOD": "default",
            "SECRET_TOKEN": "should-never-appear",
        }
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            diag, "run_cmd", side_effect=fake_run_cmd
        ):
            rc = diag.main(["before"])

        self.assertEqual(rc, 0)
        for cmd in called:
            joined = " ".join(cmd)
            self.assertNotIn("cargo", joined)
            self.assertNotIn("rustc", joined)
            self.assertNotIn("rustup", joined)
            self.assertNotIn("lldb", joined)
            self.assertNotIn("gdb", joined)
            self.assertNotIn("cdb", joined)

        raw_text = (self.results / "diagnostics" / "before.json").read_text(encoding="utf-8")
        self.assertNotIn("should-never-appear", raw_text)
        data = json.loads(raw_text)
        self.assertEqual(data["run"]["phase"], "before")
        self.assertEqual(data["source_checksums"]["file_count"], 2)

    def test_after_phase_writes_metadata_tree_manifest_and_respects_probe_opt_in(self) -> None:
        meta_json = json.dumps(
            {
                "workspace_root": str(self.repo),
                "target_directory": "/outside/target",
                "packages": [{"name": "x", "version": "0.1.0", "manifest_path": str(self.repo / "Cargo.toml")}],
                "resolve": {"nodes": [{"id": "x"}]},
            }
        )

        def fake_which(name: str) -> str | None:
            return f"/usr/bin/{name}" if name in ("git", "cargo", "rustc", "gdb") else None

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            cmd = " ".join(argv)
            if "rev-parse HEAD^{tree}" in cmd:
                out = "tree456\n"
            elif "rev-parse HEAD" in cmd:
                out = "commit123\n"
            elif "ls-files" in cmd:
                out = "Cargo.toml\0src/main.rs\0"
            elif "status" in cmd:
                out = ""
            elif "metadata" in cmd:
                out = meta_json
            elif "tree" in cmd:
                out = f"x v0.1.0 ({self.repo})\n"
            elif "-vV" in cmd:
                out = "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu\nLLVM version: 19.1.0\n"
            elif "--version" in cmd:
                out = "mocktool 1.0.0\n"
            else:
                out = ""
            return {"status": "ok", "returncode": 0, "stdout": out, "stderr": "", "duration_s": 0.02, "reason": None}

        env = {
            "RESULTS_DIR": str(self.results),
            "CELL_PLATFORM_NAME": "linux-x64",
            "CELL_FAMILY": "linux",
            "CELL_METHOD": "default",
            "API_KEY": "super-secret-value",
        }
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            diag.shutil, "which", side_effect=fake_which
        ), mock.patch.object(diag, "run_cmd", side_effect=fake_run_cmd):
            self.assertEqual(diag.main(["before"]), 0)
            self.assertEqual(diag.main(["after"]), 0)

        after_path = self.results / "diagnostics" / "after.json"
        after_text = after_path.read_text(encoding="utf-8")
        self.assertNotIn("super-secret-value", after_text)
        after = json.loads(after_text)
        self.assertEqual(after["cargo"]["metadata"]["status"], "ok")
        self.assertEqual(after["cargo"]["tree"]["status"], "ok")
        self.assertEqual(after["debugger_probe"]["status"], "skipped")
        self.assertEqual(after["debuggers"]["gdb"]["available"], True)
        self.assertEqual(after["debuggers"]["lldb"]["available"], False)
        self.assertTrue(after["delta_vs_before"]["source_unchanged"])
        self.assertEqual(after["toolchains"]["rustc_verbose"]["fields"]["llvm_version"], "19.1.0")

        meta_disk = (self.results / "diagnostics" / "cargo-metadata.json").read_text(encoding="utf-8")
        self.assertIn("<workspace>", meta_disk)
        self.assertIn("<external-path>", meta_disk)
        self.assertNotIn("/outside/target", meta_disk)

        manifest = json.loads(
            (self.results / "diagnostics" / "manifest.json").read_text(encoding="utf-8")
        )
        manifest_paths = {e["path"] for e in manifest["files"]}
        self.assertIn("diagnostics/before.json", manifest_paths)
        self.assertIn("diagnostics/after.json", manifest_paths)
        self.assertIn("diagnostics/cargo-metadata.json", manifest_paths)
        self.assertIn("diagnostics/cargo-tree.txt", manifest_paths)
        self.assertNotIn("diagnostics/manifest.json", manifest_paths)

    def test_debugger_probe_opt_in_timeout_and_minimal_env(self) -> None:
        captured_envs: list[dict[str, str] | None] = []

        def fake_run_cmd(argv: list[str], env: dict[str, str] | None = None, **_: object) -> dict[str, object]:
            captured_envs.append(env)
            return {
                "status": "timeout",
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "duration_s": 30.0,
                "reason": "timed out after 30s",
            }

        san = diag.PathSanitizer(repo_root=self.repo, results_dir=self.results)
        debuggers = {"lldb": {"available": True, "version": "lldb-16"}, "gdb": {"available": False}}
        with mock.patch.dict(
            os.environ, {"PATH": "/usr/bin", "GITHUB_TOKEN": "ghs_secret"}, clear=True
        ), mock.patch.object(diag, "run_cmd", side_effect=fake_run_cmd):
            res = diag.run_debugger_smoke_probe(
                "macos", self.bin_path, debuggers, enabled=True, sanitizer=san
            )

        self.assertEqual(res["status"], "unavailable")
        self.assertEqual(res["debugger"], "lldb")
        self.assertIn("timed out", res["reason"])
        assert captured_envs[0] is not None
        self.assertNotIn("GITHUB_TOKEN", captured_envs[0])
        self.assertEqual(captured_envs[0]["PATH"], "/usr/bin")

    def test_minimal_env_strips_secrets_and_forge_vars(self) -> None:
        env = diag.minimal_env(
            {
                "PATH": "/bin",
                "HOME": "/home/u",
                "GITHUB_TOKEN": "secret",
                "FORGE_VERSION": "v0.2.4",
                "AWS_SECRET_ACCESS_KEY": "nope",
            }
        )
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/home/u"})


if __name__ == "__main__":
    unittest.main()
