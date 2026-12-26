#!/usr/bin/env python3
"""Unit tests for script/diagnostics.py (stdlib unittest with mocked CLIs)."""

from __future__ import annotations

import hashlib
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
        self.assertEqual(ev_gdb_ok["exit_evidence"], "gdb_exited_normally")
        self.assertIsNone(ev_gdb_ok["diagnostics_text"])

        ev_gdb_hex0 = diag._parse_debugger_evidence(
            "gdb", "[Inferior 1 (process 1234) exited with code 0x0]\n", ""
        )
        self.assertEqual(ev_gdb_hex0["target_exit_code"], 0)
        self.assertEqual(ev_gdb_hex0["exit_evidence"], "gdb_exited_with_code")

        ev_gdb_hex1 = diag._parse_debugger_evidence(
            "gdb", "[Inferior 1 (process 1234) exited with code 0x1]\n", ""
        )
        self.assertEqual(ev_gdb_hex1["target_exit_code"], 1)

        ev_gdb_hex_win32 = diag._parse_debugger_evidence(
            "gdb", "During startup program exited with code 0xc0000135.\n", ""
        )
        self.assertEqual(ev_gdb_hex_win32["target_exit_code"], 0xC0000135)
        self.assertIsNotNone(ev_gdb_hex_win32["diagnostics_text"])

        ev_gdb_win32_err = diag._parse_debugger_evidence(
            "gdb",
            "",
            "Error creating process C:\\Users\\bob\\app.exe, (error 193): "
            "%1 is not a valid Win32 application.\n",
        )
        self.assertIsNone(ev_gdb_win32_err["target_exit_code"])
        self.assertIsNotNone(ev_gdb_win32_err["problem_hint"])
        self.assertIsNotNone(ev_gdb_win32_err["diagnostics_text"])
        self.assertNotIn("bob", ev_gdb_win32_err["diagnostics_text"] or "")

        ev_gdb_not_run = diag._parse_debugger_evidence(
            "gdb", "The program is not being run.\n", ""
        )
        self.assertIsNone(ev_gdb_not_run["target_exit_code"])
        self.assertEqual(ev_gdb_not_run["problem_hint"], "the program is not being run")

        # GDB prints exit code in octal (012 -> 10).
        ev_gdb_err = diag._parse_debugger_evidence(
            "gdb", "[Inferior 1 (process 1234) exited with code 012]\n", ""
        )
        self.assertEqual(ev_gdb_err["target_exit_code"], 10)

        ev_lldb_neg = diag._parse_debugger_evidence(
            "lldb", "Process 555 exited with status = -1 (0xffffffff)\n", ""
        )
        self.assertEqual(ev_lldb_neg["target_exit_code"], -1)
        self.assertIsNotNone(ev_lldb_neg["diagnostics_text"])
        self.assertNotIn("555", ev_lldb_neg["diagnostics_text"] or "")

        ev_lldb_perm = diag._parse_debugger_evidence(
            "lldb", "", "error: process launch failed: attach failed (Not allowed)\n"
        )
        self.assertIsNone(ev_lldb_perm["target_exit_code"])
        self.assertEqual(ev_lldb_perm["permission_hint"], "process launch failed")
        self.assertIsNotNone(ev_lldb_perm["diagnostics_text"])

        cdb_out = (
            "00007ff7`10000000 00007ff7`10100000   stash_sqlite_lab   (deferred)\n"
            "00007ffb`20000000 00007ffb`20200000   ntdll      (pdb symbols)\n"
            "ModLoad: 00007ffb`30000000 00007ffb`30100000   C:\\Windows\\System32\\kernel32.dll\n"
            "exited with code 0x0\n"
        )
        ev_cdb = diag._parse_debugger_evidence("cdb", cdb_out, "")
        self.assertEqual(ev_cdb["target_exit_code"], 0)
        self.assertEqual(ev_cdb["exit_evidence"], "cdb_exited_with_code")
        self.assertEqual(
            ev_cdb["module_basenames"], ["kernel32.dll", "ntdll", "stash_sqlite_lab"]
        )

        ev_cdb_event = diag._parse_debugger_evidence(
            "cdb", "Last event: 1234.5678: Exit process 0:1234, code 0\n", ""
        )
        self.assertEqual(ev_cdb_event["target_exit_code"], 0)
        self.assertEqual(ev_cdb_event["exit_evidence"], "cdb_exit_event")

        ev_cdb_dec = diag._parse_debugger_evidence(
            "cdb", "Last event: 1234.5678: Exit process 0:1234, code 0n12\n", ""
        )
        self.assertEqual(ev_cdb_dec["target_exit_code"], 12)

        ev_cdb_wait_err = diag._parse_debugger_evidence(
            "cdb", "", "WaitForEvent failed, Win32 error 0n5\n"
        )
        self.assertIsNone(ev_cdb_wait_err["target_exit_code"])
        self.assertIsNotNone(ev_cdb_wait_err["problem_hint"])
        self.assertIsNotNone(ev_cdb_wait_err["diagnostics_text"])

    def test_debugger_diagnostic_redacts_secrets_and_bounds_output(self) -> None:
        secret_tok = "ghp_" + ("A" * 30)
        noisy = "\n".join(
            [f"info line {i}" for i in range(30)]
            + [
                f"error: Authorization: Bearer topsecret123 token={secret_tok}",
                "warning: api_key=my_api_secret_value password=pw123",
                "error: failed in /Users/alice/private/build/app",
            ]
        )
        text, truncated = diag._format_debugger_diagnostic("", noisy, None)
        assert text is not None
        self.assertTrue(truncated)
        self.assertNotIn("topsecret123", text)
        self.assertNotIn(secret_tok, text)
        self.assertNotIn("my_api_secret_value", text)
        self.assertNotIn("pw123", text)
        self.assertNotIn("alice", text)
        self.assertIn("<redacted>", text)
        self.assertLessEqual(len(text.splitlines()), diag.MAX_DEBUGGER_DIAG_LINES)
        self.assertLessEqual(len(text), diag.MAX_DEBUGGER_DIAG_CHARS)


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

        cargo_cmds: list[list[str]] = []

        def fake_which(name: str) -> str | None:
            return f"/usr/bin/{name}" if name in ("git", "cargo", "rustc", "gdb") else None

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            cmd = " ".join(argv)
            if argv and argv[0].endswith("cargo") and len(argv) > 1 and argv[1] in ("metadata", "tree"):
                cargo_cmds.append(argv)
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
            elif "--configuration" in cmd:
                out = "--host=x86_64-linux-gnu --target=x86_64-linux-gnu\n"
            elif "--version" in cmd:
                out = "mocktool 1.0.0\n"
            else:
                out = ""
            return {"status": "ok", "returncode": 0, "stdout": out, "stderr": "", "duration_s": 0.02, "reason": None}

        crlf_path = self.results / "windows-crlf.txt"
        crlf_bytes = b"line1\r\nline2\r\n"
        crlf_path.write_bytes(crlf_bytes)

        events: list[tuple[str, str]] = []
        real_write_json = diag._write_json
        real_build_manifest = diag.build_artifact_manifest

        def tracked_write_json(path: Path, data: dict[str, object]) -> None:
            events.append(("write_json", path.name))
            real_write_json(path, data)

        def tracked_build_manifest(results_dir: Path, manifest_path: Path) -> dict[str, object]:
            events.append(("build_manifest", manifest_path.name))
            return real_build_manifest(results_dir, manifest_path)

        env = {
            "RESULTS_DIR": str(self.results),
            "CELL_PLATFORM_NAME": "linux-x64",
            "CELL_FAMILY": "linux",
            "CELL_METHOD": "default",
            "API_KEY": "super-secret-value",
        }
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            diag.shutil, "which", side_effect=fake_which
        ), mock.patch.object(diag, "run_cmd", side_effect=fake_run_cmd), mock.patch.object(
            diag, "_write_json", side_effect=tracked_write_json
        ), mock.patch.object(
            diag, "build_artifact_manifest", side_effect=tracked_build_manifest
        ):
            self.assertEqual(diag.main(["before"]), 0)
            self.assertEqual(diag.main(["after"]), 0)

        self.assertEqual(
            events,
            [
                ("write_json", "before.json"),
                ("write_json", "after.json"),
                ("build_manifest", "manifest.json"),
            ],
        )

        self.assertEqual(
            cargo_cmds,
            [
                [
                    "/usr/bin/cargo",
                    "metadata",
                    "--locked",
                    "--format-version",
                    "1",
                    "--filter-platform",
                    "x86_64-unknown-linux-gnu",
                ],
                ["/usr/bin/cargo", "tree", "--locked"],
            ],
        )

        after_path = self.results / "diagnostics" / "after.json"
        after_text = after_path.read_text(encoding="utf-8")
        self.assertNotIn("super-secret-value", after_text)
        after = json.loads(after_text)
        self.assertEqual(after["cargo"]["metadata"]["status"], "ok")
        self.assertEqual(
            after["cargo"]["metadata"]["filter_platform"], "x86_64-unknown-linux-gnu"
        )
        self.assertFalse(after["cargo"]["metadata"]["offline"])
        self.assertEqual(after["cargo"]["tree"]["status"], "ok")
        self.assertFalse(after["cargo"]["tree"]["offline"])
        self.assertEqual(after["debugger_probe"]["status"], "skipped")
        self.assertEqual(after["debuggers"]["gdb"]["available"], True)
        self.assertEqual(after["debuggers"]["lldb"]["available"], False)
        self.assertTrue(after["delta_vs_before"]["source_unchanged"])
        self.assertEqual(after["toolchains"]["rustc_verbose"]["fields"]["llvm_version"], "19.1.0")

        meta_disk = (self.results / "diagnostics" / "cargo-metadata.json").read_text(encoding="utf-8")
        self.assertIn("<workspace>", meta_disk)
        self.assertIn("<external-path>", meta_disk)
        self.assertNotIn("/outside/target", meta_disk)

        self.assertEqual(after["artifact_manifest"], {"file": "diagnostics/manifest.json"})
        self.assertNotIn(b"\r\n", after_path.read_bytes())

        manifest_path = self.results / "diagnostics" / "manifest.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertNotIn(b"\r\n", manifest_bytes)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        manifest_entries = {e["path"]: e for e in manifest["files"]}
        manifest_paths = set(manifest_entries)
        expected_files = {
            p.relative_to(self.results).as_posix()
            for p in self.results.rglob("*")
            if p.is_file() and not p.is_symlink() and p != manifest_path
        }
        self.assertEqual(manifest_paths, expected_files)
        self.assertIn("diagnostics/before.json", manifest_paths)
        self.assertIn("diagnostics/after.json", manifest_paths)
        self.assertIn("diagnostics/cargo-metadata.json", manifest_paths)
        self.assertIn("diagnostics/cargo-tree.txt", manifest_paths)
        self.assertIn("windows-crlf.txt", manifest_paths)
        self.assertNotIn("diagnostics/manifest.json", manifest_paths)
        for rel_path, entry in manifest_entries.items():
            raw_bytes = (self.results / rel_path).read_bytes()
            self.assertEqual(entry["bytes"], len(raw_bytes), rel_path)
            self.assertEqual(
                entry["sha256"], hashlib.sha256(raw_bytes).hexdigest(), rel_path
            )
        self.assertEqual(manifest_entries["windows-crlf.txt"]["bytes"], len(crlf_bytes))
        self.assertEqual(
            manifest_entries["windows-crlf.txt"]["sha256"],
            hashlib.sha256(crlf_bytes).hexdigest(),
        )
        self.assertEqual(manifest["file_count"], len(manifest["files"]))
        self.assertEqual(
            manifest["total_bytes"], sum(e["bytes"] for e in manifest["files"])
        )
        self.assertEqual(
            manifest["manifest_sha256"], diag.aggregate_file_hash(manifest["files"])
        )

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

    def test_cargo_metadata_without_rustc_host_records_limitation(self) -> None:
        san = diag.PathSanitizer(repo_root=self.repo, results_dir=self.results)
        diag_dir = self.results / "diagnostics"
        diag_dir.mkdir(parents=True, exist_ok=True)
        seen: list[list[str]] = []

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            seen.append(argv)
            if "metadata" in argv:
                return {
                    "status": "ok",
                    "returncode": 0,
                    "stdout": json.dumps({"packages": [], "resolve": {"nodes": []}}),
                    "stderr": "",
                    "duration_s": 0.01,
                    "reason": None,
                }
            return {
                "status": "ok",
                "returncode": 0,
                "stdout": "x v0.1.0\n",
                "stderr": "",
                "duration_s": 0.01,
                "reason": None,
            }

        with mock.patch.object(diag.shutil, "which", return_value="/usr/bin/cargo"), mock.patch.object(
            diag, "run_cmd", side_effect=fake_run_cmd
        ):
            res = diag.collect_cargo_dependency_data(
                self.repo, diag_dir, san, rustc_host=None
            )

        self.assertEqual(seen[0], ["/usr/bin/cargo", "metadata", "--locked", "--format-version", "1"])
        self.assertEqual(seen[1], ["/usr/bin/cargo", "tree", "--locked"])
        self.assertNotIn("--offline", seen[0])
        self.assertNotIn("--offline", seen[1])
        self.assertTrue(res["metadata"]["limitations"])
        self.assertIsNone(res["metadata"]["filter_platform"])

    def test_windows_arm64_prefers_native_cdb_and_skips_wrong_arch_gdb(self) -> None:
        arm_cdb = r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe"
        x64_cdb = r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
        llvm_lldb = r"C:\Program Files\LLVM\bin\lldb.exe"

        env = {
            "ProgramFiles(x86)": r"C:\Program Files (x86)",
            "ProgramFiles": r"C:\Program Files",
            "PATH": r"C:\mingw64\bin",
        }
        existing = {arm_cdb, x64_cdb, llvm_lldb}

        def fake_is_file(path: str) -> bool:
            norm = path.replace("/", "\\")
            return norm in existing

        def fake_which(name: str) -> str | None:
            return r"C:\mingw64\bin\gdb.exe" if name == "gdb" else None

        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            diag, "_is_file", side_effect=fake_is_file
        ), mock.patch.object(diag.shutil, "which", side_effect=fake_which):
            cdb_path, cdb_src = diag._find_debugger_executable(
                "cdb", "windows", host_arch="ARM64", rustc_host="aarch64-pc-windows-msvc"
            )
            lldb_path, lldb_src = diag._find_debugger_executable(
                "lldb", "windows", host_arch="ARM64", rustc_host="aarch64-pc-windows-msvc"
            )

        self.assertEqual((cdb_path or "").replace("/", "\\"), arm_cdb)
        self.assertEqual(cdb_src, "windows-kits-arm64")
        self.assertEqual((lldb_path or "").replace("/", "\\"), llvm_lldb)
        self.assertEqual(lldb_src, "llvm-program-files")

        # When only x64 cdb exists on ARM64 Windows, do not select x64 cdb from Windows Kits.
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            diag, "_is_file", side_effect=lambda p: p.replace("/", "\\") == x64_cdb
        ), mock.patch.object(diag.shutil, "which", return_value=None):
            cdb_missing, _ = diag._find_debugger_executable(
                "cdb", "windows", host_arch="ARM64", rustc_host="aarch64-pc-windows-msvc"
            )
        self.assertIsNone(cdb_missing)

        # On Windows ARM64, refuse to force wrong-arch x86_64 gdb.
        san = diag.PathSanitizer(repo_root=self.repo, results_dir=self.results)
        debuggers = {
            "cdb": {"available": False, "version": None},
            "lldb": {"available": False, "version": None},
            "gdb": {
                "available": True,
                "version": "GNU gdb (GDB) 16.2",
                "target_arch": "x64",
                "arch_compatible": False,
                "compatibility_note": "gdb target arch (x64) does not match Windows arm64 host; refusing to force wrong-arch gdb",
            },
        }
        with mock.patch.object(diag, "run_cmd") as run_mock:
            res = diag.run_debugger_smoke_probe(
                "windows",
                self.bin_path,
                debuggers,
                enabled=True,
                sanitizer=san,
                host_arch="ARM64",
                rustc_host="aarch64-pc-windows-msvc",
            )
        run_mock.assert_not_called()
        self.assertEqual(res["status"], "unavailable")
        self.assertIsNone(res["target_exit_code"])
        self.assertEqual(res["skipped_debuggers"][0]["debugger"], "gdb")
        self.assertTrue(res["limitations"])

    def test_windows_arm64_gdb_configuration_detection_and_missing_exit_diagnostics(self) -> None:
        san = diag.PathSanitizer(repo_root=self.repo, results_dir=self.results)

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            if "--configuration" in argv:
                return {
                    "status": "ok",
                    "returncode": 0,
                    "stdout": "configured with --host=x86_64-w64-mingw32 --target=x86_64-w64-mingw32\n",
                    "stderr": "",
                    "duration_s": 0.01,
                    "reason": None,
                }
            return {
                "status": "ok",
                "returncode": 0,
                "stdout": "GNU gdb (GDB) 16.2\n",
                "stderr": "",
                "duration_s": 0.01,
                "reason": None,
            }

        with mock.patch.object(diag, "run_cmd", side_effect=fake_run_cmd):
            dbg = diag.collect_debugger_versions(
                san,
                family="windows",
                host_arch="ARM64",
                rustc_host="aarch64-pc-windows-msvc",
                resolved_paths={"gdb": (r"C:\mingw64\bin\gdb.exe", "path")},
            )
        self.assertTrue(dbg["gdb"]["available"])
        self.assertEqual(dbg["gdb"]["target_arch"], "x64")
        self.assertFalse(dbg["gdb"]["arch_compatible"])

        # Debugger returns 0 with no target exit message -> never invent exit code 0.
        def fake_no_exit_run(argv: list[str], **_: object) -> dict[str, object]:
            return {
                "status": "ok",
                "returncode": 0,
                "stdout": "No debugging symbols found\n",
                "stderr": "warning: unexpected output token=secret_abc\n",
                "duration_s": 0.1,
                "reason": None,
            }

        with mock.patch.object(diag, "run_cmd", side_effect=fake_no_exit_run):
            probe = diag.run_debugger_smoke_probe(
                "linux",
                self.bin_path,
                {"gdb": {"available": True, "version": "GNU gdb 15"}},
                enabled=True,
                sanitizer=san,
            )
        self.assertEqual(probe["status"], "unavailable")
        self.assertIsNone(probe["target_exit_code"])
        self.assertIn("without reporting a target exit status", probe["reason"])
        self.assertIsNotNone(probe["diagnostics_text"])
        self.assertNotIn("secret_abc", probe["diagnostics_text"])
        self.assertIn("<redacted>", probe["diagnostics_text"])
        self.assertTrue(probe["limitations"])

    def test_windows_arm64_falls_back_to_llvm_lldb_when_cdb_missing(self) -> None:
        san = diag.PathSanitizer(repo_root=self.repo, results_dir=self.results)
        llvm_lldb = r"C:\Program Files\LLVM\bin\lldb.exe"
        captured_cmds: list[list[str]] = []

        def fake_run_cmd(argv: list[str], **_: object) -> dict[str, object]:
            captured_cmds.append(argv)
            return {
                "status": "ok",
                "returncode": 0,
                "stdout": "[  0] stash-sqlite-lab.exe\nProcess 42 exited with status = 0 (0x00000000)\n",
                "stderr": "",
                "duration_s": 0.2,
                "reason": None,
            }

        debuggers = {
            "cdb": {"available": False, "version": None},
            "lldb": {"available": True, "version": "lldb version 22.1.8", "source": "llvm-program-files"},
            "gdb": {"available": True, "version": "GNU gdb (GDB) 16.2", "arch_compatible": False},
        }
        with mock.patch.object(diag, "run_cmd", side_effect=fake_run_cmd):
            probe = diag.run_debugger_smoke_probe(
                "windows",
                self.bin_path,
                debuggers,
                enabled=True,
                sanitizer=san,
                host_arch="ARM64",
                rustc_host="aarch64-pc-windows-msvc",
                resolved_paths={"lldb": (llvm_lldb, "llvm-program-files")},
            )
        self.assertEqual(probe["status"], "ok")
        self.assertEqual(probe["debugger"], "lldb")
        self.assertEqual(probe["target_exit_code"], 0)
        self.assertEqual(captured_cmds[0][0], llvm_lldb)


if __name__ == "__main__":
    unittest.main()
