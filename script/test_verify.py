"""Tiny stdlib unit tests for script/verify.py."""

import hashlib, json, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify


def make_artifact(
    root: Path,
    *,
    summary: dict | None = None,
    paired: dict | None = None,
    include_self: bool = False,
) -> Path:
    (root / "diagnostics").mkdir(parents=True, exist_ok=True)
    tr = {
        "full_trace_path": "traces/t.jsonl",
        "full_trace_events": 2,
        "total_events": 2,
    }
    files = {
        "traces/t.jsonl": b'{"seq":0}\n{"seq":1}\n',
        "summary.json": json.dumps(
            summary
            or {
                "status": "ok",
                "method": "default",
                "build": {"status": "ok"},
                "benchmarks": [{"result": {"diagnostics": {"trace": tr}}}],
            }
        ).encode(),
    }
    if paired is not None:
        files["paired.json"] = json.dumps(paired).encode()
    entries = []
    for rel, data in sorted(files.items()):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        entries.append(
            {
                "path": rel,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    if include_self:
        entries.append({"path": verify.MANIFEST_REL, "bytes": 0, "sha256": "0" * 64})
    agg = hashlib.sha256(
        "".join(f"{e['sha256']}  {e['path']}\n" for e in entries).encode()
    ).hexdigest()
    (root / verify.MANIFEST_REL).write_text(
        json.dumps(
            {
                "file_count": len(entries),
                "total_bytes": sum(e["bytes"] for e in entries),
                "manifest_sha256": agg,
                "files": entries,
            }
        )
    )
    return root


class VerifyTests(unittest.TestCase):
    def test_valid_paired_and_upstream_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paired = {
                "status": "ok",
                "trials": [
                    {
                        "profile": {
                            "raw": {
                                "diagnostics": {
                                    "trace": {
                                        "full_trace_path": "traces/t.jsonl",
                                        "full_trace_events": 2,
                                        "total_events": 2,
                                    }
                                }
                            }
                        }
                    }
                ],
            }
            r = verify.verify_artifact(make_artifact(Path(td) / "ok", paired=paired))
            self.assertEqual((r["status"], r["traces"]), ("OK", 2))
            unsup = {
                "status": "failed",
                "method": "forge",
                "build": {"status": "skipped"},
                "forge": {
                    "status": "unsupported_windows_arm64",
                    "upstream_failure": True,
                },
                "benchmarks": [],
            }
            self.assertEqual(
                verify.verify_artifact(make_artifact(Path(td) / "u", summary=unsup))[
                    "status"
                ],
                "UPSTREAM_UNSUPPORTED",
            )

    def test_skipped_status_distinct_and_validated(self) -> None:
        base_skip = {
            "status": "skipped",
            "method": "forge",
            "measured": False,
            "measurement_status": "unmeasured",
            "forge": {
                "status": "skipped_unsupported_target",
                "skipped": True,
                "upstream_failure": False,
            },
            "skip": {
                "status": "skipped",
                "version": "v0.2.4",
                "target": "x86_64-apple-darwin",
                "reason": "no prebuilt artifact in audited manifest",
                "measurement_status": "unmeasured",
                "measured": False,
                "manual_review_required": True,
                "evidence": {
                    "version": "v0.2.4",
                    "target": "x86_64-apple-darwin",
                    "manifest_url": "https://github.com/0xtlt/forge/releases/download/v0.2.4/manifest.json",
                    "manifest_sha256": "695e6cec11ad6b0f7a65de43ad45afd9b0edaebf1300a506e3c7f3cbea177cab",
                    "manifest_has_target": False,
                    "manual_review_required": True,
                },
            },
            "build": {"status": "skipped"},
            "tests": {"status": "skipped"},
            "cache_rebuild": {"status": "skipped"},
            "benchmarks": [],
            "stress": {"status": "skipped"},
            "commands": [],
        }
        with tempfile.TemporaryDirectory() as td:
            res = verify.verify_artifact(make_artifact(Path(td) / "skip_ok", summary=base_skip))
            self.assertEqual(res["status"], "SKIPPED")
            self.assertEqual(res["issues"], [])
            self.assertIn("version=v0.2.4", res["detail"])
            self.assertIn("target=x86_64-apple-darwin", res["detail"])
            self.assertIn("measured=unmeasured", res["detail"])

            bad_measured = dict(base_skip, measured=True)
            self.assertEqual(
                verify.verify_artifact(make_artifact(Path(td) / "skip_m", summary=bad_measured))["status"],
                "CORRUPT",
            )
            bad_cmds = dict(base_skip, commands=[{"label": "forge_install_unix"}])
            self.assertEqual(
                verify.verify_artifact(make_artifact(Path(td) / "skip_c", summary=bad_cmds))["status"],
                "CORRUPT",
            )
            bad_build = dict(base_skip, build={"status": "ok"})
            self.assertEqual(
                verify.verify_artifact(make_artifact(Path(td) / "skip_b", summary=bad_build))["status"],
                "CORRUPT",
            )
            bad_paired = verify.verify_artifact(
                make_artifact(Path(td) / "skip_p", summary=base_skip, paired={"status": "ok", "trials": []})
            )
            self.assertEqual(bad_paired["status"], "CORRUPT")
            self.assertTrue(any("paired.json" in i for i in bad_paired["issues"]))
            bad_no_meta = dict(base_skip)
            del bad_no_meta["skip"]
            self.assertEqual(
                verify.verify_artifact(make_artifact(Path(td) / "skip_n", summary=bad_no_meta))["status"],
                "CORRUPT",
            )

    def test_rejects_corruption_traversal_self_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = make_artifact(Path(td) / "bad")
            (d / "traces/t.jsonl").write_bytes(b'{"v":"quartzunsearchablevalue"}\n')
            r = verify.verify_artifact(d)
            self.assertEqual(r["status"], "CORRUPT")
            for k in ("mismatch", "leaks", "lines 1 != full_trace_events 2"):
                self.assertTrue(any(k in i for i in r["issues"]))
            bad_tr = {
                "status": "ok",
                "method": "default",
                "build": {"status": "ok"},
                "benchmarks": [
                    {
                        "result": {
                            "diagnostics": {
                                "trace": {
                                    "full_trace_path": "../escape.jsonl",
                                    "full_trace_events": 1,
                                }
                            }
                        }
                    }
                ],
            }
            self.assertTrue(
                any(
                    "unsafe path" in i
                    for i in verify.verify_artifact(
                        make_artifact(Path(td) / "tr", summary=bad_tr)
                    )["issues"]
                )
            )
            self.assertTrue(
                any(
                    "self" in i
                    for i in verify.verify_artifact(
                        make_artifact(Path(td) / "s", include_self=True)
                    )["issues"]
                )
            )
            sym = make_artifact(Path(td) / "sym")
            (sym / "evil").symlink_to(sym / "summary.json")
            self.assertTrue(
                any("symlink" in i for i in verify.verify_artifact(sym)["issues"])
            )


if __name__ == "__main__":
    unittest.main()
