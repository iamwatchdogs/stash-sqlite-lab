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
