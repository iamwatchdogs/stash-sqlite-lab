#!/usr/bin/env python3
"""Verify downloaded stash-sqlite-lab artifact directories (stdlib only)."""

from __future__ import annotations

import hashlib, json, os, sys
from pathlib import Path, PurePosixPath, PureWindowsPath

MANIFEST_REL = "diagnostics/manifest.json"
SECRETS = (b"quartzunsearchablevalue", b"cobaltprivatefield")


def sha256_size(path: Path) -> tuple[str, int]:
    h, size = hashlib.sha256(), 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def safe_rel(root: Path, rr: Path, raw: object) -> tuple[Path | None, str | None]:
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\\" in raw:
        return None, f"unsafe path: {raw!r}"
    if (
        PurePosixPath(raw).is_absolute()
        or PureWindowsPath(raw).is_absolute()
        or any(p in ("", ".", "..") for p in raw.split("/"))
    ):
        return None, f"unsafe path: {raw!r}"
    cur = root
    for part in raw.split("/"):
        cur = cur / part
        if cur.is_symlink():
            return None, f"symlink path: {raw}"
    return (
        (cur, None)
        if cur.resolve().is_relative_to(rr)
        else (None, f"path escapes root: {raw}")
    )


def load_json(root: Path, rr: Path, rel: str) -> tuple[dict | None, str | None]:
    p, err = safe_rel(root, rr, rel)
    if err or not p or not p.is_file():
        return None, err or "missing"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, str(exc)
    return (data, None) if isinstance(data, dict) else (None, "expected JSON object")


def verify_manifest(root: Path, rr: Path) -> tuple[int, list[str]]:
    manifest, err = load_json(root, rr, MANIFEST_REL)
    if err or manifest is None or not isinstance(manifest.get("files"), list):
        return 0, [f"manifest invalid: {err or 'files must be a list'}"]
    issues, disk = [], set()
    for dp, dirs, files in os.walk(root, followlinks=False):
        cur = Path(dp)
        issues += [
            f"symlink dir: {(cur / d).relative_to(root).as_posix()}"
            for d in sorted(dirs)
            if (cur / d).is_symlink()
        ]
        for n in sorted(files):
            p = cur / n
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                issues.append(f"symlink file: {rel}")
            elif rel != MANIFEST_REL and p.is_file():
                disk.add(rel)
    entries, seen, total, agg = manifest["files"], set(), 0, []
    for e in entries:
        if not isinstance(e, dict):
            issues.append("non-object manifest entry")
            continue
        rel, eb, es = e.get("path"), e.get("bytes"), e.get("sha256")
        if rel == MANIFEST_REL or not isinstance(rel, str) or rel in seen:
            issues.append(f"invalid/self/duplicate manifest path: {rel!r}")
            continue
        seen.add(rel)
        if type(eb) is not int or eb < 0 or not isinstance(es, str) or len(es) != 64:
            issues.append(f"invalid metadata for {rel}")
            continue
        fp, err = safe_rel(root, rr, rel)
        if err or not fp or not fp.is_file():
            issues.append(f"manifest file ({rel}): {err or 'missing'}")
            continue
        gs, gb = sha256_size(fp)
        total += eb
        agg.append(f"{es}  {rel}\n")
        if gb != eb or gs != es.lower():
            issues.append(f"mismatch {rel}: bytes {gb}!={eb} sha {gs[:12]}!={es[:12]}")
    issues += [f"missing on disk: {r}" for r in sorted(seen - disk)] + [
        f"unlisted on disk: {r}" for r in sorted(disk - seen)
    ]
    if manifest.get("file_count") != len(entries):
        issues.append(f"file_count {manifest.get('file_count')} != {len(entries)}")
    if manifest.get("total_bytes") != total:
        issues.append(f"total_bytes {manifest.get('total_bytes')} != {total}")
    if (
        manifest.get("manifest_sha256")
        != hashlib.sha256("".join(agg).encode()).hexdigest()
    ):
        issues.append("manifest_sha256 mismatch")
    return len(entries), issues


def verify_trace(root: Path, rr: Path, label: str, tr: dict) -> list[str]:
    fp, err = safe_rel(root, rr, tr.get("full_trace_path"))
    if err or not fp or not fp.is_file():
        return [f"trace {label} ({tr.get('full_trace_path')!r}): {err or 'missing'}"]
    issues, lines = [], 0
    with fp.open("rb") as fh:
        for i, raw in enumerate(fh, 1):
            low = raw.lower()
            issues += [
                f"trace {label} leaks {s.decode()} at line {i}"
                for s in SECRETS
                if s in low
            ]
            if not raw.strip():
                issues.append(f"trace {label} blank line {i}")
                continue
            try:
                json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return issues + [f"trace {label} invalid JSON line {i}: {exc}"]
            lines += 1
    exp, tot = tr.get("full_trace_events"), tr.get("total_events")
    if type(exp) is not int or lines != exp:
        issues.append(f"trace {label} lines {lines} != full_trace_events {exp!r}")
    if tot is not None and tot != exp:
        issues.append(
            f"trace {label} total_events {tot!r} != full_trace_events {exp!r}"
        )
    return issues


def verify_artifact(root: Path) -> dict:
    if not root.is_dir():
        return {
            "name": root.name,
            "status": "CORRUPT",
            "files": 0,
            "traces": 0,
            "detail": "",
            "issues": [f"not a dir: {root}"],
        }
    rr = root.resolve()
    nf, issues = verify_manifest(root, rr)
    summary, err = load_json(root, rr, "summary.json")
    if err or summary is None:
        return {
            "name": root.name,
            "status": "CORRUPT",
            "files": nf,
            "traces": 0,
            "detail": "",
            "issues": issues + [f"summary.json: {err}"],
        }
    paired = None
    if (root / "paired.json").exists() or (root / "paired.json").is_symlink():
        paired, err = load_json(root, rr, "paired.json")
        if err:
            issues.append(f"paired.json: {err}")
    refs = [
        (f"bench[{i}]", t)
        for i, b in enumerate(summary.get("benchmarks") or [])
        if isinstance(
            t := ((b.get("result") or {}).get("diagnostics") or {}).get("trace"), dict
        )
        and "full_trace_path" in t
    ]
    refs += [
        (f"paired[{i}]", t)
        for i, p in enumerate((paired or {}).get("trials") or [])
        if isinstance(
            t := (
                ((p.get("profile") or {}).get("raw") or {}).get("diagnostics") or {}
            ).get("trace"),
            dict,
        )
        and "full_trace_path" in t
    ]
    for label, tr in refs:
        issues.extend(verify_trace(root, rr, label, tr))
    forge = summary.get("forge") or {}
    skip_info = summary.get("skip") if isinstance(summary.get("skip"), dict) else None
    if summary.get("status") == "skipped":
        if not skip_info:
            issues.append("skipped summary missing skip metadata")
        else:
            ev = skip_info.get("evidence") or {}
            if summary.get("measured") is not False or summary.get("measurement_status") != "unmeasured":
                issues.append("skipped summary must record measured=false and measurement_status='unmeasured'")
            for field in ("version", "target", "reason"):
                if not isinstance(skip_info.get(field), str) or not skip_info[field].strip():
                    issues.append(f"skipped summary missing skip.{field}")
            if not isinstance(ev.get("manifest_url"), str) or not ev["manifest_url"].strip():
                issues.append("skipped summary missing skip.evidence.manifest_url")
            sha = ev.get("manifest_sha256")
            if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha):
                issues.append("skipped summary invalid skip.evidence.manifest_sha256")
            if ev.get("manifest_has_target") is not False:
                issues.append("skipped summary must set skip.evidence.manifest_has_target=false")
            if ev.get("manual_review_required") is not True:
                issues.append("skipped summary must set skip.evidence.manual_review_required=true")
        if paired is not None:
            issues.append("skipped summary must not include paired.json")
        if summary.get("benchmarks"):
            issues.append("skipped summary must not include benchmark results")
        if summary.get("commands"):
            issues.append("skipped summary must not record executed commands")
        for step_name in ("build", "tests", "cache_rebuild", "stress"):
            if (summary.get(step_name) or {}).get("status") != "skipped":
                issues.append(f"skipped summary must mark {step_name}.status='skipped'")
    if issues:
        status = "CORRUPT"
    elif summary.get("status") == "skipped":
        status = "SKIPPED"
    elif summary.get("status") != "ok":
        status = (
            (
                "UPSTREAM_UNSUPPORTED"
                if "unsupported" in str(forge.get("status", ""))
                else "UPSTREAM_FAILED"
            )
            if forge.get("upstream_failure")
            else "FAILED"
        )
    else:
        status = (
            "FAILED" if paired is not None and paired.get("status") != "ok" else "OK"
        )
    detail = f"method={summary.get('method', '-')} build={(summary.get('build') or {}).get('status', '-')}"
    if forge.get("status"):
        detail += f" forge={forge['status']}"
    if status == "SKIPPED" and skip_info:
        detail += (
            f" version={skip_info.get('version', '-')}"
            f" target={skip_info.get('target', '-')}"
            f" measured={summary.get('measurement_status', '-')}"
        )
    if paired is not None:
        detail += f" paired={paired.get('status', '-')}"
    return {
        "name": root.name,
        "status": status,
        "files": nf,
        "traces": len(refs),
        "detail": detail,
        "issues": issues,
    }


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: python3 script/verify.py /path/to/lab-* [...]", file=sys.stderr)
        return 2
    corrupt = 0
    for arg in argv:
        r = verify_artifact(Path(arg))
        print(
            f"{r['name']}: {r['status']} | {r['detail']} | files={r['files']} traces={r['traces']} issues={len(r['issues'])}"
        )
        for issue in r["issues"]:
            print(f"  - {issue}")
        corrupt += r["status"] == "CORRUPT"
    return 1 if corrupt else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
