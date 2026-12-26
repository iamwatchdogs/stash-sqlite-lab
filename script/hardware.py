"""Collect sanitized runner hardware specs into hardware.json and step summary."""

from __future__ import annotations

import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from . import common
else:
    import common

try:
    import resource
except ImportError:
    resource = None

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)?\s*(?:\([^)]*\))?\s*$", re.IGNORECASE)
_SIZE_MULT = {
    "B": 1,
    "KB": 1000,
    "KIB": 1024,
    "MB": 1000**2,
    "MIB": 1024**2,
    "GB": 1000**3,
    "GIB": 1024**3,
    "TB": 1000**4,
    "TIB": 1024**4,
}


def f(value=None, reason: str | None = None) -> dict:
    """Wrap a collected field as {'value': ..., 'reason': ...}."""
    if value is None or value == "":
        return {"value": None, "reason": reason or "unavailable"}
    return {"value": value, "reason": None}


def sanitize_text(val: str | None) -> str | None:
    """Collapse whitespace and redact user home paths from text values."""
    if not val:
        return None
    s = " ".join(str(val).replace("\r", " ").replace("\n", " ").split())
    try:
        home = str(Path.home())
        if home and len(home) > 2:
            s = s.replace(home, "<home>")
    except Exception:
        pass
    s = re.sub(r"/(?:Users|home)/[^/\s]+", "/<user>", s)
    s = re.sub(r"[A-Za-z]:\\Users\\[^\\\s]+", r"<drive>\\Users\\<user>", s)
    return s or None


def safe_mount(mount: str | None) -> str | None:
    """Redact user-specific mount paths while keeping drive letters and root mounts."""
    if not mount:
        return None
    m = str(mount).strip()
    if re.match(r"^[A-Za-z]:\\?$", m):
        return m[:2]
    if re.match(r"^/(?:Users|home)/", m):
        return "<user-mount>"
    return sanitize_text(m)


def _run_capture_raw(cmd: list[str], *, timeout: int = 15, text: bool = True):
    """Run a probe command and return (output_or_bytes, error_reason)."""
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=text,
            encoding="utf-8" if text else None,
            errors="replace" if text else None,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return None, f"exit {proc.returncode}"
        out = (proc.stdout or "").strip() if text else proc.stdout
        return (out, None) if out else (None, "empty output")
    except FileNotFoundError:
        return None, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return None, f"timeout after {timeout}s"
    except Exception as exc:
        return None, type(exc).__name__


def run_capture(cmd: list[str], timeout: int = 15) -> tuple[str | None, str | None]:
    """Run a command and capture stripped UTF-8 stdout."""
    return _run_capture_raw(cmd, timeout=timeout, text=True)


def run_capture_bytes(cmd: list[str], timeout: int = 15) -> tuple[bytes | None, str | None]:
    """Run a command and capture raw stdout bytes."""
    return _run_capture_raw(cmd, timeout=timeout, text=False)


def read_text_file(path: str) -> tuple[str | None, str | None]:
    """Read and strip a UTF-8 text file, returning (contents, error_reason)."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip(), None
    except FileNotFoundError:
        return None, "not present"
    except PermissionError:
        return None, "permission denied"
    except OSError as exc:
        return None, exc.strerror or "read error"


def to_int(val) -> int | None:
    """Convert non-bool values to int, returning None on failure."""
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def to_float(val) -> float | None:
    """Convert non-bool values to float, returning None on failure."""
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return None


def parse_size_bytes(raw: str | None) -> int | None:
    """Parse a human-readable size string (e.g. '32 KiB', '16 MB') into bytes."""
    if not raw:
        return None
    m = _SIZE_RE.match(raw)
    if not m:
        return None
    mult = _SIZE_MULT.get((m.group(2) or "B").upper())
    return int(float(m.group(1)) * mult) if mult else None


def disk_usage_fields(path: Path) -> tuple[dict, str | None]:
    """Return total and free bytes for the filesystem containing path."""
    try:
        du = shutil.disk_usage(str(path))
        return {"total_bytes": du.total, "free_bytes": du.free}, None
    except OSError as exc:
        return {"total_bytes": None, "free_bytes": None}, exc.strerror or "statvfs error"


def _sysctl_get(key: str) -> tuple[str | None, str | None]:
    return run_capture(["sysctl", "-n", key], timeout=10)


def _detect_unix_cc(candidates: tuple[str, ...]) -> tuple[str | None, str | None, str | None]:
    """Locate the first available Unix C compiler and extract its kind and first line."""
    for name in candidates:
        exe = shutil.which(name)
        if not exe:
            continue
        raw, err = run_capture([exe, "--version"], timeout=10)
        if not raw:
            return None, None, err
        ver = sanitize_text(raw.splitlines()[0])
        low = (ver or "").lower()
        kind = "clang" if "clang" in low else ("gcc" if "gcc" in low else None)
        return kind, ver, err
    return None, None, f"{'/'.join(candidates)} not found"


def _format_cpu_list(cpus: list[int]) -> str:
    """Collapse sorted CPU indices into compact range syntax (e.g. '0-3,6')."""
    if not cpus:
        return ""
    ranges: list[str] = []
    start = prev = cpus[0]
    for cpu in cpus[1:]:
        if cpu == prev + 1:
            prev = cpu
        else:
            ranges.append(f"{start}-{prev}" if start != prev else f"{start}")
            start = prev = cpu
    ranges.append(f"{start}-{prev}" if start != prev else f"{start}")
    return ",".join(ranges)


def _diskutil_plist(spec: str) -> dict | None:
    raw, _ = run_capture_bytes(["diskutil", "info", "-plist", spec], timeout=15)
    if not raw:
        return None
    try:
        data = plistlib.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _collect_macos_storage(targets: dict[str, Path]) -> dict[str, dict]:
    """Collect macOS storage metadata via df and diskutil without UUID/serial fields."""
    disk_cache: dict[int, dict] = {}
    storage: dict[str, dict] = {}

    for key, target in targets.items():
        usage, usage_err = disk_usage_fields(target)
        try:
            dev_id = target.stat().st_dev
        except OSError:
            dev_id = -1
        if dev_id in disk_cache:
            storage[key] = dict(disk_cache[dev_id])
            continue

        info = None
        df_mount = df_dev = None
        df_out, df_err = run_capture(["df", "-P", str(target)], timeout=10)
        if df_out and len(df_out.splitlines()) >= 2:
            parts = df_out.splitlines()[1].split()
            if len(parts) >= 6:
                df_dev = parts[0]
                df_mount = " ".join(parts[5:])
        for cand in (df_mount, df_dev, str(target)):
            if cand:
                info = _diskutil_plist(cand)
                if info:
                    break

        backing = None
        if info:
            apfs_stores = info.get("APFSPhysicalStores")
            if isinstance(apfs_stores, list) and apfs_stores:
                store_id = apfs_stores[0].get("APFSPhysicalStore") if isinstance(apfs_stores[0], dict) else None
                if store_id:
                    backing = _diskutil_plist(str(store_id))
            if backing and not backing.get("MediaName") and backing.get("ParentWholeDisk"):
                whole = _diskutil_plist(str(backing["ParentWholeDisk"]))
                if whole:
                    backing = whole
            elif backing is None and info.get("ParentWholeDisk"):
                backing = _diskutil_plist(str(info["ParentWholeDisk"]))

        src_disk = backing or info or {}
        solid_state = src_disk.get("SolidState")
        if solid_state is None and info:
            solid_state = info.get("SolidState")
        disk_type = (
            ("SSD" if solid_state is True else ("HDD" if solid_state is False else None))
            or (src_disk.get("VirtualOrPhysical") if src_disk.get("VirtualOrPhysical") != "Unknown" else None)
        )
        total_bytes = usage["total_bytes"]
        free_bytes = usage["free_bytes"]
        if info:
            if total_bytes is None:
                total_bytes = to_int(info.get("TotalSize")) or to_int(info.get("APFSContainerSize"))
            if free_bytes is None:
                free_bytes = to_int(info.get("APFSContainerFree")) or to_int(info.get("FreeSpace"))

        mount_raw = (info.get("MountPoint") if info else None) or df_mount
        entry = {
            "mount": f(safe_mount(mount_raw), (df_err or "diskutil unavailable") if not mount_raw else "not reported"),
            "filesystem": f((info.get("FilesystemType") or info.get("FilesystemName")) if info else None, "diskutil unavailable" if not info else "not reported"),
            "volume_size_bytes": f(to_int((info.get("TotalSize") or info.get("APFSContainerSize")) if info else None), "not reported"),
            "total_bytes": f(total_bytes, usage_err or "not reported"),
            "free_bytes": f(free_bytes, usage_err or "not reported"),
            "disk_model": f(sanitize_text(src_disk.get("MediaName")), "not reported"),
            "bus_protocol": f(src_disk.get("BusProtocol") or (info or {}).get("BusProtocol"), "not reported"),
            "disk_type": f(disk_type, "not reported"),
            "virtual_or_physical": f(src_disk.get("VirtualOrPhysical"), "not reported"),
            "internal": f(src_disk.get("Internal") if isinstance(src_disk.get("Internal"), bool) else None, "not reported"),
            "block_size_bytes": f(to_int((info or {}).get("DeviceBlockSize")), "not reported"),
        }
        if dev_id >= 0:
            disk_cache[dev_id] = entry
        storage[key] = entry

    return storage


def collect_macos(targets: dict[str, Path]) -> dict:
    """Collect macOS OS, CPU, memory, compiler, and storage specs."""
    brand, brand_err = _sysctl_get("machdep.cpu.brand_string")
    vendor, vendor_err = _sysctl_get("machdep.cpu.vendor")
    if not vendor and brand and brand.lower().startswith("apple"):
        vendor, vendor_err = "Apple", None
    freq_max, freq_max_err = _sysctl_get("hw.cpufrequency_max")
    freq_cur, freq_cur_err = _sysctl_get("hw.cpufrequency")
    phys_cpu, phys_err = _sysctl_get("hw.physicalcpu")
    log_cpu, log_err = _sysctl_get("hw.logicalcpu")
    p_cores, p_err = _sysctl_get("hw.perflevel0.physicalcpu")
    e_cores, e_err = _sysctl_get("hw.perflevel1.physicalcpu")
    l1d, l1d_err = _sysctl_get("hw.l1dcachesize")
    if not l1d:
        l1d, l1d_err = _sysctl_get("hw.perflevel0.l1dcachesize")
    l1i, l1i_err = _sysctl_get("hw.l1icachesize")
    if not l1i:
        l1i, l1i_err = _sysctl_get("hw.perflevel0.l1icachesize")
    l2, l2_err = _sysctl_get("hw.l2cachesize")
    if not l2:
        l2, l2_err = _sysctl_get("hw.perflevel0.l2cachesize")
    l3, l3_err = _sysctl_get("hw.l3cachesize")
    cacheline, cl_err = _sysctl_get("hw.cachelinesize")
    mem_total, mem_total_err = _sysctl_get("hw.memsize")
    pagesize_raw, pagesize_err = _sysctl_get("hw.pagesize")
    hv_vmm, hv_err = _sysctl_get("kern.hv_vmm_present")
    os_release, os_rel_err = _sysctl_get("kern.osrelease")
    os_build_kern, _ = _sysctl_get("kern.osversion")
    arm64_opt, _ = _sysctl_get("hw.optional.arm64")
    translated, tr_err = _sysctl_get("sysctl.proc_translated")
    uname_m, uname_m_err = run_capture(["uname", "-m"], timeout=10)

    virt = None
    virt_err = hv_err
    if hv_vmm is not None:
        virt, virt_err = (hv_vmm == "1"), None
    else:
        feats, _ = _sysctl_get("machdep.cpu.features")
        if feats and "VMM" in feats.split():
            virt, virt_err = True, None

    avail_bytes = avail_err = None
    vm_out, vm_err = run_capture(["vm_stat"], timeout=10)
    if vm_out:
        ps_match = re.search(r"page size of (\d+) bytes", vm_out)
        ps = int(ps_match.group(1)) if ps_match else (to_int(pagesize_raw) or 0)
        pages = found = 0
        for label in ("Pages free", "Pages inactive", "Pages speculative"):
            m = re.search(rf"^{label}:\s+(\d+)\.", vm_out, re.MULTILINE)
            if m:
                pages += int(m.group(1))
                found += 1
        if ps > 0 and found > 0:
            avail_bytes = pages * ps
        else:
            avail_err = "vm_stat fields unavailable"
    else:
        avail_err = vm_err

    sw_name, sw_name_err = run_capture(["sw_vers", "-productName"], timeout=10)
    sw_ver, sw_ver_err = run_capture(["sw_vers", "-productVersion"], timeout=10)
    sw_build, sw_build_err = run_capture(["sw_vers", "-buildVersion"], timeout=10)
    cc_kind, cc_ver, cc_err = _detect_unix_cc(("clang", "cc"))
    sdk_ver, sdk_err = run_capture(["xcrun", "--show-sdk-version"], timeout=10)

    return {
        "os": {
            "family": f("macos"),
            "system": f(platform.system()),
            "name": f(sw_name, sw_name_err),
            "version": f(sw_ver, sw_ver_err),
            "build": f(sw_build or os_build_kern, sw_build_err),
            "kernel": f(os_release or platform.release(), os_rel_err),
            "architecture": f(uname_m or platform.machine(), uname_m_err),
            "virtualized": f(virt, virt_err),
            "emulated": f(translated == "1" if translated in ("0", "1") else None, tr_err or "not reported"),
            "hw_optional_arm64": f(arm64_opt == "1" if arm64_opt in ("0", "1") else None, "not reported"),
        },
        "cpu": {
            "model": f(sanitize_text(brand), brand_err),
            "vendor": f(sanitize_text(vendor), vendor_err),
            "architecture": f(uname_m or platform.machine(), uname_m_err),
            "advertised_clock_mhz": f(
                round(int(freq_max) / 1e6, 1) if to_int(freq_max) else None,
                "not reported on this CPU" if freq_max_err == "empty output" else (freq_max_err or "not reported on this CPU"),
            ),
            "current_clock_mhz": f(
                round(int(freq_cur) / 1e6, 1) if to_int(freq_cur) else None,
                "not reported on this CPU" if freq_cur_err == "empty output" else (freq_cur_err or "not reported on this CPU"),
            ),
            "physical_cores": f(to_int(phys_cpu), phys_err),
            "logical_cores": f(to_int(log_cpu) or os.cpu_count(), log_err),
            "performance_cores": f(to_int(p_cores), p_err),
            "efficiency_cores": f(to_int(e_cores), e_err),
            "caches": {
                "l1d_bytes": f(to_int(l1d), l1d_err),
                "l1i_bytes": f(to_int(l1i), l1i_err),
                "l2_bytes": f(to_int(l2), l2_err),
                "l3_bytes": f(to_int(l3), "not reported on this CPU" if l3_err == "empty output" else l3_err),
                "line_bytes": f(to_int(cacheline), cl_err),
            },
        },
        "memory": {
            "total_bytes": f(to_int(mem_total), mem_total_err),
            "available_bytes": f(avail_bytes, avail_err),
            "available_basis": f("vm_stat:free+inactive+speculative" if avail_bytes is not None else None, avail_err),
            "page_size_bytes": f(to_int(pagesize_raw), pagesize_err),
        },
        "tools": {
            "c_compiler_kind": f(cc_kind, cc_err),
            "c_compiler": f(cc_ver, cc_err),
            "sdk": f(f"macOS SDK {sdk_ver}" if sdk_ver else None, sdk_err),
        },
        "storage": _collect_macos_storage(targets),
        "linux_runtime": f(None, "linux only"),
    }


def _collect_linux_storage(targets: dict[str, Path]) -> dict[str, dict]:
    """Collect Linux storage metadata via df and lsblk without serial/UUID fields."""
    storage: dict[str, dict] = {}
    disk_cache: dict[int, dict] = {}

    for key, target in targets.items():
        usage, usage_err = disk_usage_fields(target)
        try:
            dev_id = target.stat().st_dev
        except OSError:
            dev_id = -1
        if dev_id in disk_cache:
            storage[key] = dict(disk_cache[dev_id])
            continue

        src_dev = fs_type = mount_pt = None
        df_out, df_err = run_capture(["df", "-PT", str(target)], timeout=10)
        if df_out and len(df_out.splitlines()) >= 2:
            parts = df_out.splitlines()[1].split()
            if len(parts) >= 7:
                src_dev, fs_type, mount_pt = parts[0], parts[1], " ".join(parts[6:])

        disk_model = bus_type = disk_type = size_bytes = None
        disk_err = "block device unavailable"
        if src_dev and src_dev.startswith("/dev/"):
            pk, _ = run_capture(["lsblk", "-ndo", "PKNAME", src_dev], timeout=5)
            disk_node = f"/dev/{pk.splitlines()[0].strip()}" if pk else src_dev
            lsblk_raw, disk_err = run_capture(
                ["lsblk", "-J", "-b", "-o", "NAME,TYPE,MODEL,TRAN,ROTA,SIZE", disk_node],
                timeout=10,
            )
            if lsblk_raw:
                try:
                    devs = json.loads(lsblk_raw).get("blockdevices", [])
                    if devs:
                        d = devs[0]
                        disk_model = sanitize_text(d.get("model"))
                        bus_type = sanitize_text(d.get("tran"))
                        rota = d.get("rota")
                        disk_type = "HDD" if rota is True else ("SSD/non-rotational" if rota is False else None)
                        size_bytes = to_int(d.get("size"))
                        disk_err = None
                except Exception as exc:
                    disk_err = f"lsblk parse error: {type(exc).__name__}"

        entry = {
            "mount": f(safe_mount(mount_pt), df_err or "not reported"),
            "filesystem": f(fs_type, df_err or "not reported"),
            "total_bytes": f(usage["total_bytes"] or size_bytes, usage_err or "not reported"),
            "free_bytes": f(usage["free_bytes"], usage_err or "not reported"),
            "disk_model": f(disk_model, disk_err),
            "bus_protocol": f(bus_type, disk_err),
            "disk_type": f(disk_type, disk_err),
        }
        if dev_id >= 0:
            disk_cache[dev_id] = entry
        storage[key] = entry

    return storage


def _collect_linux_cgroup() -> tuple[dict, str | None]:
    """Read cgroup v2 or v1 limits without exposing container IDs or paths."""
    cg_root = Path("/sys/fs/cgroup")
    if (cg_root / "cgroup.controllers").exists():
        rel = ""
        proc_cg, _ = read_text_file("/proc/self/cgroup")
        if proc_cg:
            for line in proc_cg.splitlines():
                if line.startswith("0::"):
                    rel = line[3:].strip().lstrip("/")
                    break
        cdir = (cg_root / rel) if rel and (cg_root / rel).is_dir() else cg_root
        cpu_max, _ = read_text_file(str(cdir / "cpu.max"))
        cpu_weight, _ = read_text_file(str(cdir / "cpu.weight"))
        mem_max, _ = read_text_file(str(cdir / "memory.max"))
        mem_cur, _ = read_text_file(str(cdir / "memory.current"))
        if cpu_max is None:
            cpu_max, _ = read_text_file(str(cg_root / "cpu.max"))
        if mem_max is None:
            mem_max, _ = read_text_file(str(cg_root / "memory.max"))
        return {"version": "v2", "cpu_max": cpu_max, "cpu_weight": cpu_weight, "mem_max": mem_max, "mem_cur": mem_cur}, None

    if (cg_root / "cpu").is_dir() or (cg_root / "memory").is_dir():
        q, _ = read_text_file("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        p, _ = read_text_file("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        cpu_max = f"{q} {p}" if q and p else None
        cpu_weight, _ = read_text_file("/sys/fs/cgroup/cpu/cpu.shares")
        mem_max, _ = read_text_file("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        mem_cur, _ = read_text_file("/sys/fs/cgroup/memory/memory.usage_in_bytes")
        return {"version": "v1", "cpu_max": cpu_max, "cpu_weight": cpu_weight, "mem_max": mem_max, "mem_cur": mem_cur}, None

    return {"version": None, "cpu_max": None, "cpu_weight": None, "mem_max": None, "mem_cur": None}, "cgroupfs not found"


def collect_linux(targets: dict[str, Path]) -> dict:
    """Collect Linux OS, CPU, memory, compiler, storage, and runtime specs."""
    ls_map: dict[str, str] = {}
    ls_json_raw, ls_err = run_capture(["lscpu", "-J"], timeout=10)
    if ls_json_raw:
        try:
            for item in json.loads(ls_json_raw).get("lscpu", []):
                k = str(item.get("field", "")).rstrip(":").strip()
                v = str(item.get("data", "")).strip()
                if k and v:
                    ls_map[k] = v
        except Exception as exc:
            ls_err = f"lscpu json parse error: {type(exc).__name__}"
    else:
        ls_txt, ls_txt_err = run_capture(["lscpu"], timeout=10)
        if ls_txt:
            ls_err = None
            for line in ls_txt.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    ls_map[k.strip()] = v.strip()
        else:
            ls_err = ls_txt_err or ls_err

    cpuinfo, _ = read_text_file("/proc/cpuinfo")
    ci_model = ci_vendor = ci_mhz = None
    ci_phys_pairs: set[tuple[str, str]] = set()
    if cpuinfo:
        cur_phys = cur_core = None
        for line in cpuinfo.splitlines():
            if not line.strip():
                if cur_phys is not None and cur_core is not None:
                    ci_phys_pairs.add((cur_phys, cur_core))
                cur_phys = cur_core = None
                continue
            if ":" not in line:
                continue
            k, v = [p.strip() for p in line.split(":", 1)]
            if k == "model name" and not ci_model:
                ci_model = v
            elif k == "vendor_id" and not ci_vendor:
                ci_vendor = v
            elif k == "cpu MHz" and not ci_mhz:
                ci_mhz = to_float(v)
            elif k == "physical id":
                cur_phys = v
            elif k == "core id":
                cur_core = v
        if cur_phys is not None and cur_core is not None:
            ci_phys_pairs.add((cur_phys, cur_core))

    cores_per_sock = to_int(ls_map.get("Core(s) per socket"))
    sockets = to_int(ls_map.get("Socket(s)"))
    phys_cores = (cores_per_sock * sockets) if (cores_per_sock and sockets) else (len(ci_phys_pairs) or None)
    log_cores = to_int(ls_map.get("CPU(s)")) or os.cpu_count()
    arch_val = ls_map.get("Architecture") or platform.machine()

    mem_total = mem_avail = None
    meminfo, mem_err = read_text_file("/proc/meminfo")
    if meminfo:
        for line in meminfo.splitlines():
            if line.startswith("MemTotal:"):
                kb = to_int(line.split()[1])
                mem_total = kb * 1024 if kb is not None else None
            elif line.startswith("MemAvailable:"):
                kb = to_int(line.split()[1])
                mem_avail = kb * 1024 if kb is not None else None

    os_rel: dict[str, str] = {}
    os_rel_raw, os_rel_err = read_text_file("/etc/os-release")
    if os_rel_raw:
        for line in os_rel_raw.splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os_rel[k.strip()] = v.strip().strip('"')

    virt_detect, virt_err = run_capture(["systemd-detect-virt"], timeout=5)
    virt_str = (
        ls_map.get("Hypervisor vendor")
        or ls_map.get("Virtualization type")
        or (virt_detect if virt_detect and virt_detect != "none" else None)
    )
    is_virt = True if virt_str else (False if virt_detect == "none" else None)

    cc_kind, cc_ver, cc_err = _detect_unix_cc(("cc", "gcc", "clang"))
    glibc_ver = None
    try:
        glibc_ver = os.confstr("CS_GNU_LIBC_VERSION")
    except (ValueError, AttributeError, OSError):
        ldd_out, _ = run_capture(["ldd", "--version"], timeout=5)
        if ldd_out:
            glibc_ver = sanitize_text(ldd_out.splitlines()[0])

    cg, cg_err = _collect_linux_cgroup()

    aff_count = aff_list = aff_err = None
    try:
        aff = sorted(os.sched_getaffinity(0))
        aff_count = len(aff)
        aff_list = _format_cpu_list(aff)
    except Exception as exc:
        aff_err = type(exc).__name__

    govs = sorted({
        p.read_text(encoding="utf-8", errors="replace").strip()
        for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")
        if p.is_file()
    })

    def fmt_limit(const_name: str) -> dict:
        if resource is None or not hasattr(resource, const_name):
            return f(None, "resource limit unsupported")
        soft, hard = resource.getrlimit(getattr(resource, const_name))
        inf = getattr(resource, "RLIM_INFINITY", -1)
        return f({"soft": "unlimited" if soft == inf else soft, "hard": "unlimited" if hard == inf else hard})

    load_avg = load_err = None
    try:
        la = os.getloadavg()
        load_avg = {"1m": round(la[0], 3), "5m": round(la[1], 3), "15m": round(la[2], 3)}
    except Exception as exc:
        load_err = type(exc).__name__

    page_size = None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (ValueError, AttributeError, OSError):
        pass

    return {
        "os": {
            "family": f("linux"),
            "system": f(platform.system()),
            "name": f(os_rel.get("PRETTY_NAME") or os_rel.get("NAME"), os_rel_err),
            "version": f(os_rel.get("VERSION_ID") or os_rel.get("VERSION"), os_rel_err),
            "build": f(os_rel.get("BUILD_ID") or sanitize_text(platform.version()), "not reported"),
            "kernel": f(platform.release()),
            "architecture": f(arch_val),
            "virtualized": f(is_virt, virt_err or "not reported"),
            "virtualization_detail": f(virt_str, "not reported"),
        },
        "cpu": {
            "model": f(sanitize_text(ls_map.get("Model name") or ci_model), ls_err or "not reported"),
            "vendor": f(sanitize_text(ls_map.get("Vendor ID") or ci_vendor), ls_err or "not reported"),
            "architecture": f(arch_val),
            "advertised_clock_mhz": f(to_float(ls_map.get("CPU max MHz")) or to_float(ls_map.get("CPU MHz")) or ci_mhz, "not reported"),
            "min_clock_mhz": f(to_float(ls_map.get("CPU min MHz")), "not reported"),
            "physical_cores": f(phys_cores, "not reported"),
            "logical_cores": f(log_cores, "not reported"),
            "sockets": f(sockets, "not reported"),
            "caches": {
                "l1d_bytes": f(parse_size_bytes(ls_map.get("L1d cache")), "not reported"),
                "l1i_bytes": f(parse_size_bytes(ls_map.get("L1i cache")), "not reported"),
                "l2_bytes": f(parse_size_bytes(ls_map.get("L2 cache")), "not reported"),
                "l3_bytes": f(parse_size_bytes(ls_map.get("L3 cache")), "not reported"),
                "raw": f({k: ls_map[k] for k in ("L1d cache", "L1i cache", "L2 cache", "L3 cache") if k in ls_map} or None, "not reported"),
            },
        },
        "memory": {
            "total_bytes": f(mem_total, mem_err or "not reported"),
            "available_bytes": f(mem_avail, mem_err or "not reported"),
            "page_size_bytes": f(page_size, "not reported"),
        },
        "tools": {
            "c_compiler_kind": f(cc_kind, cc_err),
            "c_compiler": f(cc_ver, cc_err),
            "sdk": f(glibc_ver, "glibc version unavailable"),
        },
        "storage": _collect_linux_storage(targets),
        "linux_runtime": {
            "cgroup_version": f(cg["version"], cg_err),
            "cgroup_cpu_max": f(cg["cpu_max"], cg_err or "not present"),
            "cgroup_cpu_weight_or_shares": f(cg["cpu_weight"], cg_err or "not present"),
            "cgroup_memory_max": f(cg["mem_max"], cg_err or "not present"),
            "cgroup_memory_current": f(cg["mem_cur"], cg_err or "not present"),
            "cpu_affinity_count": f(aff_count, aff_err),
            "cpu_affinity_list": f(aff_list, aff_err),
            "scaling_governors": f(govs or None, "cpufreq not exposed"),
            "limits": {
                "nofile": fmt_limit("RLIMIT_NOFILE"),
                "nproc": fmt_limit("RLIMIT_NPROC"),
                "as": fmt_limit("RLIMIT_AS"),
                "stack": fmt_limit("RLIMIT_STACK"),
            },
            "load_average": f(load_avg, load_err),
        },
    }


_WINDOWS_CIM_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cpu = @(Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,Architecture,MaxClockSpeed,CurrentClockSpeed,NumberOfCores,NumberOfLogicalProcessors,L2CacheSize,L3CacheSize,VirtualizationFirmwareEnabled)
$cs = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory,NumberOfProcessors,NumberOfLogicalProcessors,HypervisorPresent
$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,TotalVisibleMemorySize,FreePhysicalMemory
$ld = @(Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,FileSystem,DriveType,Size,FreeSpace)
$disks = @()
try {
  $disks = @(Get-Disk | Select-Object Number,Model,BusType,Size,IsVirtual,ProvisioningType)
} catch {}
$pd = @()
try {
  $pd = @(Get-PhysicalDisk | Select-Object DeviceId,Model,BusType,MediaType,Size)
} catch {}
$parts = @()
try {
  $parts = @(Get-Partition | Where-Object { $_.DriveLetter } | Select-Object DriveLetter,DiskNumber,PartitionNumber,Size)
} catch {}
$sdk = $null
try {
  $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -Name KitsRoot10
  if ($k.KitsRoot10) {
    $inc = Join-Path $k.KitsRoot10 'Include'
    $vers = @(Get-ChildItem -Path $inc -Directory | Where-Object { $_.Name -match '^10\.' } | Sort-Object Name -Descending | Select-Object -ExpandProperty Name)
    if ($vers.Count -gt 0) { $sdk = $vers[0] }
  }
} catch {}
[ordered]@{ cpu = $cpu; cs = $cs; os = $os; logical_disks = $ld; disks = $disks; physical_disks = $pd; partitions = $parts; sdk = $sdk } | ConvertTo-Json -Compress -Depth 4
"""


def _detect_windows_cc() -> tuple[str | None, str | None, str | None]:
    """Locate MSVC, Clang, GCC, or Visual Studio installation on Windows."""
    cc_err = None
    for cand, kind in (("cl", "msvc"), ("clang", "clang"), ("gcc", "gcc")):
        exe = shutil.which(cand)
        if not exe:
            continue
        if kind == "msvc":
            try:
                proc = subprocess.run(
                    [exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", timeout=10,
                )
                first = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()
                if first:
                    return kind, sanitize_text(first[0]), None
            except Exception as exc:
                cc_err = type(exc).__name__
        else:
            raw_cc, err = run_capture([exe, "--version"], timeout=10)
            if raw_cc:
                return kind, sanitize_text(raw_cc.splitlines()[0]), None
            cc_err = err

    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.is_file():
        v_out, v_err = run_capture([str(vswhere), "-latest", "-property", "installationVersion"], timeout=10)
        if v_out:
            return "msvc-vs", f"Visual Studio {v_out} (cl.exe not on PATH)", None
        cc_err = v_err or "compiler not on PATH"
    else:
        cc_err = cc_err or "cl/clang/gcc not on PATH"
    return None, None, cc_err


def collect_windows(targets: dict[str, Path]) -> dict:
    """Collect Windows OS, CPU, memory, compiler, and storage specs via CIM."""
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    cim: dict = {}
    if pwsh:
        raw, cim_err = run_capture([pwsh, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_CIM_SCRIPT], timeout=30)
        if raw:
            try:
                cim = json.loads(raw)
            except Exception as exc:
                cim_err = f"cim json parse error: {type(exc).__name__}"
    else:
        cim_err = "pwsh/powershell not found"

    cpus = cim.get("cpu") or []
    if isinstance(cpus, dict):
        cpus = [cpus]
    cpu0 = cpus[0] if cpus else {}
    cs = cim.get("cs") or {}
    os_info = cim.get("os") or {}

    phys_cores = sum(to_int(c.get("NumberOfCores")) or 0 for c in cpus) or None
    log_cores = sum(to_int(c.get("NumberOfLogicalProcessors")) or 0 for c in cpus) or to_int(cs.get("NumberOfLogicalProcessors")) or os.cpu_count()
    mem_total = to_int(cs.get("TotalPhysicalMemory")) or ((to_int(os_info.get("TotalVisibleMemorySize")) or 0) * 1024 or None)
    free_kb = to_int(os_info.get("FreePhysicalMemory"))
    mem_avail = (free_kb * 1024) if free_kb is not None else None

    cc_kind, cc_ver, cc_err = _detect_windows_cc()
    sdk_ver = cim.get("sdk") or os.environ.get("WindowsSdkVersion")
    if sdk_ver:
        sdk_ver = str(sdk_ver).strip().rstrip("\\")

    ld_map = {str(d.get("DeviceID", "")).upper(): d for d in (cim.get("logical_disks") or []) if isinstance(d, dict)}
    part_map = {str(p.get("DriveLetter", "")).upper() + ":": p for p in (cim.get("partitions") or []) if isinstance(p, dict) and p.get("DriveLetter")}
    disk_map = {str(d.get("Number")): d for d in (cim.get("disks") or []) if isinstance(d, dict) and d.get("Number") is not None}
    pd_map = {str(d.get("DeviceId")): d for d in (cim.get("physical_disks") or []) if isinstance(d, dict) and d.get("DeviceId") is not None}

    drive_cache: dict[str, dict] = {}
    storage: dict[str, dict] = {}
    for key, target in targets.items():
        usage, usage_err = disk_usage_fields(target)
        drv = (target.drive or "").upper()
        if drv and drv in drive_cache:
            storage[key] = dict(drive_cache[drv])
            continue
        ld = ld_map.get(drv, {})
        part = part_map.get(drv, {})
        dnum = str(part.get("DiskNumber")) if part.get("DiskNumber") is not None else None
        disk = disk_map.get(dnum, {}) if dnum is not None else {}
        pd = pd_map.get(dnum, {}) if dnum is not None else {}
        media = pd.get("MediaType") or ("Virtual" if disk.get("IsVirtual") is True else None)
        bus = disk.get("BusType") or pd.get("BusType")
        entry = {
            "mount": f(drv or None, "drive unavailable"),
            "filesystem": f(ld.get("FileSystem"), cim_err or "not reported"),
            "drive_type": f(ld.get("DriveType"), cim_err or "not reported"),
            "total_bytes": f(usage["total_bytes"] or to_int(ld.get("Size")), usage_err or cim_err or "not reported"),
            "free_bytes": f(usage["free_bytes"] or to_int(ld.get("FreeSpace")), usage_err or cim_err or "not reported"),
            "disk_model": f(sanitize_text(disk.get("Model") or pd.get("Model")), cim_err or "not reported"),
            "bus_protocol": f(str(bus) if bus is not None else None, cim_err or "not reported"),
            "disk_type": f(str(media) if media else None, cim_err or "not reported"),
            "is_virtual": f(disk.get("IsVirtual") if isinstance(disk.get("IsVirtual"), bool) else None, cim_err or "not reported"),
        }
        if drv:
            drive_cache[drv] = entry
        storage[key] = entry

    l2_kb = to_int(cpu0.get("L2CacheSize"))
    l3_kb = to_int(cpu0.get("L3CacheSize"))
    env_arch = os.environ.get("PROCESSOR_ARCHITECTURE", "")
    env_wow = os.environ.get("PROCESSOR_ARCHITEW6432", "")
    emulated = bool(env_wow and env_wow.lower() != env_arch.lower()) if env_wow else False

    return {
        "os": {
            "family": f("windows"),
            "system": f(platform.system()),
            "name": f(sanitize_text(os_info.get("Caption")), cim_err or "not reported"),
            "version": f(os_info.get("Version"), cim_err or "not reported"),
            "build": f(os_info.get("BuildNumber"), cim_err or "not reported"),
            "kernel": f(platform.version() or os_info.get("Version")),
            "architecture": f(os_info.get("OSArchitecture") or env_wow or env_arch or platform.machine()),
            "virtualized": f(cs.get("HypervisorPresent") if isinstance(cs.get("HypervisorPresent"), bool) else None, cim_err or "not reported"),
            "system_model": f(sanitize_text(f"{cs.get('Manufacturer', '')} {cs.get('Model', '')}".strip()), cim_err or "not reported"),
            "emulated": f(emulated),
        },
        "cpu": {
            "model": f(sanitize_text(cpu0.get("Name")), cim_err or "not reported"),
            "vendor": f(sanitize_text(cpu0.get("Manufacturer")), cim_err or "not reported"),
            "architecture": f(env_wow or env_arch or platform.machine()),
            "advertised_clock_mhz": f(to_int(cpu0.get("MaxClockSpeed")), cim_err or "not reported"),
            "current_clock_mhz": f(to_int(cpu0.get("CurrentClockSpeed")), cim_err or "not reported"),
            "physical_cores": f(phys_cores, cim_err or "not reported"),
            "logical_cores": f(log_cores, cim_err or "not reported"),
            "caches": {
                "l1d_bytes": f(None, "not exposed by Win32_Processor"),
                "l1i_bytes": f(None, "not exposed by Win32_Processor"),
                "l2_bytes": f(l2_kb * 1024 if l2_kb is not None else None, cim_err or "not reported"),
                "l3_bytes": f(l3_kb * 1024 if l3_kb is not None else None, cim_err or "not reported"),
            },
        },
        "memory": {
            "total_bytes": f(mem_total, cim_err or "not reported"),
            "available_bytes": f(mem_avail, cim_err or "not reported"),
        },
        "tools": {
            "c_compiler_kind": f(cc_kind, cc_err),
            "c_compiler": f(cc_ver, cc_err),
            "sdk": f(f"Windows SDK {sdk_ver}" if sdk_ver else None, "not detected"),
        },
        "storage": storage,
        "linux_runtime": f(None, "linux only"),
    }


def val(node) -> str:
    """Format a field dict or scalar for Markdown summary tables."""
    if isinstance(node, dict) and "value" in node:
        v = node["value"]
        if v is None:
            return f"n/a ({node.get('reason') or 'unavailable'})"
        return str(v).replace("|", "/")
    return "-" if node is None else str(node).replace("|", "/")


def fmt_gib(node) -> str:
    """Format a byte-count field dict or number in GiB."""
    v = node.get("value") if isinstance(node, dict) else node
    if isinstance(v, (int, float)):
        return f"{v / (1024**3):.2f} GiB"
    return val(node)


def append_summary(report: dict, *, platform_name: str = "", family: str = "", method: str = "", runner_label: str = "") -> None:
    """Append a Markdown hardware summary table to GITHUB_STEP_SUMMARY."""
    run = report["run"]
    env = report["environment"]
    os_d = report.get("os", {})
    cpu = report.get("cpu", {})
    mem = report.get("memory", {})
    tools = report.get("tools", {})
    lines = [
        f"### Runner specs — `{platform_name or family}` / `{method or '-'}`",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Run / Attempt / Commit | `{val(run['run_id'])}` / `{val(run['run_attempt'])}` / `{val(run['commit'])[:12]}` |",
        f"| Job / Runner label | `{val(run['job'])}` / `{runner_label or '-'}` |",
        f"| Hosted image | `ImageOS={val(env['ImageOS'])}`, `ImageVersion={val(env['ImageVersion'])}` |",
        f"| OS | {val(os_d.get('name'))} {val(os_d.get('version'))} (build `{val(os_d.get('build'))}`, kernel `{val(os_d.get('kernel'))}`) |",
        f"| CPU | {val(cpu.get('model'))} ({val(cpu.get('architecture'))}, phys `{val(cpu.get('physical_cores'))}`, log `{val(cpu.get('logical_cores'))}`, max MHz `{val(cpu.get('advertised_clock_mhz'))}`) |",
        f"| RAM | total {fmt_gib(mem.get('total_bytes'))}, avail {fmt_gib(mem.get('available_bytes'))} |",
        f"| Virtualized | `{val(os_d.get('virtualized'))}` |",
        f"| C compiler / SDK | `{val(tools.get('c_compiler'))}` / `{val(tools.get('sdk'))}` |",
    ]
    st = report.get("storage", {})
    if isinstance(st, dict):
        for k, info in st.items():
            lines.append(
                f"| Storage (`{k}`) | fs `{val(info.get('filesystem'))}`, mount `{val(info.get('mount'))}`, "
                f"free {fmt_gib(info.get('free_bytes'))} / {fmt_gib(info.get('total_bytes'))}, "
                f"disk `{val(info.get('disk_model'))}` ({val(info.get('disk_type'))}, {val(info.get('bus_protocol'))}) |"
            )
    lr = report.get("linux_runtime")
    if isinstance(lr, dict) and "cgroup_version" in lr:
        lines.append(
            f"| Linux runtime | cgroup `{val(lr.get('cgroup_version'))}` cpu.max=`{val(lr.get('cgroup_cpu_max'))}` "
            f"mem.max=`{val(lr.get('cgroup_memory_max'))}`, affinity=`{val(lr.get('cpu_affinity_list'))}`, "
            f"load=`{val(lr.get('load_average'))}` |"
        )
    lines.append("")
    common.append_github_summary(lines)


def _detect_family() -> str:
    family = (os.environ.get("CELL_FAMILY") or "").strip().lower()
    if family:
        return family
    sys_low = platform.system().lower()
    return "macos" if sys_low == "darwin" else ("windows" if sys_low == "windows" else "linux")


def main() -> int:
    """Collect runner hardware specs, write hardware.json, and append summary."""
    platform_name = os.environ.get("CELL_PLATFORM_NAME", "")
    runner_label = os.environ.get("CELL_RUNNER_OS", "")
    family = _detect_family()
    expected_arch = os.environ.get("CELL_EXPECTED_ARCH", "")
    method = os.environ.get("CELL_METHOD", "")
    results_dir = Path(os.environ.get("RESULTS_DIR") or Path(tempfile.gettempdir()) / "lab-results")
    runner_temp_raw = os.environ.get("RUNNER_TEMP")
    workspace_raw = os.environ.get("GITHUB_WORKSPACE")

    results_dir.mkdir(parents=True, exist_ok=True)
    targets: dict[str, Path] = {}
    if runner_temp_raw and Path(runner_temp_raw).exists():
        targets["temp"] = Path(runner_temp_raw)
    if workspace_raw and Path(workspace_raw).exists():
        targets["workspace"] = Path(workspace_raw)
    db_tmp = Path(tempfile.gettempdir())
    if db_tmp.exists():
        targets["db_tempdir"] = db_tmp
    if not targets:
        targets["cwd"] = Path.cwd()

    report = {
        "schema_version": 1,
        "timestamp_utc": common.utc_now(),
        "run": {
            "run_id": f(os.environ.get("GH_RUN_ID"), "not set"),
            "run_attempt": f(os.environ.get("GH_RUN_ATTEMPT"), "not set"),
            "commit": f(os.environ.get("GH_SHA"), "not set"),
            "job": f(os.environ.get("GH_JOB"), "not set"),
            "platform": platform_name or None,
            "runner_label": runner_label or None,
            "family": family,
            "expected_arch": expected_arch or None,
            "method": method or None,
        },
        "environment": {
            "ImageOS": f(os.environ.get("ImageOS"), "not set"),
            "ImageVersion": f(os.environ.get("ImageVersion"), "not set"),
            "RUNNER_OS": f(os.environ.get("RUNNER_OS"), "not set"),
            "RUNNER_ARCH": f(os.environ.get("RUNNER_ARCH"), "not set"),
            "RUNNER_ENVIRONMENT": f(os.environ.get("RUNNER_ENVIRONMENT"), "not set"),
            "RUSTUP_TOOLCHAIN": f(os.environ.get("RUSTUP_TOOLCHAIN"), "not set"),
            "FORGE_VERSION": f(os.environ.get("FORGE_VERSION"), "not set"),
            "PROCESSOR_ARCHITECTURE": f(os.environ.get("PROCESSOR_ARCHITECTURE"), "not set"),
            "PROCESSOR_ARCHITEW6432": f(os.environ.get("PROCESSOR_ARCHITEW6432"), "not set"),
            "python_version": f(platform.python_version()),
        },
    }

    try:
        if family == "macos":
            report.update(collect_macos(targets))
        elif family == "windows":
            report.update(collect_windows(targets))
        else:
            report.update(collect_linux(targets))
    except Exception as exc:
        report["collection_error"] = f"{type(exc).__name__}: {sanitize_text(str(exc))}"

    out_file = results_dir / "hardware.json"
    out_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    try:
        append_summary(
            report,
            platform_name=platform_name,
            family=family,
            method=method,
            runner_label=runner_label,
        )
    except Exception as exc:
        print(f"warning: failed to append GITHUB_STEP_SUMMARY: {type(exc).__name__}: {exc}")
    print(f"Wrote hardware specs to {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
