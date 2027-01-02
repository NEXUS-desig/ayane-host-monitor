#!/usr/bin/env python3
"""Host resource monitor for the IDC server (stdlib only)."""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import pty
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
try:
    import ops
except Exception as _ops_err:  # noqa: BLE001
    ops = None
    print("ops module unavailable:", repr(_ops_err), flush=True)
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
INDEX_PATH = os.path.join(BASE_DIR, "index.html")
STATIC_DIR = os.path.join(BASE_DIR, "static")
STATIC_FILES = {
    "/static/xterm.js": ("xterm.js", "application/javascript; charset=utf-8"),
    "/static/xterm.css": ("xterm.css", "text/css; charset=utf-8"),
    "/static/addon-fit.js": ("addon-fit.js", "application/javascript; charset=utf-8"),
    "/static/ops.js": ("ops.js", "application/javascript; charset=utf-8"),
    "/static/ayane-ui.css": ("ayane-ui.css", "text/css; charset=utf-8"),
    "/static/ayane-theme.css": ("ayane-theme.css", "text/css; charset=utf-8"),
    "/static/ayane-i18n.js": ("ayane-i18n.js", "application/javascript; charset=utf-8"),
    "/static/ayane-i18n-data.js": ("ayane-i18n-data.js", "application/javascript; charset=utf-8"),
}
TERM_TOKENS = {}
TERM_LOCK = threading.Lock()
TERM_TOKEN_TTL = 30
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

DEFAULT_CONFIG = {
    "host": "0.0.0.0",
    "port": 8099,
    "username": "admin",
    "password": "change-me",
    "interval": 2,
    "history_size": 300,
    # 额外展示的数据盘挂载点（"/" 始终会展示）
    "disk_mounts": [],
    # 总览「服务」面板里监控的 systemd 单元
    "watch_units": ["docker", "ssh", "nginx", "cron"],
    # 需要以某个系统用户身份查询的用户级 systemd 单元：{"用户名": ["单元名", ...]}
    "user_units": {},
}

try:
    CFG = dict(DEFAULT_CONFIG)
    if os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as _f:
            CFG.update(json.load(_f))
except Exception:  # noqa: BLE001
    CFG = dict(DEFAULT_CONFIG)

LOCK = threading.Lock()
HISTORY = []
LATEST = None
PREV = {}


def run_cmd(args, timeout=5, env=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
        return p.stdout or "", p.stderr or "", p.returncode
    except Exception:  # noqa: BLE001
        return "", "", 1


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def parse_cpu():
    text = read_text("/proc/stat")
    total_line = None
    per_core = []
    for line in text.splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        if parts[0] == "cpu":
            total_line = parts[1:]
        elif re.match(r"^cpu\d+$", parts[0]):
            per_core.append((parts[0], [int(x) for x in parts[1:]]))
    if not total_line:
        return None
    return {
        "total": [int(x) for x in total_line],
        "per_core": per_core,
    }


def cpu_metrics(cpu_raw, prev):
    if not cpu_raw:
        return {"usage": 0.0, "user": 0.0, "system": 0.0, "iowait": 0.0, "steal": 0.0, "per_core": []}
    cur = cpu_raw["total"]
    if prev:
        prev_total = prev.get("total")
        delta = [max(0, cur[i] - prev_total[i]) if i < len(prev_total) else 0 for i in range(len(cur))]
    else:
        delta = list(cur[:8])
    total = sum(delta[:8]) or 1
    idle = (delta[3] + (delta[4] if len(delta) > 4 else 0)) if len(delta) > 3 else 0
    usage = max(0.0, min(100.0, (total - idle) / total * 100.0))
    user = (delta[0] + (delta[1] if len(delta) > 1 else 0)) / total * 100.0
    system = ((delta[2] if len(delta) > 2 else 0) + (delta[5] if len(delta) > 5 else 0) + (delta[6] if len(delta) > 6 else 0)) / total * 100.0
    iowait = (delta[4] if len(delta) > 4 else 0) / total * 100.0
    steal = (delta[7] if len(delta) > 7 else 0) / total * 100.0
    cores = []
    prev_cores = prev.get("per_core") if prev else None
    prev_map = {}
    if prev_cores:
        for idx, (_, vals) in enumerate(prev_cores):
            prev_map[idx] = vals
    for idx, (name, vals) in enumerate(cpu_raw["per_core"]):
        if idx in prev_map:
            pv = prev_map[idx]
            d = [max(0, vals[i] - pv[i]) if i < len(pv) else 0 for i in range(len(vals))]
        else:
            d = list(vals[:8])
        t = sum(d[:8]) or 1
        i2 = (d[3] + (d[4] if len(d) > 4 else 0)) if len(d) > 3 else 0
        cores.append(round(max(0.0, min(100.0, (t - i2) / t * 100.0)), 1))
    return {
        "usage": round(usage, 1),
        "user": round(user, 1),
        "system": round(system, 1),
        "iowait": round(iowait, 1),
        "steal": round(steal, 1),
        "per_core": cores,
    }


def parse_meminfo():
    d = {}
    for line in read_text("/proc/meminfo").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        m = re.match(r"\s*(\d+)", v)
        if m:
            d[k.strip()] = int(m.group(1)) * 1024
    total = d.get("MemTotal", 0)
    available = d.get("MemAvailable", d.get("MemFree", 0))
    used = max(0, total - available)
    swap_total = d.get("SwapTotal", 0)
    swap_free = d.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    cached = d.get("Cached", 0) + d.get("SReclaimable", 0)
    return {
        "total": total,
        "used": used,
        "available": available,
        "free": d.get("MemFree", 0),
        "buffers": d.get("Buffers", 0),
        "cached": cached,
        "swap_total": swap_total,
        "swap_used": swap_used,
        "swap_free": swap_free,
        "percent": round(used / total * 100.0, 1) if total else 0.0,
    }


def get_disks():
    wanted = {"/"} | {m for m in (CFG.get("disk_mounts") or []) if isinstance(m, str) and m.startswith("/")}
    mounts = []
    seen = set()
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mp, fstype = parts[0], parts[1], parts[2]
        if mp in seen:
            continue
        # 不展示系统引导分区（/boot、/boot/efi）以及 snap 挂载，只保留数据磁盘
        if mp == "/boot" or mp.startswith("/boot/") or mp.startswith("/snap"):
            continue
        is_real = mp in wanted or (dev.startswith("/dev/") and fstype in ("ext4", "ext3", "xfs", "btrfs", "vfat") and not mp.startswith("/snap"))
        if not is_real:
            continue
        try:
            st = os.statvfs(mp)
            total = st.f_blocks * st.f_frsize
            free = st.f_bfree * st.f_frsize
            avail = st.f_bavail * st.f_frsize
            used = total - free
            pct = round(used / total * 100.0, 1) if total else 0.0
            mounts.append({
                "mount": mp,
                "device": dev,
                "fstype": fstype,
                "total": total,
                "used": used,
                "free": avail,
                "percent": pct,
            })
            seen.add(mp)
        except OSError:
            continue
    order = {"/": 0}
    for i, m in enumerate(sorted(wanted - {"/"})):
        order[m] = i + 1
    mounts.sort(key=lambda x: (order.get(x["mount"], 99), x["mount"]))
    return mounts


def parse_diskstats():
    out = {}
    for line in read_text("/proc/diskstats").splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        name = parts[2]
        if not re.match(r"^(sd[a-z]+|vd[a-z]+|nvme\d+n\d+|xvd[a-z]+)$", name):
            continue
        try:
            out[name] = {
                "rd_bytes": int(parts[5]) * 512,
                "wr_bytes": int(parts[9]) * 512,
                "rd_ops": int(parts[3]),
                "wr_ops": int(parts[7]),
            }
        except (ValueError, IndexError):
            continue
    return out


def parse_netdev():
    out = {}
    lines = read_text("/proc/net/dev").splitlines()
    for line in lines[2:]:
        if ":" not in line:
            continue
        name, data = line.split(":", 1)
        name = name.strip()
        if name == "lo":
            continue
        nums = data.split()
        if len(nums) < 16:
            continue
        try:
            out[name] = {"rx_bytes": int(nums[0]), "tx_bytes": int(nums[8]), "rx_packets": int(nums[1]), "tx_packets": int(nums[9])}
        except ValueError:
            continue
    return out


def net_addrs():
    addrs = {}
    out, _, rc = run_cmd(["ip", "-o", "-4", "addr", "show"])
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+(?:/\d+)?)", line)
            if m:
                addrs[m.group(1)] = m.group(2)
    return addrs


PHYSICAL_IFACE_RE = re.compile(r"^(enp\d+s\d+(?:f\d+)?|eth\d+|ens\d+|eno\d+|wlan\d+|wlp\d+s\d+)$")
DOCKER_ACTIONS = {"start", "stop", "restart"}
VM_ACTIONS = {"start", "shutdown", "reboot", "destroy"}


def net_master(name):
    try:
        return os.path.basename(os.readlink("/sys/class/net/%s/master" % name))
    except OSError:
        return ""


def get_network(prev):
    cur = parse_netdev()
    prev_net = (prev or {}).get("net") or {}
    now = time.time()
    prev_t = (prev or {}).get("net_time") or now
    dt = max(0.2, now - prev_t)
    addrs = net_addrs()
    # Keep only real uplinks visible in `ip addr`: PPPoE, physical NICs not enslaved,
    # and user bridges that carry a physical slave (skip Docker/libvirt/veth/vnet).
    candidates = {}
    for name in cur:
        if re.match(r"^ppp\d+$", name):
            candidates[name] = {"kind": "pppoe", "role": "PPPoE 公网", "bridge_slave": ""}
            continue
        if PHYSICAL_IFACE_RE.match(name):
            master = net_master(name)
            if master:
                if master in cur and not (master.startswith("virbr") or master == "docker0" or re.match(r"^br-[0-9a-f]{12}$", master)):
                    info = candidates.get(master) or {"kind": "bridge", "role": "网桥（从口 %s）" % name, "bridge_slave": name}
                    candidates[master] = info
                continue
            candidates[name] = {"kind": "physical", "role": "物理网卡", "bridge_slave": ""}
    ifaces = []
    total_rx = total_tx = 0.0
    for name, info in candidates.items():
        n = cur[name]
        p = prev_net.get(name) or {}
        rx_bps = max(0.0, (n["rx_bytes"] - p.get("rx_bytes", n["rx_bytes"])) / dt) if p else 0.0
        tx_bps = max(0.0, (n["tx_bytes"] - p.get("tx_bytes", n["tx_bytes"])) / dt) if p else 0.0
        total_rx += rx_bps
        total_tx += tx_bps
        state = read_text("/sys/class/net/%s/operstate" % name).strip() or "unknown"
        mac = read_text("/sys/class/net/%s/address" % name).strip()
        speed = read_text("/sys/class/net/%s/speed" % name).strip()
        ifaces.append({
            "name": name,
            "kind": info["kind"],
            "role": info["role"],
            "bridge_slave": info["bridge_slave"],
            "state": state,
            "ip": addrs.get(name, ""),
            "mac": mac,
            "speed_mbps": speed if speed and speed.lstrip("-").isdigit() and int(speed) > 0 else "",
            "rx_bps": round(rx_bps, 2),
            "tx_bps": round(tx_bps, 2),
            "rx_bytes": n["rx_bytes"],
            "tx_bytes": n["tx_bytes"],
        })
    kind_order = {"pppoe": 0, "physical": 1, "bridge": 2}
    ifaces.sort(key=lambda x: (kind_order.get(x["kind"], 9), x["name"]))
    return {"interfaces": ifaces, "rx_bps": round(total_rx, 2), "tx_bps": round(total_tx, 2), "_raw": cur, "_time": now}


def get_disk_io(prev):
    cur = parse_diskstats()
    prev_raw = (prev or {}).get("disk_raw") or {}
    now = time.time()
    prev_t = (prev or {}).get("disk_time") or now
    dt = max(0.2, now - prev_t)
    rd_bps = wr_bps = rd_iops = wr_iops = 0.0
    devs = []
    for name, d in cur.items():
        p = prev_raw.get(name) or {}
        rb = max(0, d["rd_bytes"] - p.get("rd_bytes", d["rd_bytes"])) if p else 0
        wb = max(0, d["wr_bytes"] - p.get("wr_bytes", d["wr_bytes"])) if p else 0
        ro = max(0, d["rd_ops"] - p.get("rd_ops", d["rd_ops"])) if p else 0
        wo = max(0, d["wr_ops"] - p.get("wr_ops", d["wr_ops"])) if p else 0
        rd_bps += rb / dt
        wr_bps += wb / dt
        rd_iops += ro / dt
        wr_iops += wo / dt
        devs.append({"name": name, "read_bps": round(rb / dt, 2), "write_bps": round(wb / dt, 2), "read_iops": round(ro / dt, 1), "write_iops": round(wo / dt, 1)})
    devs.sort(key=lambda x: x["name"])
    return {"read_bps": round(rd_bps, 2), "write_bps": round(wr_bps, 2), "read_iops": round(rd_iops, 1), "write_iops": round(wr_iops, 1), "devices": devs, "_raw": cur, "_time": now}


def get_host_info():
    os_release = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            os_release[k] = v.strip().strip('"')
    cpuinfo = read_text("/proc/cpuinfo")
    model = ""
    m = re.search(r"model name\s*:\s*(.+)", cpuinfo)
    if m:
        model = m.group(1).strip()
    uptime = 0.0
    try:
        uptime = float(read_text("/proc/uptime").split()[0])
    except (ValueError, IndexError):
        pass
    boot_time = time.time() - uptime
    # CPU 频率随负载动态调频（schedutil）：取全部核心当前频率的平均值，并带上最高/最低范围
    cur_khz = []
    for _ci in range(os.cpu_count() or 1):
        _ft = read_text("/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq" % _ci).strip()
        if _ft.isdigit():
            cur_khz.append(int(_ft))
    freq = ""
    freq_max = ""
    freq_range = ""
    max_khz = read_text("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq").strip()
    min_khz = read_text("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq").strip()
    if cur_khz:
        cur_mhz = [v / 1000.0 for v in cur_khz]
        freq = "%d MHz" % round(sum(cur_mhz) / len(cur_mhz))
        if max_khz.isdigit():
            freq_max = "%d MHz" % round(int(max_khz) / 1000.0)
        if min_khz.isdigit() and max_khz.isdigit():
            freq_range = "%d–%d MHz" % (round(int(min_khz) / 1000.0), round(int(max_khz) / 1000.0))
    load = [0.0, 0.0, 0.0]
    load_running = load_total = 0
    load_parts = read_text("/proc/loadavg").split()
    try:
        if len(load_parts) >= 3:
            load = [round(float(load_parts[0]), 2), round(float(load_parts[1]), 2), round(float(load_parts[2]), 2)]
        if len(load_parts) >= 4 and "/" in load_parts[3]:
            run_s, total_s = load_parts[3].split("/", 1)
            load_running, load_total = int(run_s), int(total_s)
    except (ValueError, IndexError):
        load = [round(x, 2) for x in os.getloadavg()]
    return {
        "hostname": socket.gethostname(),
        "os": os_release.get("PRETTY_NAME") or os_release.get("NAME") or "Linux",
        "kernel": os.uname().release,
        "arch": os.uname().machine,
        "cpu_model": model,
        "cores": os.cpu_count() or 1,
        "cpu_freq": freq,
        "cpu_freq_max": freq_max,
        "cpu_freq_range": freq_range,
        "uptime": uptime,
        "boot_time": boot_time,
        "load": load,
        "load_running": load_running,
        "load_total": load_total,
    }


_SMART_CACHE = {"at": 0.0, "items": [], "targets": None}


def _smart_disk_temps():
    """读取 MegaRAID 控制器后面物理磁盘的温度（smartctl -d megaraid,N，结果缓存 30 秒）。"""
    now = time.time()
    if now - _SMART_CACHE["at"] < 30:
        return _SMART_CACHE["items"]
    items = []
    try:
        targets = _SMART_CACHE.get("targets")
        if not targets:
            scan, _, _ = run_cmd(["smartctl", "--scan"], timeout=8)
            targets = []
            for line in (scan or "").splitlines():
                m = re.match(r"^(\S+)\s+-d\s+(megaraid,\d+)", line.strip())
                if m:
                    targets.append((m.group(1), m.group(2)))
            if targets:
                _SMART_CACHE["targets"] = targets
        for dev, dtype in (targets or []):
            out, _, rc = run_cmd(["smartctl", "-d", dtype, "-a", dev], timeout=8)
            if rc != 0 and not out:
                continue
            m = re.search(r"Current Drive Temperature:\s*(\d+)\s*C", out)
            if not m:
                m = re.search(r"^Temperature:\s*(\d+)\s*C", out, re.M)
            if not m:
                continue
            temp = float(m.group(1))
            model = ""
            mm = re.search(r"^Product:\s+(.+)$", out, re.M) or re.search(r"^Device Model:\s+(.+)$", out, re.M)
            if mm:
                model = mm.group(1).strip()
            sn = ""
            sm = re.search(r"^Serial Number:\s+(.+)$", out, re.M) or re.search(r"^Serial number:\s+(.+)$", out, re.M)
            if sm:
                sn = sm.group(1).strip()
            num = dtype.split(",")[-1]
            label = "%s（%s）" % (num, model or dev)
            detail = "smartctl %s · %s%s" % (dev, dtype, (" · SN " + sn) if sn else "")
            items.append({"kind": "disk", "source": "smartctl", "label": label, "device": "%s:%s" % (dev, num), "temp": temp, "detail": detail})
    except Exception:  # noqa: BLE001
        pass
    _SMART_CACHE["at"] = now
    _SMART_CACHE["items"] = items
    return items


def get_temps():
    temps = []
    seen = set()

    def add(kind, source, label, device, value, detail=""):
        if value is None or not (-40 < value < 150):
            return
        key = (device, source, label, round(value, 1))
        if key in seen:
            return
        seen.add(key)
        item = {
            "kind": kind,
            "source": source,
            "label": label,
            "device": device,
            "temp": round(value, 1),
        }
        if detail:
            item["detail"] = detail
        temps.append(item)

    try:
        hwmons = sorted(os.listdir("/sys/class/hwmon"))
    except OSError:
        hwmons = []
    for hn in hwmons:
        p = os.path.join("/sys/class/hwmon", hn)
        chip = read_text(p + "/name").strip() or hn
        entries = []
        try:
            files = sorted(os.listdir(p))
        except OSError:
            continue
        for fn in files:
            if not re.match(r"^temp\d+_input$", fn):
                continue
            val = read_text(os.path.join(p, fn)).strip()
            if not val.lstrip("-").isdigit():
                continue
            t = int(val) / 1000.0
            lab = read_text(os.path.join(p, fn.replace("_input", "_label"))).strip()
            entries.append((lab, t))
        if not entries:
            continue
        if chip == "coretemp":
            pkg = [(lab, t) for lab, t in entries if lab.lower().startswith("package")]
            cores = [(lab, t) for lab, t in entries if lab.lower().startswith("core")]
            pkg_label = pkg[0][0] if pkg else chip
            for lab, t in pkg:
                add("cpu", chip, lab, hn, t, "CPU 封装传感器 · %s" % hn)
            if cores:
                mx_lab, mx_t = max(cores, key=lambda x: x[1])
                detail = "%s（%s）: %s" % (pkg_label, hn, ", ".join("%s=%s" % (l, ("%.0f" % v)) for l, v in cores))
                add("cpu_core", chip, "Core 0-%d 最高（%s）" % (len(cores) - 1, pkg_label), hn, mx_t, detail)
        else:
            low = chip.lower()
            if any(k in low for k in ("nouveau", "nvidia", "amdgpu", "radeon")):
                kind, prefix = "gpu", "GPU"
            elif any(k in low for k in ("r8169", "igb", "ixgbe", "e1000", "tg3", "r8125")):
                kind, prefix = "nic", "网卡"
            elif "nvme" in low:
                kind, prefix = "nvme", "NVMe"
            else:
                kind, prefix = "hwmon", "传感器"
            for lab, t in entries:
                add(kind, chip, lab or chip, hn, t, "hwmon · %s" % chip)

    try:
        zones = sorted(os.listdir("/sys/class/thermal"))
    except OSError:
        zones = []
    for zn in zones:
        if not zn.startswith("thermal_zone"):
            continue
        p = "/sys/class/thermal/" + zn
        ztype = read_text(p + "/type").strip() or zn
        val = read_text(p + "/temp").strip()
        if val.lstrip("-").isdigit():
            add("thermal", ztype, "ACPI 热区 · %s" % zn, zn, int(val) / 1000.0, "thermal · %s" % ztype)

    for d in _smart_disk_temps():
        add(d["kind"], d["source"], d["label"], d["device"], d["temp"], d["detail"])

    order = {"cpu": 0, "cpu_core": 1, "gpu": 2, "nic": 3, "nvme": 4, "disk": 5, "thermal": 6, "hwmon": 7}
    temps.sort(key=lambda x: (order.get(x["kind"], 9), x["device"], x["label"]))
    return temps[:24]


def get_containers():
    out, _, rc = run_cmd(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=6)
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        rows.append({
            "name": d.get("Names") or "",
            "image": d.get("Image") or "",
            "state": (d.get("State") or "").lower(),
            "status": d.get("Status") or "",
            "ports": d.get("Ports") or "",
        })
    rows.sort(key=lambda x: (0 if x["state"] == "running" else 1, x["name"]))
    return rows


def get_vms():
    out, _, rc = run_cmd(["virsh", "list", "--all"], timeout=5)
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("Id") or line.startswith("---") or "Name" in line and "State" in line:
            continue
        m = re.match(r"^(\S+)\s+(\S+)\s+(.+)$", line)
        if m:
            rows.append({"id": m.group(1), "name": m.group(2), "state": m.group(3).strip()})
    return rows


def get_services():
    names = [str(x) for x in (CFG.get("watch_units") or []) if x]
    rows = []
    for name in names:
        out, _, rc = run_cmd(["systemctl", "is-active", name], timeout=3)
        state = (out or "").strip() or "unknown"
        rows.append({"name": name, "state": state, "ok": state == "active"})
    # 用户级 systemd 单元：监控以 root 运行，要用 --machine=<user>@.host 切到该用户的 user bus
    user_units = CFG.get("user_units") or {}
    if isinstance(user_units, dict):
        for user, units in user_units.items():
            if not isinstance(units, list):
                continue
            for unit in units:
                if not unit:
                    continue
                out, _, rc = run_cmd(["systemctl", "--machine=%s@.host" % user, "--user", "is-active", str(unit)], timeout=4)
                state = (out or "").strip() or "unknown"
                rows.append({"name": str(unit), "state": state, "ok": state == "active"})
    return rows


def get_top_processes():
    out, _, rc = run_cmd(["ps", "-eo", "pid,user,comm,%cpu,%mem,rss", "--sort=-%cpu"], timeout=5)
    if rc != 0:
        return []
    cores = os.cpu_count() or 1
    rows = []
    for line in out.splitlines()[1:]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        if parts[2] == "ps":
            continue  # skip the sampling ps process itself (tiny elapsed time inflates its %CPU)
        try:
            rss_kb = int(parts[5].strip())
        except ValueError:
            rss_kb = 0
        cpu_core = round(float(parts[3]), 1)
        rows.append({
            "pid": parts[0],
            "user": parts[1],
            "name": parts[2],
            "cpu": cpu_core,
            # 占整机 CPU 的百分比（0-100），ps 的 %cpu 是 100=1 个逻辑核心，多核进程会超过 100
            "cpu_total": round(cpu_core / cores, 1),
            "mem": round(float(parts[4]), 1),
            "rss": rss_kb * 1024,
        })
        if len(rows) >= 8:
            break
    return rows


def collect_snapshot():
    # 采集过程（多个子进程调用，约 0.2s）不持有 LOCK，避免 /api/stats 请求被阻塞
    global LATEST
    prev = dict(PREV)
    cpu_raw = parse_cpu()
    cpu = cpu_metrics(cpu_raw, prev.get("cpu_raw"))
    mem = parse_meminfo()
    host = get_host_info()
    disks = get_disks()
    dio = get_disk_io(prev)
    net = get_network(prev)
    temps = get_temps()
    containers = get_containers()
    vms = get_vms()
    services = get_services()
    procs = get_top_processes()
    now = time.time()
    snap = {
        "time": now,
        "host": host,
        "cpu": cpu,
        "memory": mem,
        "disks": disks,
        "diskio": {k: v for k, v in dio.items() if not k.startswith("_")},
        "network": {k: v for k, v in net.items() if not k.startswith("_")},
        "temps": temps,
        "containers": containers,
        "vms": vms,
        "services": services,
        "processes": procs,
    }
    PREV["cpu_raw"] = cpu_raw
    PREV["disk_raw"] = dio["_raw"]
    PREV["disk_time"] = dio["_time"]
    PREV["net"] = net["_raw"]
    PREV["net_time"] = net["_time"]
    compact = {
        "time": round(now, 2),
        "cpu": cpu["usage"],
        "mem": mem["percent"],
        "load1": host["load"][0] if host["load"] else 0,
        "net_rx": net["rx_bps"],
        "net_tx": net["tx_bps"],
        "disk_r": dio["read_bps"],
        "disk_w": dio["write_bps"],
    }
    with LOCK:
        HISTORY.append(compact)
        maxsize = int(CFG.get("history_size") or 300)
        if len(HISTORY) > maxsize:
            del HISTORY[:-maxsize]
        LATEST = snap
        hist = list(HISTORY)
    return snap, hist


def sampler_loop():
    interval = max(1.0, float(CFG.get("interval") or 2))
    next_t = time.monotonic()
    while True:
        try:
            collect_snapshot()
        except Exception as e:  # noqa: BLE001
            print("sample error:", repr(e), flush=True)
        # 固定节拍采样（补偿采集耗时），保证历史数据时间间隔均匀
        next_t += interval
        delay = next_t - time.monotonic()
        if delay < 0:
            next_t = time.monotonic()
            delay = 0.05
        time.sleep(delay)


def basic_auth_ok(header):
    want_user = str(CFG.get("username") or "admin")
    want_pass = str(CFG.get("password") or "")
    if not header or not header.startswith("Basic "):
        return False
    try:
        raw = base64.b64decode(header[6:].strip()).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return False
    user, _, pw = raw.partition(":")
    return hmac.compare_digest(user, want_user) and hmac.compare_digest(pw, want_pass)


def current_user():
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:  # noqa: BLE001
        return os.environ.get("USER") or "root"


def issue_term_token():
    tok = secrets.token_urlsafe(24)
    now = time.time()
    with TERM_LOCK:
        for key in list(TERM_TOKENS):
            if TERM_TOKENS[key] < now:
                TERM_TOKENS.pop(key, None)
        TERM_TOKENS[tok] = now + TERM_TOKEN_TTL
    return tok


def consume_term_token(tok):
    if not tok:
        return False
    now = time.time()
    with TERM_LOCK:
        exp = TERM_TOKENS.pop(tok, None)
    return exp is not None and exp >= now


def ws_encode(opcode, payload=b""):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    n = len(payload)
    head = bytearray([0x80 | opcode])
    if n < 126:
        head.append(n)
    elif n < 65536:
        head.append(126)
        head.extend(struct.pack("!H", n))
    else:
        head.append(127)
        head.extend(struct.pack("!Q", n))
    return bytes(head) + payload


def ws_try_parse(buf):
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    plen = b1 & 0x7F
    pos = 2
    if plen == 126:
        if len(buf) < 4:
            return None
        plen = struct.unpack("!H", bytes(buf[2:4]))[0]
        pos = 4
    elif plen == 127:
        if len(buf) < 10:
            return None
        plen = struct.unpack("!Q", bytes(buf[2:10]))[0]
        pos = 10
    if plen > 4 * 1024 * 1024:
        raise ValueError("frame too large")
    mlen = 4 if masked else 0
    end = pos + mlen + plen
    if len(buf) < end:
        return None
    mask = bytes(buf[pos:pos + mlen])
    payload = bytes(buf[pos + mlen:end])
    if masked:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload, end


def pty_write(fd, data):
    if not data:
        return
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
            view = view[n:]
        except (BlockingIOError, InterruptedError):
            try:
                select.select([], [fd], [], 0.5)
            except (OSError, ValueError):
                return
        except OSError:
            return


def manage_action(target, name, action):
    if target == "docker":
        if action not in DOCKER_ACTIONS:
            return {"ok": False, "error": "不支持的 Docker 操作"}
        out, _, rc = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=6)
        names = [x.strip() for x in out.splitlines() if x.strip()] if rc == 0 else []
        if name not in names:
            return {"ok": False, "error": "未找到 Docker 容器：%s" % name}
        out, err, rc = run_cmd(["docker", action, name], timeout=35)
        detail = (out or err or "").strip()
        return {
            "ok": rc == 0,
            "target": target,
            "name": name,
            "action": action,
            "rc": rc,
            "message": detail.splitlines()[-1] if detail else ("Docker %s 完成" % action if rc == 0 else "Docker 操作失败"),
        }
    if target == "vm":
        if action not in VM_ACTIONS:
            return {"ok": False, "error": "不支持的虚拟机操作"}
        out, _, rc = run_cmd(["virsh", "list", "--all", "--name"], timeout=6)
        names = [x.strip() for x in out.splitlines() if x.strip()] if rc == 0 else []
        if name not in names:
            return {"ok": False, "error": "未找到虚拟机：%s" % name}
        out, err, rc = run_cmd(["virsh", action, name], timeout=35)
        detail = (out or err or "").strip()
        return {
            "ok": rc == 0,
            "target": target,
            "name": name,
            "action": action,
            "rc": rc,
            "message": detail.splitlines()[-1] if detail else ("虚拟机 %s 完成" % action if rc == 0 else "虚拟机操作失败"),
        }
    return {"ok": False, "error": "不支持的管理对象"}


class Handler(BaseHTTPRequestHandler):
    server_version = "HostMonitor/1.2"

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def send_json(self, data, status=200):
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_html(self, text, status=200):
        raw = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_static(self, filename, content_type):
        path = os.path.join(STATIC_DIR, filename)
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            return self.send_json({"ok": False, "error": "static asset missing"}, 404)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def auth(self):
        if not basic_auth_ok(self.headers.get("Authorization", "")):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Host Monitor", charset="UTF-8"')
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "21")
            self.end_headers()
            self.wfile.write("Authentication required".encode())
            return False
        return True

    def handle_terminal_ws(self):
        query = parse_qs(urlsplit(self.path).query)
        tok = (query.get("token") or [""])[0]
        if not consume_term_token(tok) and not basic_auth_ok(self.headers.get("Authorization", "")):
            return self.send_json({"ok": False, "error": "unauthorized"}, 403)
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key or "websocket" not in self.headers.get("Upgrade", "").lower():
            return self.send_json({"ok": False, "error": "websocket upgrade required"}, 400)
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        self.close_connection = True
        sock = self.connection
        try:
            sock.sendall((
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
            ).encode("ascii"))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            return

        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"
        env["LANG"] = env.get("LANG") or "C.UTF-8"
        home = os.path.expanduser("~")
        try:
            pid, fd = pty.fork()
        except OSError:
            try:
                sock.sendall(ws_encode(0x1, json.dumps({"type": "error", "message": "pty fork failed"})))
            except OSError:
                pass
            return
        if pid == 0:
            try:
                os.chdir(home)
                shell = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
                argv0 = "-bash" if shell.endswith("bash") else "-sh"
                os.execvpe(shell, [argv0, "-l"], env)
            except Exception:  # noqa: BLE001
                os._exit(127)
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 110, 0, 0))
        except OSError:
            pass
        try:
            os.set_blocking(fd, False)
        except OSError:
            pass
        try:
            sock.sendall(ws_encode(0x1, json.dumps({
                "type": "ready",
                "user": current_user(),
                "host": socket.gethostname(),
                "pid": pid,
            })))
        except OSError:
            pass

        inbuf = bytearray()
        frag_op = None
        frag_data = bytearray()
        exit_code = None
        try:
            while True:
                try:
                    rlist, _, _ = select.select([sock, fd], [], [], 0.5)
                except (OSError, ValueError):
                    break
                closing = False
                if sock in rlist:
                    try:
                        data = sock.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        data = None
                    except OSError:
                        break
                    if data == b"":
                        break
                    if data:
                        inbuf.extend(data)
                        while True:
                            try:
                                parsed = ws_try_parse(inbuf)
                            except ValueError:
                                try:
                                    sock.sendall(ws_encode(0x8, struct.pack("!H", 1009)))
                                except OSError:
                                    pass
                                closing = True
                                break
                            if not parsed:
                                break
                            fin, opcode, payload, used = parsed
                            del inbuf[:used]
                            if opcode == 0x8:
                                try:
                                    sock.sendall(ws_encode(0x8, payload[:2] if len(payload) >= 2 else b""))
                                except OSError:
                                    pass
                                closing = True
                                break
                            if opcode == 0x9:
                                try:
                                    sock.sendall(ws_encode(0xA, payload))
                                except OSError:
                                    closing = True
                                    break
                                continue
                            if opcode == 0xA:
                                continue
                            if opcode in (0x0, 0x1, 0x2):
                                if opcode == 0x0:
                                    if frag_op is None:
                                        continue
                                    frag_data.extend(payload)
                                else:
                                    frag_op = opcode
                                    frag_data = bytearray(payload)
                                if not fin:
                                    continue
                                full_op = frag_op
                                full = bytes(frag_data)
                                frag_op = None
                                frag_data = bytearray()
                                if len(full) > 1024 * 1024:
                                    continue
                                if full_op == 0x1:
                                    text = full.decode("utf-8", "replace")
                                    control = None
                                    if text.lstrip().startswith("{"):
                                        try:
                                            control = json.loads(text)
                                        except ValueError:
                                            control = None
                                    if isinstance(control, dict):
                                        ctype = control.get("type")
                                        if ctype == "resize":
                                            try:
                                                cols = max(20, min(400, int(control.get("cols") or 110)))
                                                rows = max(5, min(160, int(control.get("rows") or 30)))
                                                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                                            except (OSError, ValueError, TypeError):
                                                pass
                                        elif ctype == "ping":
                                            try:
                                                sock.sendall(ws_encode(0x1, '{"type":"pong"}'))
                                            except OSError:
                                                closing = True
                                                break
                                    else:
                                        pty_write(fd, full)
                                else:
                                    pty_write(fd, full)
                if closing:
                    break
                if fd in rlist:
                    try:
                        out = os.read(fd, 16384)
                    except (BlockingIOError, InterruptedError):
                        out = None
                    except OSError:
                        out = b""
                    if out:
                        try:
                            sock.sendall(ws_encode(0x2, out))
                        except OSError:
                            break
                    elif out == b"":
                        try:
                            wpid, status = os.waitpid(pid, os.WNOHANG)
                            if wpid == pid:
                                if os.WIFEXITED(status):
                                    exit_code = os.WEXITSTATUS(status)
                                elif os.WIFSIGNALED(status):
                                    exit_code = -os.WTERMSIG(status)
                        except OSError:
                            pass
                        try:
                            sock.sendall(ws_encode(0x1, json.dumps({"type": "exit", "code": exit_code})))
                        except OSError:
                            pass
                        break
        finally:
            try:
                os.killpg(pid, signal.SIGHUP)
            except OSError:
                try:
                    os.kill(pid, signal.SIGHUP)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
            deadline = time.time() + 0.8
            reaped = False
            while time.time() < deadline:
                try:
                    wpid, _ = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        reaped = True
                        break
                except OSError:
                    reaped = True
                    break
                time.sleep(0.05)
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.waitpid(pid, 0)
                except OSError:
                    pass
            try:
                sock.close()
            except OSError:
                pass

    def stream_file(self, info):
        size, start, end = info["size"], info["start"], info["end"]
        length = max(0, end - start + 1) if size > 0 else 0
        try:
            self.send_response(206 if info["partial"] else 200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(info["name"]))
            self.send_header("Accept-Ranges", "bytes")
            if info["partial"]:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if length <= 0:
                return
            with open(info["path"], "rb") as f:
                f.seek(start)
                left = length
                while left > 0:
                    block = f.read(min(1024 * 1024, left))
                    if not block:
                        break
                    self.wfile.write(block)
                    left -= len(block)
        except OSError:
            pass

    def do_GET(self):  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/api/health":
            return self.send_json({"ok": True, "service": "host-resource-monitor"})
        if path == "/api/terminal/ws":
            return self.handle_terminal_ws()
        if not self.auth():
            return
        if path == "/api/stats":
            with LOCK:
                snap = LATEST
                hist = list(HISTORY)
            if snap is None:
                snap, hist = collect_snapshot()
            return self.send_json({"ok": True, "data": snap, "history": hist})
        if ops is not None and path == "/api/files/download":
            q = parse_qs(urlsplit(self.path).query)
            info = ops.files_download_range((q.get("path") or [""])[0], self.headers.get("Range", ""))
            if not info.get("ok"):
                if info.get("status") == 416:
                    self.send_response(416)
                    self.send_header("Content-Range", "bytes */%d" % int(info.get("size") or 0))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self.send_json({"ok": False, "error": info.get("error", "文件不存在")}, info.get("status", 404))
            return self.stream_file(info)
        if ops is not None and path == "/api/files/download-dir":
            q = parse_qs(urlsplit(self.path).query)
            plan = ops.zip_plan((q.get("path") or [""])[0])
            if not plan.get("ok"):
                return self.send_json({"ok": False, "error": plan.get("error", "目录不存在")}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(plan["name"]))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            ops.files_zip_stream(plan["path"], self.wfile)
            try:
                self.wfile.flush()
            except OSError:
                pass
            return
        if ops is not None and path.startswith("/api/"):
            q = parse_qs(urlsplit(self.path).query)
            result = ops.handle_get(path, q)
            if result is not None:
                return self.send_json(result)
        if path in STATIC_FILES:
            filename, ctype = STATIC_FILES[path]
            return self.send_static(filename, ctype)
        if path in ("/", "/index.html"):
            html = read_text(INDEX_PATH)
            if not html:
                return self.send_html("index.html not found", 500)
            return self.send_html(html)
        return self.send_json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):  # noqa: N802
        path = urlsplit(self.path).path
        if ops is not None and path == "/api/files/upload/chunk":
            if not self.auth():
                return
            q = parse_qs(urlsplit(self.path).query)
            uid = (q.get("id") or [""])[0]
            try:
                offset = int((q.get("offset") or ["0"])[0])
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                offset, length = -1, 0
            if offset < 0 or length <= 0 or length > ops.UPLOAD_CHUNK_MAX:
                return self.send_json({"ok": False, "error": "分片大小无效"}, 400)
            result = ops.files_upload_chunk(uid, offset, self.rfile, length)
            if result.get("ok"):
                status = 200
            elif result.get("conflict") or result.get("incomplete"):
                status = 409
            else:
                status = 400
            return self.send_json(result, status)
        if path == "/api/terminal/token":
            if not self.auth():
                return
            return self.send_json({
                "ok": True,
                "token": issue_term_token(),
                "expires_in": TERM_TOKEN_TTL,
                "user": current_user(),
                "host": socket.gethostname(),
            })
        if ops is not None and path == "/api/ai/chat/stream":
            if not self.auth():
                return
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return self.send_json({"ok": False, "error": "需要 application/json 请求"}, 415)
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > 2 * 1024 * 1024:
                return self.send_json({"ok": False, "error": "请求体无效"}, 400)
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self.send_json({"ok": False, "error": "JSON 解析失败"}, 400)
            if not isinstance(payload, dict):
                return self.send_json({"ok": False, "error": "请求格式错误"}, 400)
            fn = getattr(ops, "ai_chat_stream", None)
            if fn is None:
                return self.send_json({"ok": False, "error": "not found"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            gen = fn(payload)
            try:
                for ev in gen:
                    chunk = ("data: " + json.dumps(ev, ensure_ascii=False) + "\n\n").encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                # 客户端断开（如点击「停止思考」）时立即关闭生成器，从而断开对 llama-server 的请求让它停止生成
                try:
                    gen.close()
                except Exception:  # noqa: BLE001
                    pass
            return
        if ops is not None and path.startswith("/api/") and path != "/api/manage":
            if not self.auth():
                return
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return self.send_json({"ok": False, "error": "需要 application/json 请求"}, 415)
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > 24 * 1024 * 1024:
                return self.send_json({"ok": False, "error": "请求体无效"}, 400)
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self.send_json({"ok": False, "error": "JSON 解析失败"}, 400)
            if not isinstance(payload, dict):
                return self.send_json({"ok": False, "error": "请求格式错误"}, 400)
            result = ops.handle_post(path, payload)
            if result is None:
                return self.send_json({"ok": False, "error": "not found"}, 404)
            status = 200 if result.get("ok") else (400 if result.get("error") else 500)
            return self.send_json(result, status)
        if path == "/api/manage":
            if not self.auth():
                return
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return self.send_json({"ok": False, "error": "需要 application/json 请求"}, 415)
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > 8192:
                return self.send_json({"ok": False, "error": "请求体无效"}, 400)
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self.send_json({"ok": False, "error": "JSON 解析失败"}, 400)
            if not isinstance(payload, dict):
                return self.send_json({"ok": False, "error": "请求格式错误"}, 400)
            target = str(payload.get("target") or "")
            name = str(payload.get("name") or "")
            action = str(payload.get("action") or "")
            if target not in ("docker", "vm") or not name or not action:
                return self.send_json({"ok": False, "error": "缺少 target / name / action"}, 400)
            result = manage_action(target, name, action)
            if result.get("ok"):
                return self.send_json(result, 200)
            status = 400 if result.get("error") else 500
            return self.send_json(result, status)
        return self.send_json({"ok": False, "error": "not found"}, 404)


def main():
    pw = str(CFG.get("password") or "")
    if not pw.strip() or pw == "change-me":
        print("refusing to start: please set a strong username/password in config.json "
              "(see config.example.json)", flush=True)
        raise SystemExit(1)
    interval = max(1.0, float(CFG.get("interval") or 2))
    threading.Thread(target=sampler_loop, daemon=True).start()
    if ops is not None:
        threading.Thread(target=ops.background_loop, daemon=True).start()
    time.sleep(0.3)
    host = str(CFG.get("host") or "0.0.0.0")
    port = int(CFG.get("port") or 8099)
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    print("host monitor listening on %s:%s" % (host, port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
