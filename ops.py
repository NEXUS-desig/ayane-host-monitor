"""Host monitor ops: geo block, file manager, users, ssh info, services, logs, updates, system, diagnose."""
import ast
import base64
import grp
import hashlib
import html as html_lib
import ipaddress
import json
import math
import os
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, unquote, urlsplit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.join(BASE_DIR, "state")
GEO_STATE_PATH = os.path.join(STATE_DIR, "geo.json")
GEO_LIST_PATH = os.path.join(STATE_DIR, "cn_list.json")
DIAG_STATE_PATH = os.path.join(STATE_DIR, "diagnose.json")
APNIC_URL = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
IPDENY_V4_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone"
IPDENY_V6_URL = "https://www.ipdeny.com/ipv6/ipaddresses/blocks/cn.zone"
NFT_TABLE = "ayane_geo"
GEO_LIST_MAX_AGE = 7 * 86400
MAX_READ_BYTES = 512 * 1024
MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
UPLOAD_CHUNK_MAX = 16 * 1024 * 1024
UPLOAD_PART_PREFIX = ".ayane-upload-"
UPLOAD_PART_SUFFIX = ".part"
STREAM_BLOCK = 1024 * 1024

def _load_cfg():
    """读取与 monitor.py 共用的 config.json（只用于少量部署相关配置）。"""
    try:
        with open(os.path.join(BASE_DIR, "config.json"), "r", encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


_CFG = _load_cfg()
# 额外需要保护（禁止删除/重命名）和数据盘挂载点；来自 config.json 的 disk_mounts
EXTRA_MOUNTS = [m for m in (_CFG.get("disk_mounts") or []) if isinstance(m, str) and m.startswith("/")]
CHECK_MOUNTS = ["/"] + sorted({m for m in EXTRA_MOUNTS if m.rstrip("/")})

PROTECTED_PATHS = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32",
    "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp",
    "/usr", "/var",
} | set(EXTRA_MOUNTS)
# 受保护账号：root + 面板登录用户名 + config.json 里 protected_users 指定的系统账号
PROTECTED_USERS = {"root"} | {
    u for u in [str(_CFG.get("username") or "")] + [str(x) for x in (_CFG.get("protected_users") or [])] if u
}


# ---------------------------------------------------------------- helpers

def _ensure_state_dir():
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
    except OSError:
        pass


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    _ensure_state_dir()
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass


def run(cmd, timeout=20, input_text=None, env=None):
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            input=input_text, env=env,
        )
        return (p.stdout or ""), (p.stderr or ""), p.returncode
    except subprocess.TimeoutExpired:
        return "", "命令超时", 124
    except OSError as e:
        return "", str(e), 127


def _q(query, key, default=""):
    try:
        v = query.get(key)
        if v:
            return v[0]
    except Exception:
        pass
    return default


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- 海外拦截 (nftables)

def _parse_apnic(text):
    v4, v6 = [], []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        cc, kind, start, val, status = parts[1], parts[2], parts[3], parts[4], parts[6]
        if cc != "CN" or status not in ("allocated", "assigned"):
            continue
        if kind == "ipv4":
            try:
                cnt = int(val)
            except ValueError:
                continue
            if cnt <= 0 or (cnt & (cnt - 1)) != 0:
                continue
            prefix = 32 - (cnt.bit_length() - 1)
            v4.append("%s/%d" % (start, prefix))
        elif kind == "ipv6":
            try:
                plen = int(val)
            except ValueError:
                continue
            if 0 <= plen <= 128:
                v6.append("%s/%d" % (start, plen))
    return v4, v6


def _http_get(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "host-resource-monitor/1.3"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _parse_cidr_lines(text, want_v6):
    out = []
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith("#") or "/" not in t:
            continue
        if want_v6 != (":" in t):
            continue
        _net, _sep, plen = t.partition("/")
        if not plen.isdigit():
            continue
        plen = int(plen)
        if want_v6 and 0 <= plen <= 128:
            out.append(t)
        elif (not want_v6) and 0 <= plen <= 32:
            out.append(t)
    return out


def _fetch_cn_list(force=False):
    data = _read_json(GEO_LIST_PATH, None)
    now = time.time()
    if (not force and isinstance(data, dict) and data.get("v4") and data.get("v6")
            and now - float(data.get("updated_at") or 0) < GEO_LIST_MAX_AGE):
        return data, None
    v4, v6, src = [], [], ""
    try:
        v4 = _parse_cidr_lines(_http_get(IPDENY_V4_URL, timeout=25), False)
        v6 = _parse_cidr_lines(_http_get(IPDENY_V6_URL, timeout=25), True)
        src = "ipdeny"
    except Exception:  # noqa: BLE001
        v4, v6 = [], []
    if len(v4) < 500 or len(v6) < 50:
        try:
            av4, av6 = _parse_apnic(_http_get(APNIC_URL, timeout=90))
            if len(av4) >= 500:
                v4, v6, src = av4, av6, "apnic"
        except Exception:  # noqa: BLE001
            pass
    if len(v4) < 500:
        if isinstance(data, dict) and data.get("v4"):
            data["stale"] = True
            return data, None
        return None, "下载中国 IP 列表失败（ipdeny / apnic 均不可用）"
    data = {"updated_at": now, "v4": v4, "v6": v6, "source": src}
    _write_json(GEO_LIST_PATH, data)
    return data, None


def _geo_whitelist_nets(items):
    wl4, wl6 = [], []
    for item in (items or []):
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        (wl6 if net.version == 6 else wl4).append(str(net))
    return wl4, wl6


def _nft_script(data, whitelist=None):
    v4, v6 = data["v4"], data["v6"]
    wl4, wl6 = _geo_whitelist_nets(whitelist)
    out = [
        "table inet %s" % NFT_TABLE,
        "delete table inet %s" % NFT_TABLE,
        "table inet %s {" % NFT_TABLE,
        "  set cn4 {",
        "    type ipv4_addr; flags interval; auto-merge;",
        "    elements = {",
    ]
    for i in range(0, len(v4), 200):
        out.append("      " + ", ".join(v4[i:i + 200]) + ",")
    out.append("    }")
    out.append("  }")
    out.append("  set cn6 {")
    out.append("    type ipv6_addr; flags interval; auto-merge;")
    out.append("    elements = {")
    for i in range(0, len(v6), 200):
        out.append("      " + ", ".join(v6[i:i + 200]) + ",")
    out.append("    }")
    out.append("  }")
    out.append("  chain prerouting {")
    out.append("    type filter hook prerouting priority -150; policy accept;")
    out.append("    iif \"lo\" accept")
    out.append("    ct state established,related accept")
    out.append("    ip saddr { 0.0.0.0/32, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } accept")
    out.append("    ip6 saddr { ::1/128, fe80::/10, fc00::/7, ff00::/8 } accept")
    out.append("    ip saddr @cn4 accept")
    out.append("    ip6 saddr @cn6 accept")
    if wl4:
        out.append("    ip saddr { %s } accept" % ", ".join(wl4))
    if wl6:
        out.append("    ip6 saddr { %s } accept" % ", ".join(wl6))
    out.append("    udp sport 68 udp dport 67 accept")
    out.append("    udp sport 546 udp dport 547 accept")
    out.append("    meta l4proto icmpv6 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
    out.append("    counter drop")
    out.append("  }")
    out.append("}")
    return "\n".join(out) + "\n"


def _geo_applied():
    _, _, rc = run(["nft", "list", "chain", "inet", NFT_TABLE, "prerouting"], timeout=8)
    return rc == 0


def _geo_apply(enabled, force_list=False):
    if not enabled:
        run(["nft", "delete", "table", "inet", NFT_TABLE], timeout=10)
        st = _read_json(GEO_STATE_PATH, {})
        st.update({"enabled": False, "updated_at": _now()})
        _write_json(GEO_STATE_PATH, st)
        return {"ok": True, "enabled": False, "applied": False, "message": "已关闭海外拦截"}

    data, err = _fetch_cn_list(force=force_list)
    if err or not data:
        return {"ok": False, "error": err or "无法获取中国 IP 列表"}
    old_st = _read_json(GEO_STATE_PATH, {})
    whitelist = old_st.get("whitelist") or []
    script = _nft_script(data, whitelist)
    out, errtext, rc = run(["nft", "-f", "-"], timeout=60, input_text=script)
    if rc != 0:
        return {"ok": False, "error": "应用 nftables 规则失败：%s" % (errtext or out or "unknown")[:300]}
    st = {
        "enabled": True,
        "updated_at": _now(),
        "list_updated_at": data.get("updated_at"),
        "source": data.get("source") or "",
        "v4": len(data["v4"]),
        "v6": len(data["v6"]),
        "whitelist": whitelist,
    }
    _write_json(GEO_STATE_PATH, st)
    return {"ok": True, "enabled": True, "applied": True,
            "message": "已开启海外拦截（放行中国大陆 + 内网，共 %d 条 IPv4 / %d 条 IPv6 网段）" % (len(data["v4"]), len(data["v6"]))}


def geo_status():
    st = _read_json(GEO_STATE_PATH, {})
    data = _read_json(GEO_LIST_PATH, {})
    enabled = bool(st.get("enabled"))
    applied = _geo_applied()
    blocked_packets = blocked_bytes = None
    if applied:
        out, _, _ = run(["nft", "list", "chain", "inet", NFT_TABLE, "prerouting"], timeout=8)
        m = re.search(r"counter packets (\d+) bytes (\d+) drop", out or "")
        if m:
            blocked_packets = int(m.group(1))
            blocked_bytes = int(m.group(2))
    return {
        "ok": True,
        "enabled": enabled,
        "applied": applied,
        "v4": st.get("v4") or len(data.get("v4") or []),
        "v6": st.get("v6") or len(data.get("v6") or []),
        "updated_at": st.get("updated_at") or "",
        "list_updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(data.get("updated_at") or 0))) if data.get("updated_at") else "",
        "list_age_hours": round((time.time() - float(data.get("updated_at") or 0)) / 3600.0, 1) if data.get("updated_at") else None,
        "source": data.get("source") or st.get("source") or "",
        "whitelist": st.get("whitelist") or [],
        "blocked_packets": blocked_packets,
        "blocked_bytes": blocked_bytes,
        "mode": "全部入站端口（prerouting 早于 DNAT，含 Docker 映射端口）",
        "allow": "内网 127/8、10/8、172.16/12、192.168/16、100.64/10、169.254/16、IPv6 本地链路 + 中国大陆 IPv4/IPv6 + 已建立连接 + DHCP + 自定义白名单",
    }


def geo_refresh():
    """强制重新下载中国 IP 列表；若拦截处于开启状态则用新列表重新应用规则。"""
    data, err = _fetch_cn_list(force=True)
    if err or not data:
        return {"ok": False, "error": err or "无法获取中国 IP 列表"}
    st = _read_json(GEO_STATE_PATH, {})
    if st.get("enabled"):
        r = _geo_apply(True)
        if r.get("ok"):
            r["message"] = "已更新中国 IP 列表并重新应用（%d 条 IPv4 / %d 条 IPv6 网段）" % (len(data["v4"]), len(data["v6"]))
        return r
    return {"ok": True, "message": "中国 IP 列表已更新（%d 条 IPv4 / %d 条 IPv6 网段）；拦截当前未开启，规则未应用" % (len(data["v4"]), len(data["v6"]))}


def geo_whitelist_save(text):
    """保存自定义放行 IP/CIDR 白名单（逗号/空格/换行分隔）。开启状态下立即重新应用规则。"""
    items = [x for x in re.split(r"[\s,;]+", str(text or "").strip()) if x]
    valid = []
    for x in items:
        try:
            net = ipaddress.ip_network(x, strict=False)
        except ValueError:
            return {"ok": False, "error": "无效的 IP 或 CIDR：%s" % x[:60]}
        valid.append(str(net))
    if len(valid) > 200:
        return {"ok": False, "error": "白名单最多 200 条"}
    st = _read_json(GEO_STATE_PATH, {})
    st["whitelist"] = valid
    _write_json(GEO_STATE_PATH, st)
    if st.get("enabled"):
        r = _geo_apply(True)
        if not r.get("ok"):
            return r
        r["message"] = "白名单已保存（%d 条）并重新应用规则" % len(valid)
        return r
    return {"ok": True, "message": "白名单已保存（%d 条）；拦截当前未开启" % len(valid), "whitelist": valid}


# ---------------------------------------------------------------- 文件管理

def _norm(path):
    if path is None:
        return None
    s = str(path).strip()
    if not s:
        return None
    return os.path.abspath(os.path.expanduser(s))


def _owner(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def files_list(path):
    p = _norm(path) or "/"
    if not os.path.exists(p):
        return {"ok": False, "error": "路径不存在：%s" % p}
    if not os.path.isdir(p):
        return {"ok": False, "error": "不是目录：%s" % p}
    entries = []
    try:
        with os.scandir(p) as it:
            for e in it:
                if _is_upload_part(e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if e.is_symlink():
                    typ = "link"
                elif e.is_dir(follow_symlinks=False):
                    typ = "dir"
                else:
                    typ = "file"
                entries.append({
                    "name": e.name,
                    "path": os.path.join(p, e.name),
                    "type": typ,
                    "size": st.st_size,
                    "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    "mode": oct(st.st_mode & 0o7777)[2:].zfill(4),
                    "owner": _owner(st.st_uid),
                })
    except OSError as e:
        return {"ok": False, "error": "读取目录失败：%s" % e}
    entries.sort(key=lambda x: (0 if x["type"] == "dir" else 1, x["name"].lower()))
    total = len(entries)
    parent = os.path.dirname(p) or "/"
    return {"ok": True, "path": p, "parent": parent, "entries": entries[:1000], "total": total, "truncated": total > 1000}


MAX_SEARCH_RESULTS = 200
MAX_SEARCH_SCAN = 60000
SKIP_SEARCH_ROOTS = {"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker"}


FM_INDEX_TTL = 300
FM_INDEX_MAX_ROOTS = 6
FM_INDEX_MAX_ENTRIES = 250000
_fm_idx_lock = threading.RLock()
_fm_idx = {}
_fm_idx_order = []


def _fm_index_trim_locked(keep_root):
    global _fm_idx_order
    _fm_idx_order = [r for r in _fm_idx_order if r in _fm_idx and r != keep_root] + [keep_root]
    while len(_fm_idx_order) > FM_INDEX_MAX_ROOTS:
        old = _fm_idx_order.pop(0)
        _fm_idx.pop(old, None)


def _fm_index_build(root):
    """用 os.scandir 快速抓取目录树（只记录名称/类型/路径，不逐个 stat）。"""
    t0 = time.time()
    entries = []
    truncated = False
    stack = [root]
    while stack and not truncated:
        cur = stack.pop()
        rel_base = "" if cur == root else os.path.relpath(cur, root)
        try:
            with os.scandir(cur) as it:
                for de in it:
                    name = de.name
                    if _is_upload_part(name):
                        continue
                    try:
                        if de.is_symlink():
                            typ = "link"
                        elif de.is_dir(follow_symlinks=False):
                            typ = "dir"
                        else:
                            typ = "file"
                    except OSError:
                        typ = "file"
                    full = de.path
                    rel = (rel_base + os.sep + name) if rel_base else name
                    entries.append((name, name.lower(), full, rel, typ))
                    if len(entries) >= FM_INDEX_MAX_ENTRIES:
                        truncated = True
                        break
                    if typ == "dir" and not (root == "/" and full in SKIP_SEARCH_ROOTS):
                        stack.append(full)
        except OSError:
            continue
    return {"root": root, "entries": entries, "built_at": time.time(),
            "build_ms": int((time.time() - t0) * 1000), "truncated": truncated, "refreshing": False}


def _fm_index_put(root, data):
    with _fm_idx_lock:
        _fm_idx[root] = data
        _fm_index_trim_locked(root)


def _fm_index_refresh_async(root):
    with _fm_idx_lock:
        cur = _fm_idx.get(root)
        if cur is None or cur.get("refreshing"):
            return
        cur["refreshing"] = True

    def _work():
        data = None
        try:
            data = _fm_index_build(root)
        except Exception:  # noqa: BLE001
            data = None
        with _fm_idx_lock:
            if data is not None:
                _fm_idx[root] = data
                _fm_index_trim_locked(root)
            elif root in _fm_idx:
                _fm_idx[root]["refreshing"] = False

    threading.Thread(target=_work, daemon=True).start()


def _fm_index_find(root):
    """返回 (index_data, mode, base_root)；精确缓存命中 / 祖先索引派生 / 新建索引。"""
    now = time.time()
    with _fm_idx_lock:
        cur = _fm_idx.get(root)
        if cur is not None:
            _fm_index_trim_locked(root)
            if now - cur.get("built_at", 0) <= FM_INDEX_TTL:
                return cur, "fresh", root
            _fm_index_refresh_async(root)
            return cur, "stale", root
        # 最近的祖先索引（仅当未截断且包含完整子树时可用）
        best = None
        for k, c in _fm_idx.items():
            if k == "/" or root.startswith(k.rstrip("/") + "/"):
                if c.get("truncated"):
                    continue
                if best is None or len(k) > len(best[0]):
                    best = (k, c)
        if best is not None:
            base, c = best
            if now - c.get("built_at", 0) > FM_INDEX_TTL:
                _fm_index_refresh_async(base)
            return c, "derived", base
    data = _fm_index_build(root)
    _fm_index_put(root, data)
    return data, "built", root


def _fm_index_warm(root):
    with _fm_idx_lock:
        cur = _fm_idx.get(root)
        if cur is not None and (time.time() - cur.get("built_at", 0) <= FM_INDEX_TTL or cur.get("refreshing")):
            return {"ok": True, "started": False, "indexed": True, "entries": len(cur.get("entries", [])),
                    "build_ms": cur.get("build_ms", 0), "truncated": bool(cur.get("truncated")), "refreshing": bool(cur.get("refreshing"))}

    def _work():
        data = None
        try:
            data = _fm_index_build(root)
        except Exception:  # noqa: BLE001
            data = None
        if data is not None:
            _fm_index_put(root, data)

    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True, "started": True, "indexed": False, "refreshing": True}


def _fm_index_invalidate(path):
    p = _norm(path) or "/"
    with _fm_idx_lock:
        for k in list(_fm_idx.keys()):
            if p == k or p.startswith(k.rstrip("/") + "/") or k.startswith(p.rstrip("/") + "/"):
                _fm_idx.pop(k, None)


def fm_index_status(path):
    p = _norm(path) or "/"
    with _fm_idx_lock:
        cur = _fm_idx.get(p)
    if cur is None:
        return {"ok": True, "path": p, "indexed": False, "entries": 0, "build_ms": 0, "truncated": False, "refreshing": False, "age_s": None}
    return {"ok": True, "path": p, "indexed": True, "entries": len(cur.get("entries", [])), "build_ms": cur.get("build_ms", 0),
            "truncated": bool(cur.get("truncated")), "refreshing": bool(cur.get("refreshing")),
            "age_s": int(max(0, time.time() - cur.get("built_at", 0)))}


def fm_index_refresh(path):
    p = _norm(path) or "/"
    if not os.path.isdir(p):
        return {"ok": False, "error": "目录不存在：%s" % p}
    _fm_index_invalidate(p)
    data = _fm_index_build(p)
    _fm_index_put(p, data)
    return {"ok": True, "path": p, "entries": len(data["entries"]), "build_ms": data["build_ms"],
            "truncated": bool(data["truncated"]), "message": "索引已刷新：%d 项，用时 %d ms" % (len(data["entries"]), data["build_ms"])}


def files_search(path, q, refresh=False):
    p = _norm(path) or "/"
    q = str(q or "").strip()
    if not q:
        return {"ok": False, "error": "请输入搜索关键字"}
    if not os.path.isdir(p):
        return {"ok": False, "error": "目录不存在：%s" % p}
    t0 = time.time()
    ql = q.lower()
    if str(refresh).lower() in ("1", "true", "yes"):
        _fm_index_invalidate(p)
    idx, mode, base = _fm_index_find(p)
    entries = idx.get("entries", [])
    derived = (mode == "derived")
    prefix = p.rstrip("/") + "/" if p != "/" else "/"
    results = []
    truncated = bool(idx.get("truncated")) if not derived else False
    scanned = 0
    for name, low, full, rel, typ in entries:
        if derived:
            if not (full == p or full.startswith(prefix)):
                continue
            out_rel = os.path.relpath(full, p)
        else:
            out_rel = rel
        scanned += 1
        if ql not in low:
            continue
        try:
            st = os.lstat(full)
        except OSError:
            continue
        results.append({
            "name": name,
            "path": full,
            "rel": out_rel,
            "type": typ,
            "size": st.st_size,
            "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            "mode": oct(st.st_mode & 0o7777)[2:].zfill(4),
            "owner": _owner(st.st_uid),
        })
        if len(results) >= MAX_SEARCH_RESULTS:
            truncated = True
            break
    return {"ok": True, "path": p, "q": q, "results": results, "count": len(results),
            "scanned": scanned, "truncated": truncated,
            "elapsed_ms": int((time.time() - t0) * 1000),
            "index": {"mode": mode, "base": base, "entries": len(entries), "age_s": int(max(0, time.time() - idx.get("built_at", 0))),
                      "build_ms": idx.get("build_ms", 0), "refreshing": bool(idx.get("refreshing"))}}


def files_read(path):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if not os.path.exists(p):
        return {"ok": False, "error": "文件不存在"}
    if os.path.isdir(p):
        return {"ok": False, "error": "这是目录，不能读取"}
    try:
        size = os.path.getsize(p)
        if size > MAX_READ_BYTES:
            return {"ok": False, "error": "文件过大（%d 字节，编辑器上限 %d 字节）" % (size, MAX_READ_BYTES)}
        raw = open(p, "rb").read()
    except OSError as e:
        return {"ok": False, "error": "读取失败：%s" % e}
    binary = b"\x00" in raw[:4096]
    content = "" if binary else raw.decode("utf-8", "replace")
    return {"ok": True, "path": p, "size": size, "binary": binary, "content": content,
            "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(p)))}


def files_download(path):
    p = _norm(path)
    if not p or not os.path.isfile(p):
        return None
    try:
        size = os.path.getsize(p)
        if size > MAX_DOWNLOAD_BYTES:
            return {"ok": False, "error": "文件过大（上限 50MB）"}
        raw = open(p, "rb").read()
    except OSError as e:
        return {"ok": False, "error": str(e)}
    return os.path.basename(p), raw


def files_save(path, content):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if os.path.isdir(p):
        return {"ok": False, "error": "目标是目录"}
    if not os.path.isdir(os.path.dirname(p)):
        return {"ok": False, "error": "上级目录不存在"}
    try:
        mode = None
        if os.path.exists(p):
            mode = os.stat(p).st_mode & 0o7777
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(str(content))
        if mode is not None:
            try:
                os.chmod(p, mode)
            except OSError:
                pass
    except OSError as e:
        return {"ok": False, "error": "保存失败：%s" % e}
    return {"ok": True, "path": p, "message": "已保存 %s" % p}


def files_mkdir(path):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if os.path.exists(p):
        return {"ok": False, "error": "已存在：%s" % p}
    try:
        os.makedirs(p)
    except OSError as e:
        return {"ok": False, "error": "创建失败：%s" % e}
    return {"ok": True, "path": p, "message": "已创建目录 %s" % p}


def files_newfile(path):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if os.path.exists(p):
        return {"ok": False, "error": "已存在：%s" % p}
    if not os.path.isdir(os.path.dirname(p)):
        return {"ok": False, "error": "上级目录不存在"}
    try:
        with open(p, "x", encoding="utf-8"):
            pass
    except OSError as e:
        return {"ok": False, "error": "创建失败：%s" % e}
    return {"ok": True, "path": p, "message": "已创建文件 %s" % p}


def files_delete(path):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if p in PROTECTED_PATHS:
        return {"ok": False, "error": "受保护的系统目录不可删除：%s" % p}
    if not os.path.lexists(p):
        return {"ok": False, "error": "不存在：%s" % p}
    try:
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
        elif os.path.isdir(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    except OSError as e:
        return {"ok": False, "error": "删除失败：%s" % e}
    return {"ok": True, "path": p, "message": "已删除 %s" % p}


def files_rename(path, new_path):
    p = _norm(path)
    n = _norm(new_path)
    if not p or not n:
        return {"ok": False, "error": "缺少 path / new_path"}
    if p in PROTECTED_PATHS:
        return {"ok": False, "error": "受保护的系统目录不可重命名"}
    if not os.path.lexists(p):
        return {"ok": False, "error": "不存在：%s" % p}
    if os.path.lexists(n):
        return {"ok": False, "error": "目标已存在：%s" % n}
    if not os.path.isdir(os.path.dirname(n)):
        return {"ok": False, "error": "目标上级目录不存在"}
    try:
        os.rename(p, n)
    except OSError as e:
        return {"ok": False, "error": "重命名失败：%s" % e}
    return {"ok": True, "path": n, "message": "已重命名为 %s" % n}


def files_upload(dir_path, name, content_b64):
    d = _norm(dir_path)
    if not d or not os.path.isdir(d):
        return {"ok": False, "error": "目标目录不存在"}
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return {"ok": False, "error": "文件名无效"}
    try:
        raw = base64.b64decode(content_b64 or "")
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "上传数据解析失败"}
    if len(raw) > MAX_UPLOAD_BYTES:
        return {"ok": False, "error": "文件过大（上限 16MB）"}
    target = os.path.join(d, name)
    try:
        with open(target, "wb") as f:
            f.write(raw)
    except OSError as e:
        return {"ok": False, "error": "写入失败：%s" % e}
    return {"ok": True, "path": target, "message": "已上传 %s（%d 字节）" % (name, len(raw))}


# ---------------------------------------------------------------- 分片上传（类 SFTP 传输）

def _is_upload_part(name):
    n = str(name or "")
    return n.startswith(UPLOAD_PART_PREFIX) and n.endswith(UPLOAD_PART_SUFFIX)


def _valid_file_name(name):
    n = str(name or "")
    return bool(n) and "/" not in n and "\\" not in n and "\x00" not in n and n not in (".", "..")


def _upload_part_path(d, name, total):
    key = ("%s\0%s\0%d" % (d, name, total)).encode("utf-8", "surrogateescape")
    h = hashlib.sha1(key).hexdigest()[:20]
    return os.path.join(d, UPLOAD_PART_PREFIX + h + UPLOAD_PART_SUFFIX)


def _upload_id(d, name, total):
    raw = json.dumps({"d": d, "n": name, "s": total}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _parse_upload_id(uid):
    try:
        s = str(uid or "")
        if not s or len(s) > 4096:
            return None
        obj = json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8"))
        if not isinstance(obj, dict):
            return None
        d = _norm(obj.get("d"))
        n = obj.get("n")
        total = int(obj.get("s"))
    except Exception:  # noqa: BLE001
        return None
    if not d or not os.path.isdir(d) or not _valid_file_name(n) or total < 0:
        return None
    return d, n, total


def files_upload_init(dir_path, name, size):
    d = _norm(dir_path)
    if not d or not os.path.isdir(d):
        return {"ok": False, "error": "目标目录不存在"}
    name = str(name or "")
    if not _valid_file_name(name):
        return {"ok": False, "error": "文件名无效"}
    try:
        total = int(size)
    except (TypeError, ValueError):
        return {"ok": False, "error": "文件大小无效"}
    if total < 0 or total > 1024 ** 4:
        return {"ok": False, "error": "文件大小无效"}
    uid = _upload_id(d, name, total)
    if total == 0:
        target = os.path.join(d, name)
        try:
            with open(target, "wb"):
                pass
        except OSError as e:
            return {"ok": False, "error": "创建失败：%s" % e}
        return {"ok": True, "id": uid, "offset": 0, "size": 0, "done": True, "path": target,
                "message": "已上传 %s（0 字节）" % name}
    part = _upload_part_path(d, name, total)
    offset = 0
    try:
        if os.path.isfile(part):
            offset = os.path.getsize(part)
            if offset > total:
                os.remove(part)
                offset = 0
    except OSError:
        offset = 0
    if offset >= total:
        # 上次其实已全部分片写完但未来得及改名：直接完成
        res = _finish_upload(d, name, total, part)
        if res.get("ok"):
            res["done"] = True
            res["path"] = os.path.join(d, name)
        return res
    return {"ok": True, "id": uid, "offset": offset, "size": total, "done": False}


def _finish_upload(d, name, total, part):
    target = os.path.join(d, name)
    try:
        mode = None
        if os.path.exists(target):
            mode = os.stat(target).st_mode & 0o7777
        os.replace(part, target)
        os.chmod(target, mode if mode is not None else 0o644)
    except OSError as e:
        return {"ok": False, "error": "保存失败：%s" % e}
    return {"ok": True, "path": target, "size": total, "message": "已上传 %s（%d 字节）" % (name, total)}


def _drain(stream, length):
    left = length
    while left > 0:
        try:
            block = stream.read(min(65536, left))
        except OSError:
            break
        if not block:
            break
        left -= len(block)


def files_upload_chunk(uid, offset, stream, length):
    """接收一个分片：从 stream 精确读取 length 字节，追加到 .part；写满后原子改名为目标文件。"""
    try:
        length = int(length)
        offset = int(offset)
    except (TypeError, ValueError):
        return {"ok": False, "error": "分片参数无效"}
    info = _parse_upload_id(uid)
    if not info:
        _drain(stream, length)
        return {"ok": False, "error": "上传任务无效"}
    d, name, total = info
    if length <= 0 or length > UPLOAD_CHUNK_MAX or offset < 0 or offset + length > total or offset >= total:
        _drain(stream, max(0, length))
        return {"ok": False, "error": "分片大小无效"}
    if not os.path.isdir(d):
        _drain(stream, length)
        return {"ok": False, "error": "目标目录不存在"}
    part = _upload_part_path(d, name, total)
    try:
        cur = os.path.getsize(part) if os.path.isfile(part) else 0
    except OSError:
        cur = 0
    if offset != cur:
        _drain(stream, length)
        return {"ok": False, "conflict": True, "offset": cur, "error": "偏移不匹配（服务器已有 %d 字节）" % cur}
    written = 0
    try:
        with open(part, "r+b" if cur else "wb") as f:
            f.seek(cur)
            f.truncate(cur)
            left = length
            while left > 0:
                block = stream.read(min(512 * 1024, left))
                if not block:
                    break
                f.write(block)
                written += len(block)
                left -= len(block)
    except OSError as e:
        return {"ok": False, "incomplete": True, "offset": cur + written, "error": "写入失败：%s" % e}
    if written < length:
        return {"ok": False, "incomplete": True, "offset": cur + written,
                "error": "连接中断（本片收到 %d/%d 字节），可继续重传" % (written, length)}
    new_size = cur + written
    if new_size < total:
        return {"ok": True, "done": False, "offset": new_size, "size": total}
    res = _finish_upload(d, name, total, part)
    if res.get("ok"):
        res["done"] = True
        res["offset"] = new_size
        res["size"] = total
    return res


def files_upload_cancel(uid):
    info = _parse_upload_id(uid)
    if not info:
        return {"ok": False, "error": "上传任务无效"}
    d, name, total = info
    part = _upload_part_path(d, name, total)
    try:
        if os.path.isfile(part):
            os.remove(part)
    except OSError as e:
        return {"ok": False, "error": "取消失败：%s" % e}
    return {"ok": True, "message": "已取消上传"}


# ---------------------------------------------------------------- 流式下载 + Range + 目录 zip 流

def files_download_range(path, range_header=""):
    """校验文件与 Range 头，返回流式发送所需信息。"""
    p = _norm(path)
    if not p or not os.path.isfile(p):
        return {"ok": False, "status": 404, "error": "文件不存在"}
    try:
        size = os.path.getsize(p)
    except OSError as e:
        return {"ok": False, "status": 400, "error": str(e)}
    start, end, partial = 0, size - 1, False
    rh = (range_header or "").strip()
    if rh.lower().startswith("bytes="):
        spec = rh[6:].split(",", 1)[0].strip()
        if "-" in spec:
            a, b = spec.split("-", 1)
            a, b = a.strip(), b.strip()
            try:
                if a == "":
                    n = int(b)
                    if n <= 0:
                        raise ValueError
                    start = max(0, size - n)
                    end = size - 1
                else:
                    start = int(a)
                    end = int(b) if b else size - 1
                if start < 0 or end < start:
                    raise ValueError
                if size == 0 or start >= size:
                    return {"ok": False, "status": 416, "error": "范围无效", "size": size}
                end = min(end, size - 1)
                partial = True
            except ValueError:
                return {"ok": False, "status": 416, "error": "范围无效", "size": size}
    return {"ok": True, "path": p, "name": os.path.basename(p), "size": size,
            "start": start, "end": end, "partial": partial}


class _ZipStreamOut:
    """只写不定位的输出流：让 zipfile 以数据描述符方式边压边写，不落盘。"""

    def __init__(self, wfile):
        self._w = wfile
        self._pos = 0

    def write(self, data):
        self._w.write(data)
        self._pos += len(data)
        return len(data)

    def flush(self):
        try:
            self._w.flush()
        except OSError:
            pass

    def seekable(self):
        return False

    def writable(self):
        return True

    def readable(self):
        return False

    def tell(self):
        return self._pos


def zip_plan(path):
    p = _norm(path)
    if not p:
        return {"ok": False, "error": "缺少 path"}
    if not os.path.exists(p):
        return {"ok": False, "error": "目录不存在"}
    if not os.path.isdir(p):
        return {"ok": False, "error": "不是目录：%s" % p}
    base = os.path.basename(p.rstrip("/")) or "root"
    return {"ok": True, "path": p, "name": base + ".zip"}


def _zip_entry_name(base, rel):
    rel = rel.replace(os.sep, "/")
    return base if not rel else base + "/" + rel


def files_zip_stream(dir_path, out):
    """把目录边遍历边写成 zip 流（ZIP_DEFLATED，保留目录结构、空目录与中文名）。"""
    plan = zip_plan(dir_path)
    if not plan.get("ok"):
        return plan
    p, base = plan["path"], plan["name"][:-4]
    zf = zipfile.ZipFile(_ZipStreamOut(out), "w", zipfile.ZIP_DEFLATED, allowZip64=True, compresslevel=1)
    added = 0
    skipped = 0
    try:
        for root, dirs, files in os.walk(p, followlinks=False):
            dirs.sort()
            files.sort()
            dirs[:] = [d for d in dirs if not _is_upload_part(d)
                        and not os.path.islink(os.path.join(root, d))]
            relroot = os.path.relpath(root, p)
            if relroot != ".":
                arc = _zip_entry_name(base, relroot) + "/"
                try:
                    zi = zipfile.ZipInfo(arc)
                    zi.external_attr = (0o40755 << 16) | 0x10
                    zf.writestr(zi, b"")
                except OSError:
                    skipped += 1
            for fn in files:
                if _is_upload_part(fn):
                    continue
                fp = os.path.join(root, fn)
                try:
                    st = os.lstat(fp)
                except OSError:
                    skipped += 1
                    continue
                if not stat.S_ISREG(st.st_mode):
                    skipped += 1
                    continue
                arc = _zip_entry_name(base, os.path.relpath(fp, p))
                try:
                    zf.write(fp, arc, compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
                    added += 1
                except OSError:
                    skipped += 1
    except (BrokenPipeError, ConnectionResetError):
        return {"ok": False, "aborted": True, "added": added, "skipped": skipped}
    except OSError as e:
        return {"ok": False, "error": "打包失败：%s" % e, "added": added, "skipped": skipped}
    finally:
        try:
            zf.close()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
    return {"ok": True, "added": added, "skipped": skipped}


GITHUB_MIRRORS = ("https://gh-proxy.com/", "https://ghproxy.net/")
GITHUB_HOSTS = {"github.com", "raw.githubusercontent.com", "codeload.github.com",
                "objects.githubusercontent.com", "gist.github.com", "gist.githubusercontent.com",
                "release-assets.githubusercontent.com", "github-releases.githubusercontent.com",
                "user-images.githubusercontent.com", "media.githubusercontent.com"}
MAX_FETCH_BYTES = 2 * 1024 * 1024 * 1024


def _fetch_candidates(url):
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    cands = []
    if host in GITHUB_HOSTS or host.endswith(".githubusercontent.com"):
        for m in GITHUB_MIRRORS:
            cands.append((m + url, "加速镜像 " + (urlsplit(m).hostname or m)))
    cands.append((url, "直连"))
    return cands


def _fetch_filename(url, resp, explicit):
    nm = ""
    if explicit:
        nm = str(explicit).strip()
    else:
        cd = resp.headers.get("Content-Disposition", "") or ""
        if cd:
            m = re.search(r"filename\*\s*=\s*(?:UTF-8'')?([^;]+)", cd, re.I)
            if m:
                nm = unquote(m.group(1).strip().strip('"'))
            if not nm:
                m = re.search(r'filename\s*=\s*"?([^";]+)"?', cd, re.I)
                if m:
                    nm = m.group(1).strip()
        if not nm:
            upath = urlsplit(url).path
            nm = unquote(upath.rstrip("/").rsplit("/", 1)[-1]) if upath else ""
    nm = os.path.basename(str(nm).replace("\\", "/")).strip()
    nm = re.sub(r"[\x00-\x1f]", "", nm)
    if nm in ("", ".", ".."):
        nm = "download.bin"
    return nm[:180]


def _unique_target(dirp, name):
    target = os.path.join(dirp, name)
    if not os.path.exists(target):
        return target
    stem, ext = os.path.splitext(name)
    i = 1
    while True:
        cand = os.path.join(dirp, "%s (%d)%s" % (stem, i, ext))
        if not os.path.exists(cand):
            return cand
        i += 1


def _fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%.0f %s" % (n, unit)) if unit in ("B", "KB") else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f GB" % n


_FETCH_JOB = {
    "running": False, "url": "", "dir": "", "name": "", "percent": None,
    "done_bytes": 0, "total_bytes": 0, "speed": "", "eta": "", "source": "",
    "message": "", "started_at": 0.0, "finished_at": 0.0, "ok": None,
    "files": [], "log": [],
}
_FETCH_LOCK = threading.Lock()
_FETCH_TASKS = []
_FETCH_MAX_TASKS = 50
_FETCH_SEQ = 0
_FETCH_TASKS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state", "fetch_tasks.json")


def _fj_update(**kw):
    with _FETCH_LOCK:
        _FETCH_JOB.update(kw)


def _fetch_save_tasks():
    try:
        with _FETCH_LOCK:
            data = []
            for t in _FETCH_TASKS[:_FETCH_MAX_TASKS]:
                c = dict(t)
                c["log"] = list(t.get("log") or [])[-10:]
                data.append(c)
        d = os.path.dirname(_FETCH_TASKS_FILE)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = _FETCH_TASKS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, _FETCH_TASKS_FILE)
    except Exception:  # noqa: BLE001
        pass


def _fetch_load_tasks():
    try:
        with open(_FETCH_TASKS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:  # noqa: BLE001
        return
    if not isinstance(data, list):
        return
    for t in data[:_FETCH_MAX_TASKS]:
        if not isinstance(t, dict):
            continue
        if t.get("running"):
            t["running"] = False
            t["ok"] = False
            t["message"] = "服务重启，任务中断"
            t["finished_at"] = t.get("finished_at") or time.time()
        _FETCH_TASKS.append(t)


_fetch_load_tasks()
_FETCH_PROCS = {}  # 任务 id -> 下载子进程（aria2c），用于取消任务


class _FetchCancelled(Exception):
    pass


def _fetch_job_cancelled():
    with _FETCH_LOCK:
        return bool(_FETCH_JOB.get("cancel"))


def _fetch_job_id():
    with _FETCH_LOCK:
        return _FETCH_JOB.get("id")


def _normalize_fetch_url(url):
    url = str(url or "").strip()
    if not url:
        return None, "请输入下载链接"
    low = url.lower()
    if low.startswith("thunder://"):
        raw = url[10:]
        try:
            pad = "=" * (-len(raw) % 4)
            dec = base64.b64decode(raw + pad).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return None, "thunder 链接解析失败"
        if dec.startswith("AA") and dec.endswith("ZZ") and len(dec) > 4:
            dec = dec[2:-2]
        if not re.match(r"^https?://", dec, re.I):
            return None, "thunder 链接内容无效"
        return dec, None
    if low.startswith("ed2k://"):
        info, err = _parse_ed2k(url)
        if err:
            return None, err
        return info["url"], None
    if low.startswith("magnet:?"):
        return url, None
    if not re.match(r"^(https?|ftp)://", url, re.I):
        return None, "仅支持 http / https / ftp / magnet / thunder 链接"
    return url.replace(" ", "%20"), None


_AMULE_CFG = "/var/lib/amuled"
_AMULE_INCOMING = "/var/lib/amuled/Incoming"
_AMULE_ECPASS = "/var/lib/amuled/ecpass"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _parse_ed2k(url):
    """解析 ed2k://|file|name|size|hash|/ 链接，返回规范化信息。"""
    url = str(url or "").strip()
    parts = url.split("|")
    if len(parts) < 5 or parts[0].lower() != "ed2k://" or parts[1].lower() != "file":
        return None, "仅支持 ed2k 文件链接（ed2k://|file|文件名|大小|哈希|/）"
    raw_name = parts[2].strip()
    size = parts[3].strip()
    h = parts[4].strip().lower()
    if not raw_name or not size.isdigit() or not re.match(r"^[0-9a-f]{32}$", h):
        return None, "ed2k 链接格式无效"
    name = unquote(raw_name)
    name = re.sub(r'[\x00-\x1f<>:"/\\|?*]', "_", name).strip() or "ed2k_file"
    canon = "ed2k://|file|%s|%s|%s|/" % (quote(name, safe=""), size, h)
    # 保留链接中的直连来源段（|sources,ip:port|/），便于下载
    ms = re.search(r"\|sources,([0-9A-Za-z.,:]+)\|", url)
    if ms:
        canon += "|sources,%s|/" % ms.group(1)
    return {"name": name[:180], "size": int(size), "hash": h.upper(), "url": canon}, None


def _amule_cmd(cmd, timeout=20):
    pw = open(_AMULE_ECPASS, "r", encoding="utf-8").read().strip()
    p = subprocess.run(
        ["amulecmd", "-h", "127.0.0.1", "-p", "4712", "-P", pw, "-c", cmd],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout,
    )
    return _ANSI_RE.sub("", p.stdout or "")


def _amule_downloads():
    out = _amule_cmd("show dl")
    items = []
    cur = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith(">"):
            line = line[1:].strip()
        m = re.match(r"^([0-9A-Fa-f]{32})\s+(.+)$", line)
        if m:
            cur = {"hash": m.group(1).upper(), "name": m.group(2).strip(),
                   "percent": None, "status": "", "speed": ""}
            items.append(cur)
            continue
        m2 = re.search(r"\[([0-9.]+)%\]\s*(\d+)\s*/\s*(\d+)\s*(?:\(\d+\))?\s*-\s*(.*)$", line)
        if m2 and cur is not None:
            cur["percent"] = float(m2.group(1))
            rest = m2.group(4)
            segs = [x.strip() for x in rest.split(" - ")]
            cur["status"] = segs[0] if segs else ""
            sp = re.search(r"([0-9.]+)\s*([kKM]?B/s)", rest)
            if sp:
                cur["speed"] = sp.group(1) + " " + sp.group(2)
    return items


def _ed2k_find_incoming(name, size, since):
    try:
        entries = os.listdir(_AMULE_INCOMING)
    except OSError:
        return None
    best = None
    for fn in entries:
        if fn.endswith(".part") or fn.endswith(".met") or fn.endswith(".aria2"):
            continue
        fp = os.path.join(_AMULE_INCOMING, fn)
        try:
            st = os.stat(fp)
        except OSError:
            continue
        if not os.path.isfile(fp) or st.st_size != size:
            continue
        if fn == name:
            return fp
        if st.st_mtime >= since - 10 and (best is None or st.st_mtime > best[1]):
            best = (fp, st.st_mtime)
    return best[0] if best else None


def _fetch_worker_ed2k(d, name, size, hash_, url):
    started = time.time()
    if not os.path.exists(_AMULE_ECPASS):
        _fj_update(ok=False, message="下载失败：电驴服务（aMule）未配置")
        return
    _fj_update(source="电驴 aMule", total_bytes=size, message="正在连接电驴网络…")
    try:
        st = _amule_cmd("status")
    except Exception as e:  # noqa: BLE001
        _fj_update(ok=False, message="下载失败：无法连接电驴服务（%s）" % str(e)[:120])
        return
    if not re.search(r"eD2k:\s*Connected", st):
        try:
            _amule_cmd("connect")
        except Exception:  # noqa: BLE001
            pass
    out = _amule_cmd("add " + url)
    if "successful" not in out.lower():
        detail = [x.strip() for x in out.splitlines() if x.strip()]
        _fj_update(ok=False, message="下载失败：添加到电驴失败" + ("（%s）" % detail[-1][:120] if detail else ""))
        return
    _fj_update(message="正在等待电驴来源…")
    deadline = started + 6 * 3600
    seen = False
    missing = 0
    while time.time() < deadline:
        if _fetch_job_cancelled():
            try:
                _amule_cmd("cancel " + hash_)
            except Exception:  # noqa: BLE001
                pass
            _fj_update(ok=False, cancelled=True, message="已取消")
            return
        time.sleep(2)
        try:
            items = _amule_downloads()
        except Exception:  # noqa: BLE001
            continue
        it = next((x for x in items if x["hash"] == hash_), None)
        if it:
            seen = True
            missing = 0
            pct = it.get("percent") or 0.0
            status = (it.get("status") or "").lower()
            if status.startswith("download") or status.startswith("complet") or status.startswith("hash"):
                msg = "正在下载…"
            elif status.startswith("paus"):
                msg = "已暂停…"
            else:
                msg = "正在等待电驴来源…"
            _fj_update(percent=pct, speed=it.get("speed", ""), done_bytes=int(size * pct / 100.0),
                       total_bytes=size, message=msg)
        elif seen:
            missing += 1
            if missing < 2:
                continue
            src = _ed2k_find_incoming(name, size, started)
            if src:
                try:
                    target = _unique_target(d, name)
                    _fj_update(percent=100, done_bytes=size, total_bytes=size, speed="", message="下载完成，正在移动到目标目录…")
                    shutil.move(src, target)
                except Exception as e:  # noqa: BLE001
                    _fj_update(ok=False, message="下载完成但移动到目标目录失败：%s" % str(e)[:160])
                    return
                _fj_update(ok=True, percent=100, done_bytes=size, total_bytes=size, files=[target],
                           speed="", message="已下载 %s（%s）" % (name, _fmt_bytes(size)))
            else:
                _fj_update(ok=False, message="下载失败：任务已从电驴中移除或取消")
            return
    try:
        _amule_cmd("cancel " + hash_)
    except Exception:  # noqa: BLE001
        pass
    _fj_update(ok=False, message="下载超时（6 小时未完成），已从电驴取消")


def _aria2_parse_line(line):
    m = re.search(r"\[#\w+\s+[0-9.]+[A-Za-z]*/[0-9.]+[A-Za-z]*\s*\((\d+)%\)(.*?)\]", line)
    if not m:
        return None
    rest = m.group(2)
    dl = re.search(r"DL:([0-9.]+[A-Za-z]+)", rest)
    eta = re.search(r"ETA:([0-9a-z]+)", rest)
    return int(m.group(1)), (dl.group(1) if dl else ""), (eta.group(1) if eta else "")


def _aria2_cleanup_partial(d, started):
    """取消 aria2 任务后清理本次产生的未完成文件（依据 *.aria2 控制文件）。"""
    try:
        for root, _dirs, fnames in os.walk(d):
            for fn in fnames:
                if not fn.endswith(".aria2"):
                    continue
                fp = os.path.join(root, fn)
                try:
                    if os.path.getmtime(fp) < started - 2:
                        continue
                except OSError:
                    continue
                base = fp[:-6]
                try:
                    os.remove(fp)
                except OSError:
                    pass
                try:
                    if os.path.isdir(base):
                        shutil.rmtree(base, ignore_errors=True)
                    elif os.path.isfile(base):
                        os.remove(base)
                except OSError:
                    pass
    except OSError:
        pass


def _fetch_worker_aria2(d, uris, name=None):
    started = time.time()
    cmd = [
        "aria2c", "--dir=" + d, "--seed-time=0", "--follow-torrent=mem",
        "--summary-interval=1", "--console-log-level=notice",
        "--auto-file-renaming=true", "--allow-overwrite=false",
        "--bt-stop-timeout=600", "--connect-timeout=30", "--timeout=30", "--max-tries=3",
    ]
    if name and len(uris) == 1 and not uris[0][0].lower().startswith("magnet:"):
        cmd.append("--out=" + name)
    for u, _ in uris:
        cmd.append(u)
    result_paths = []
    rc = -1
    tail = []
    downloading = [False]
    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    jid = _fetch_job_id()
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        if jid is not None:
            _FETCH_PROCS[jid] = proc
        if _fetch_job_cancelled():
            try:
                proc.terminate()
            except Exception:  # noqa: BLE001
                pass
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            if not line:
                continue
            clean = ansi_re.sub("", line)
            tail.append(clean[:300])
            if len(tail) > 60:
                del tail[:-60]
            p = _aria2_parse_line(clean)
            if p:
                _fj_update(percent=p[0], speed=p[1], eta=p[2])
                if not downloading[0]:
                    downloading[0] = True
                    _fj_update(message="正在下载…")
            # 完成提示：[NOTICE] Download complete: /path/to/file
            m = re.search(r"Download complete:\s*(.+?)\s*$", clean)
            if m:
                rp = m.group(1).strip()
                if rp and os.path.exists(rp):
                    result_paths.append(rp)
            # 结果表：gid|OK  |speed|/path/to/file
            parts = clean.split("|")
            if len(parts) >= 4 and parts[1].strip() == "OK":
                rp = parts[-1].strip()
                if rp and os.path.exists(rp):
                    result_paths.append(rp)
        rc = proc.wait()
    except Exception as e:  # noqa: BLE001
        tail.append(str(e))
    finally:
        if jid is not None:
            _FETCH_PROCS.pop(jid, None)
    if _fetch_job_cancelled():
        _aria2_cleanup_partial(d, started)
        _fj_update(ok=False, cancelled=True, message="已取消")
        return
    files = []
    expanded = []
    for fp in result_paths:
        if os.path.isdir(fp):
            for root, _dirs, fnames in os.walk(fp):
                for fn in fnames:
                    expanded.append(os.path.join(root, fn))
        else:
            expanded.append(fp)
    for fp in expanded:
        if fp not in files:
            files.append(fp)
    if not files:
        # 回退：列出本次下载期间新增的文件（只认任务开始后写入的，排除未完成的 .aria2 控制文件）
        for root, dirs, fnames in os.walk(d):
            for fn in fnames:
                fp = os.path.join(root, fn)
                try:
                    if os.path.getmtime(fp) >= started and not fn.endswith(".aria2"):
                        files.append(fp)
                except OSError:
                    pass
    total_size = 0
    for fp in files:
        try:
            total_size += os.path.getsize(fp)
        except OSError:
            pass
    if rc == 0 and files:
        names = [os.path.basename(x) for x in files]
        if len(names) > 3:
            msg = "已下载 %d 个文件：%s 等（共 %s）" % (len(names), "、".join(names[:3]), _fmt_bytes(total_size))
        else:
            msg = "已下载 %s（%s）" % ("、".join(names), _fmt_bytes(total_size))
        _fj_update(ok=True, files=files, percent=100, done_bytes=total_size, total_bytes=total_size, message=msg)
    else:
        detail = " / ".join(tail[-2:])[:200] if tail else ""
        _fj_update(ok=False, files=files, message=("下载失败（rc=%d）" % rc) + ("：" + detail if detail else ""))


def _fetch_worker_http(d, url, name):
    errors = []
    for u, label in _fetch_candidates(url):
        tmp = None
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "host-resource-monitor/1.4"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                fname = _fetch_filename(url, resp, name)
                target = _unique_target(d, fname)
                total_len = 0
                try:
                    total_len = int(resp.headers.get("Content-Length") or 0)
                except ValueError:
                    total_len = 0
                _fj_update(source=label, total_bytes=total_len, done_bytes=0, percent=0 if total_len else None)
                tmp = os.path.join(d, ".%s.part-%d" % (fname[:100], int(time.time() * 1000)))
                total = 0
                with open(tmp, "wb") as f:
                    while True:
                        if _fetch_job_cancelled():
                            raise _FetchCancelled()
                        chunk = resp.read(256 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_FETCH_BYTES:
                            raise ValueError("文件超过 2GB 上限")
                        f.write(chunk)
                        pct = min(99, int(total * 100 / total_len)) if total_len else None
                        _fj_update(done_bytes=total, percent=pct)
            os.replace(tmp, target)
            tmp = None
            _fj_update(ok=True, files=[target], percent=100, done_bytes=total,
                       total_bytes=total_len or total, source=label,
                       message="已下载 %s（%s，来源：%s）" % (os.path.basename(target), _fmt_bytes(total), label))
            return
        except _FetchCancelled:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            _fj_update(ok=False, cancelled=True, message="已取消")
            return
        except Exception as e:  # noqa: BLE001
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            if _fetch_job_cancelled():
                _fj_update(ok=False, cancelled=True, message="已取消")
                return
            errors.append("%s: %s" % (label, str(e)[:100]))
    _fj_update(ok=False, message="下载失败（%s）" % "；".join(errors)[:400])


def files_fetch_start(dir_path, url, name=None):
    """启动后台下载任务：支持 http/https/ftp（GitHub 自动走加速镜像）、magnet 磁力链接、.torrent 种子链接、thunder:// 迅雷链接、ed2k:// 电驴链接。"""
    global _FETCH_JOB, _FETCH_SEQ
    d = _norm(dir_path)
    if not d or not os.path.isdir(d):
        return {"ok": False, "error": "目标目录不存在"}
    url, err = _normalize_fetch_url(url)
    if err:
        return {"ok": False, "error": err}
    with _FETCH_LOCK:
        if _FETCH_JOB["running"]:
            return {"ok": True, "running": True, "message": "已有下载任务进行中"}
    is_magnet = url.lower().startswith("magnet:?")
    is_torrent = (not is_magnet) and urlsplit(url).path.lower().endswith(".torrent")
    is_ed2k = url.lower().startswith("ed2k://")
    ed2k_info = None
    if is_ed2k:
        ed2k_info, eerr = _parse_ed2k(url)
        if eerr:
            return {"ok": False, "error": eerr}
    if is_ed2k:
        init_msg = "正在连接电驴网络…"
    elif is_magnet or is_torrent:
        init_msg = "正在解析磁力链接/种子…"
    else:
        init_msg = "正在连接…"
    kind = "电驴链接" if is_ed2k else ("磁力链接" if is_magnet else ("种子链接" if is_torrent else "链接"))
    with _FETCH_LOCK:
        _FETCH_SEQ += 1
        job = {
            "id": _FETCH_SEQ, "kind": kind, "running": True, "url": url, "dir": d, "name": str(name or ""),
            "percent": None, "done_bytes": 0, "total_bytes": 0, "speed": "", "eta": "", "source": "",
            "message": init_msg, "started_at": time.time(), "finished_at": 0.0, "ok": None,
            "files": [], "log": [], "cancel": False,
        }
        _FETCH_TASKS.insert(0, job)
        del _FETCH_TASKS[_FETCH_MAX_TASKS:]
        _FETCH_JOB = job
    _fetch_save_tasks()

    def runner():
        try:
            if is_ed2k:
                _fetch_worker_ed2k(d, ed2k_info["name"], ed2k_info["size"], ed2k_info["hash"], ed2k_info["url"])
            elif is_magnet:
                _fetch_worker_aria2(d, [(url, "磁力链接")], name)
            elif is_torrent:
                _fetch_worker_aria2(d, _fetch_candidates(url), name)
            else:
                _fetch_worker_http(d, url, name if name else None)
        except Exception as e:  # noqa: BLE001
            _fj_update(ok=False, message="下载失败：%s" % str(e)[:200])
        finally:
            with _FETCH_LOCK:
                _FETCH_JOB["running"] = False
                _FETCH_JOB["finished_at"] = time.time()
            _fetch_save_tasks()

    threading.Thread(target=runner, daemon=True).start()
    return {"ok": True, "running": True, "kind": kind, "message": "已开始下载"}


def files_fetch_progress():
    with _FETCH_LOCK:
        j = dict(_FETCH_JOB)
        j["log"] = list(_FETCH_JOB["log"])[-20:]
    res = dict(j)
    res["result_ok"] = j.get("ok")  # 任务结果：running 时为 None
    res["ok"] = True  # 接口本身调用成功
    return res


def files_fetch_tasks():
    """返回最近的下载任务列表（最新在前）：进行中 / 已完成 / 失败。"""
    with _FETCH_LOCK:
        tasks = []
        for t in _FETCH_TASKS[:_FETCH_MAX_TASKS]:
            c = dict(t)
            c["log"] = list(t.get("log") or [])[-20:]
            c["files"] = list(t.get("files") or [])
            tasks.append(c)
    return {"ok": True, "tasks": tasks, "running": any(bool(t.get("running")) for t in tasks)}


def _fetch_cancel_current():
    with _FETCH_LOCK:
        job = _FETCH_JOB
        if not job.get("running"):
            return False
        job["cancel"] = True
        jid = job.get("id")
        kind = job.get("kind") or ""
        url = job.get("url") or ""
    p = _FETCH_PROCS.get(jid)
    if p is not None:
        try:
            p.terminate()
        except Exception:  # noqa: BLE001
            pass
    if kind == "电驴链接" and url.lower().startswith("ed2k://"):
        info, _err = _parse_ed2k(url)
        if info:
            try:
                _amule_cmd("cancel " + info["hash"])
            except Exception:  # noqa: BLE001
                pass
    return True


def files_fetch_cancel(task_id=None):
    with _FETCH_LOCK:
        running = bool(_FETCH_JOB.get("running"))
        jid = _FETCH_JOB.get("id")
    if not running:
        return {"ok": False, "error": "当前没有进行中的下载任务"}
    if task_id not in (None, "", jid):
        return {"ok": False, "error": "该任务已结束或不存在"}
    _fetch_cancel_current()
    return {"ok": True, "message": "正在取消下载任务…"}


# ---------------------------------------------------------------- 用户管理

def _shadow_map():
    m = {}
    try:
        with open("/etc/shadow", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 2:
                    m[parts[0]] = parts[1]
    except OSError:
        pass
    return m


def _last_logins():
    out, _, _ = run(["last", "-F", "-n", "400"], timeout=10)
    res = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if not parts or parts[0] in ("wtmp", "reboot", "shutdown", "runlevel"):
            continue
        user = parts[0]
        if user in res:
            continue
        host = parts[2] if len(parts) > 2 and not re.match(r"^[A-Z][a-z]{2}$", parts[2]) else ""
        m = re.search(r"[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ [\d:]+ \d{4}", line)
        when = m.group(0) if m else ""
        res[user] = (when + (" · " + host if host else "")).strip()
    return res


def users_list():
    shadow = _shadow_map()
    lastmap = _last_logins()
    try:
        all_groups = grp.getgrall()
    except Exception:  # noqa: BLE001
        all_groups = []
    users = []
    for pw in pwd.getpwall():
        if not (pw.pw_uid == 0 or 1000 <= pw.pw_uid < 65534):
            continue
        groups = [g.gr_name for g in all_groups if pw.pw_name in g.gr_mem]
        try:
            pgroup = grp.getgrgid(pw.pw_gid).gr_name
            if pgroup not in groups:
                groups.insert(0, pgroup)
        except KeyError:
            pass
        sp = shadow.get(pw.pw_name, "")
        locked = sp.startswith("!") or sp.startswith("*")
        users.append({
            "name": pw.pw_name,
            "uid": pw.pw_uid,
            "gid": pw.pw_gid,
            "home": pw.pw_dir,
            "shell": pw.pw_shell,
            "groups": groups,
            "sudo": pw.pw_uid == 0 or "sudo" in groups or "admin" in groups or "wheel" in groups,
            "locked": locked,
            "last_login": lastmap.get(pw.pw_name, ""),
            "protected": pw.pw_name in PROTECTED_USERS,
        })
    users.sort(key=lambda x: (x["uid"] != 0, x["uid"]))
    return {"ok": True, "users": users}


def _valid_username(name):
    return bool(re.match(r"^[a-z_][a-z0-9_-]{0,31}$", name or ""))


def _valid_password(pw):
    return isinstance(pw, str) and 6 <= len(pw) <= 128 and ":" not in pw and "\n" not in pw


def _user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def users_add(username, password, sudo=False, shell="/bin/bash"):
    username = str(username or "").strip()
    if not _valid_username(username):
        return {"ok": False, "error": "用户名无效（小写字母/数字/_/-，以字母或 _ 开头，最长 32）"}
    if _user_exists(username):
        return {"ok": False, "error": "用户已存在：%s" % username}
    if not _valid_password(password):
        return {"ok": False, "error": "密码无效（6-128 位，不能包含冒号或换行）"}
    if shell not in ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/zsh", "/bin/false", "/usr/sbin/nologin"):
        shell = "/bin/bash"
    cmd = ["useradd", "-m", "-s", shell]
    if sudo:
        cmd += ["-G", "sudo"]
    cmd.append(username)
    out, err, rc = run(cmd, timeout=30)
    if rc != 0:
        return {"ok": False, "error": "创建用户失败：%s" % (err or out).strip()[:300]}
    out2, err2, rc2 = run(["chpasswd"], timeout=15, input_text="%s:%s\n" % (username, password))
    if rc2 != 0:
        return {"ok": False, "error": "用户已创建，但设置密码失败：%s" % (err2 or out2).strip()[:200]}
    return {"ok": True, "message": "已创建用户 %s%s" % (username, "（加入 sudo 组）" if sudo else "")}


def users_delete(username, remove_home=False):
    username = str(username or "").strip()
    if username in PROTECTED_USERS:
        return {"ok": False, "error": "受保护的账号不可删除：%s" % username}
    if not _user_exists(username):
        return {"ok": False, "error": "用户不存在：%s" % username}
    cmd = ["userdel"] + (["-r"] if remove_home else []) + [username]
    out, err, rc = run(cmd, timeout=30)
    if rc != 0:
        return {"ok": False, "error": "删除失败：%s" % (err or out).strip()[:300]}
    return {"ok": True, "message": "已删除用户 %s%s" % (username, "（含家目录）" if remove_home else "")}


def users_passwd(username, password):
    username = str(username or "").strip()
    if not _user_exists(username):
        return {"ok": False, "error": "用户不存在：%s" % username}
    if not _valid_password(password):
        return {"ok": False, "error": "密码无效（6-128 位，不能包含冒号或换行）"}
    out, err, rc = run(["chpasswd"], timeout=15, input_text="%s:%s\n" % (username, password))
    if rc != 0:
        return {"ok": False, "error": "修改密码失败：%s" % (err or out).strip()[:200]}
    return {"ok": True, "message": "已修改 %s 的密码" % username}


def users_lock(username, lock=True):
    username = str(username or "").strip()
    if username in PROTECTED_USERS:
        return {"ok": False, "error": "受保护的账号不可锁定/解锁：%s" % username}
    if not _user_exists(username):
        return {"ok": False, "error": "用户不存在：%s" % username}
    out, err, rc = run(["usermod", "-L" if lock else "-U", username], timeout=15)
    if rc != 0:
        return {"ok": False, "error": "操作失败：%s" % (err or out).strip()[:200]}
    return {"ok": True, "message": ("已锁定 " if lock else "已解锁 ") + username}


# ---------------------------------------------------------------- SSH 登录信息

def _ssh_auth_lines():
    """从 /var/log/auth.log(.1) 提取 sshd 的登录/失败记录（毫秒级）。"""
    files = [f for f in ("/var/log/auth.log.1", "/var/log/auth.log") if os.path.isfile(f)]
    if not files:
        return ""
    out, _, rc = run(["grep", "-aEh", "sshd.*(Accepted |Failed |Invalid user)", *files], timeout=15)
    return out or ""


def _btmp_lines(limit=30):
    """lastb 不可用时（Ubuntu 26.04 默认无 lastb）直接解析 /var/log/btmp（384 字节 utmp 记录）。"""
    import struct
    try:
        with open("/var/log/btmp", "rb") as f:
            data = f.read()
    except OSError:
        return []
    recs = []
    size = 384
    for off in range(0, len(data) - size + 1, size):
        rec = data[off:off + size]
        if struct.unpack_from("<h", rec, 0)[0] not in (6, 7):
            continue
        line = rec[8:40].split(b"\0")[0].decode("utf-8", "replace")
        user = rec[44:76].split(b"\0")[0].decode("utf-8", "replace")
        host = rec[76:332].split(b"\0")[0].decode("utf-8", "replace")
        sec = struct.unpack_from("<i", rec, 340)[0]
        recs.append("%-8s %-12s %-16s %s" % (user[:8], line[:12], host[:16], time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(sec))))
    return recs[-limit:]


def ssh_info():
    who_out, _, _ = run(["who"], timeout=6)
    last_out, _, _ = run(["last", "-F", "-n", "30"], timeout=8)
    lastb_out, _, _ = run(["lastb", "-n", "30"], timeout=8)
    if not lastb_out.strip():
        lastb_out = "\n".join(_btmp_lines(30))
    # 优先从 auth.log 读取（约 0.1s）；没有时退回 journalctl 最近 3000 条
    # （原来的 --since "7 days ago" 会全量扫描 1.8G journal，耗时约 18 秒，导致 SSH 登录页一直转圈）
    j_out = _ssh_auth_lines()
    if not j_out.strip():
        j_out, _, _ = run(["journalctl", "-u", "ssh", "-n", "3000", "--no-pager", "-o", "short-iso"], timeout=15)
    accepted, failed = [], []
    for line in j_out.splitlines():
        if "Accepted " in line:
            accepted.append(line[:300])
        elif "Failed " in line or "Invalid user" in line:
            failed.append(line[:300])
    cfg = {}
    t_out, _, rc = run(["sshd", "-T"], timeout=8)
    if rc == 0:
        for key in ("port", "passwordauthentication", "permitrootlogin", "pubkeyauthentication", "maxauthtries"):
            vals = re.findall(r"^%s (.+)$" % key, t_out, re.M)
            if vals:
                cfg[key] = ", ".join(sorted(set(vals)))
    return {
        "ok": True,
        "who": [l for l in who_out.strip().splitlines() if l.strip()],
        "last": [l for l in last_out.strip().splitlines() if l.strip()][:30],
        "lastb": [l for l in lastb_out.strip().splitlines() if l.strip()][:30],
        "accepted": accepted[-25:],
        "failed": failed[-35:],
        "config": cfg,
    }


# ---------------------------------------------------------------- 服务管理 (systemd)

SERVICE_ACTIONS = ("start", "stop", "restart", "enable", "disable")
UNIT_RE = re.compile(r"^[A-Za-z0-9_.@:\\-]+\.service$")


def services_list():
    out, _, rc = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"], timeout=15)
    units = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        units.append({
            "name": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3],
            "description": (parts[4] if len(parts) > 4 else "")[:140],
        })
    out2, _, _ = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"], timeout=15)
    states = {}
    for line in out2.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            states[parts[0]] = parts[1]
    for u in units:
        u["enabled"] = states.get(u["name"], "")
    order = {"failed": 0, "activating": 1, "active": 2, "deactivating": 3, "inactive": 4}
    units.sort(key=lambda x: (order.get(x["active"], 5), x["name"]))
    return {"ok": True, "services": units, "failed": [u["name"] for u in units if u["active"] == "failed"], "total": len(units)}


def service_action(name, action):
    name = str(name or "").strip()
    action = str(action or "").strip()
    if action not in SERVICE_ACTIONS:
        return {"ok": False, "error": "不支持的操作：%s" % action}
    if not UNIT_RE.match(name):
        return {"ok": False, "error": "服务名无效"}
    out, err, rc = run(["systemctl", action, name], timeout=40)
    msg = (out or err or "").strip()[:400]
    return {"ok": rc == 0, "name": name, "action": action, "message": msg or ("已执行 %s %s" % (action, name))}


def service_logs(name, lines=120):
    name = str(name or "").strip()
    if not UNIT_RE.match(name):
        return {"ok": False, "error": "服务名无效"}
    try:
        lines = max(10, min(500, int(lines)))
    except (TypeError, ValueError):
        lines = 120
    out, err, rc = run(["journalctl", "-u", name, "-n", str(lines), "--no-pager", "-o", "short-iso"], timeout=20)
    if rc != 0 and not out:
        return {"ok": False, "error": (err or "读取日志失败").strip()[:300]}
    return {"ok": True, "name": name, "logs": out}


# ---------------------------------------------------------------- 系统日志

def logs_get(unit="", lines=200, q=""):
    unit = str(unit or "").strip()
    if unit and not re.match(r"^[A-Za-z0-9_.@:\\-]+(\.service|\.socket|\.timer)?$", unit):
        return {"ok": False, "error": "unit 名称无效"}
    try:
        lines = max(10, min(1000, int(lines)))
    except (TypeError, ValueError):
        lines = 200
    cmd = ["journalctl", "-n", str(lines), "--no-pager", "-o", "short-iso"]
    if unit:
        cmd += ["-u", unit]
    out, err, rc = run(cmd, timeout=25)
    if rc != 0 and not out:
        return {"ok": False, "error": (err or "读取日志失败").strip()[:300]}
    text = out
    if q:
        ql = q.lower()
        text = "\n".join(l for l in text.splitlines() if ql in l.lower())
    return {"ok": True, "unit": unit, "logs": text, "lines": lines}


# ---------------------------------------------------------------- 软件更新 (apt)

def updates_list():
    out, err, rc = run(["apt", "list", "--upgradable"], timeout=45)
    items = []
    for line in out.splitlines():
        m = re.match(r"^(\S+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: ([^\]]+)\]", line.strip())
        if m:
            items.append({"name": m.group(1), "repo": m.group(2), "version": m.group(3),
                          "arch": m.group(4), "current": m.group(5)})
    items.sort(key=lambda x: x["name"])
    return {"ok": True, "count": len(items), "items": items[:300], "checked_at": _now(),
            "error": "" if rc == 0 else (err or "").strip()[:200]}


_UPD_JOB = {
    "running": False, "kind": "", "total": 0, "done": 0, "current": "", "percent": 0,
    "log": [], "started_at": 0.0, "finished_at": 0.0, "result_ok": None, "message": "",
}
_UPD_LOCK = threading.Lock()


def _upd_set(**kw):
    with _UPD_LOCK:
        _UPD_JOB.update(kw)


def _upd_log(text):
    with _UPD_LOCK:
        log = _UPD_JOB["log"]
        log.append(text)
        if len(log) > 400:
            del log[:-400]


def _upd_stream(cmd, kind, env):
    """运行一条 apt 命令，把输出实时写入 _UPD_JOB 的日志和进度，返回 rc。"""
    rc = -1
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                bufsize=1, env=env)
        for raw in proc.stdout:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            with _UPD_LOCK:
                log = _UPD_JOB["log"]
                log.append(line)
                if len(log) > 400:
                    del log[:-400]
                if kind == "upgrade":
                    m = re.match(r"^(Setting up|Unpacking|Preparing to unpack|Removing|Processing triggers for) (\S+)", line)
                    if m:
                        _UPD_JOB["current"] = m.group(2)
                    if line.startswith("Setting up "):
                        _UPD_JOB["done"] = min(_UPD_JOB["total"], _UPD_JOB["done"] + 1)
                    t = _UPD_JOB["total"]
                    if t > 0:
                        _UPD_JOB["percent"] = min(99, int(_UPD_JOB["done"] * 100 / t))
                else:
                    if line.startswith(("Get:", "Hit:", "Ign:")):
                        _UPD_JOB["done"] += 1
        rc = proc.wait()
    except Exception as e:  # noqa: BLE001
        _upd_log("error: %s" % e)
        rc = 127
    return rc


def _apt_failed_pkgs():
    """从更新日志中解析下载失败的包名（Failed to fetch / Err:N 行里的 .deb 文件名）。"""
    names = set()
    with _UPD_LOCK:
        lines = list(_UPD_JOB["log"])
    for ln in lines:
        m = re.search(r"(?:Failed to fetch|Err:\d+)\s+(\S+)", ln)
        if m:
            base = m.group(1).rstrip(".,;").rsplit("/", 1)[-1]
            if base.endswith(".deb"):
                names.add(base.split("_", 1)[0])
    return names


def _apt_upgrade_list():
    """解析 `apt-get -s upgrade` 得到本次将被升级的包名列表。"""
    out, _err, _rc = run(["apt-get", "-s", "upgrade"], timeout=120)
    pkgs = []
    grab = False
    for line in out.splitlines():
        if line.startswith("The following packages will be upgraded:"):
            grab = True
            continue
        if grab:
            if line.startswith((" ", "\t")):
                pkgs.extend(line.split())
            else:
                break
    return pkgs


def _upd_worker(kind, total):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C.UTF-8", LANG="C.UTF-8")
    if kind == "refresh":
        rc = _upd_stream(["stdbuf", "-oL", "-eL", "apt-get", "update"], kind, env)
        ok = rc == 0
        msg = "软件源已刷新" if ok else "刷新失败（rc=%d）" % rc
        with _UPD_LOCK:
            _UPD_JOB.update({"running": False, "finished_at": time.time(), "result_ok": ok,
                             "message": msg, "percent": 100 if ok else _UPD_JOB["percent"], "current": ""})
        return

    apt_base = ["stdbuf", "-oL", "-eL", "apt-get", "-y",
                "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
                "-o", "Dpkg::Progress-Fancy=0",
                "-o", "Acquire::http::Timeout=20", "-o", "Acquire::https::Timeout=20",
                "-o", "Acquire::Retries=1"]
    # 1) 先只下载软件包（带重试）：网络抖动 / 个别源超时（如 GitHub Pages）时自动重试
    rc_dl = 0
    for attempt in range(1, 4):
        _upd_log("—— 下载软件包（第 %d 次）——" % attempt)
        rc_dl = _upd_stream(apt_base + ["--download-only", "upgrade"], kind, env)
        if rc_dl == 0:
            break
        if attempt < 3:
            time.sleep(2)
    # 2) 安装已下载的包
    _upd_log("—— 安装升级 ——")
    rc = _upd_stream(apt_base + ["upgrade"], kind, env)
    partial = []
    if rc != 0:
        failed = _apt_failed_pkgs()
        if failed:
            rest = [p for p in _apt_upgrade_list() if p not in failed]
            if rest:
                _upd_log("以下软件包下载失败：%s，跳过它们继续升级其余 %d 个包…" % ("、".join(sorted(failed)), len(rest)))
                rc = _upd_stream(apt_base + ["install", "--only-upgrade"] + rest, kind, env)
                partial = sorted(failed)
    ok = rc == 0
    if ok and partial:
        msg = "升级完成（%d 个包下载失败已跳过，可稍后重试：%s）" % (len(partial), "、".join(partial))
    elif ok:
        msg = "升级完成"
    else:
        msg = "升级未完全成功（rc=%d）" % rc
    with _UPD_LOCK:
        _UPD_JOB.update({"running": False, "finished_at": time.time(), "result_ok": ok,
                         "message": msg, "percent": 100 if ok else _UPD_JOB["percent"], "current": ""})


def updates_job_start(kind):
    with _UPD_LOCK:
        if _UPD_JOB["running"]:
            return {"ok": True, "running": True, "message": "已有软件更新任务在进行中",
                    "kind": _UPD_JOB["kind"], "total": _UPD_JOB["total"], "done": _UPD_JOB["done"],
                    "percent": _UPD_JOB["percent"]}
    total = 0
    if kind == "upgrade":
        try:
            total = int(updates_list().get("count") or 0)
        except Exception:  # noqa: BLE001
            total = 0
    with _UPD_LOCK:
        _UPD_JOB.update({"running": True, "kind": kind, "total": total, "done": 0, "current": "",
                         "percent": 0, "log": [], "started_at": time.time(), "finished_at": 0.0,
                         "result_ok": None, "message": "正在升级软件包…" if kind == "upgrade" else "正在刷新软件源…"})
    threading.Thread(target=_upd_worker, args=(kind, total), daemon=True).start()
    return {"ok": True, "running": True, "kind": kind, "total": total, "done": 0, "percent": 0,
            "message": "已开始" + ("升级" if kind == "upgrade" else "刷新软件源")}


def updates_progress():
    with _UPD_LOCK:
        j = dict(_UPD_JOB)
        log = list(_UPD_JOB["log"])
    tail = "\n".join(log[-40:])[:4000]
    return {
        "ok": True,
        "running": bool(j["running"]),
        "kind": j["kind"],
        "total": j["total"],
        "done": j["done"],
        "percent": j["percent"],
        "current": j["current"],
        "started_at": time.strftime("%H:%M:%S", time.localtime(j["started_at"])) if j["started_at"] else "",
        "finished_at": time.strftime("%H:%M:%S", time.localtime(j["finished_at"])) if j["finished_at"] else "",
        "result_ok": j["result_ok"],
        "message": j["message"],
        "output": tail,
    }


def updates_refresh():
    return updates_job_start("refresh")


def updates_upgrade():
    return updates_job_start("upgrade")


# ---------------------------------------------------------------- 磁盘 / 网络信息

def system_info():
    df_out, _, _ = run(["df", "-P", "-B1", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay"], timeout=10)
    disks = []
    for line in df_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            size, used, avail = int(parts[-5]), int(parts[-4]), int(parts[-3])
        except ValueError:
            continue
        fsname, mount = " ".join(parts[:-5]), parts[-1]
        # 过滤系统引导分区与伪文件系统（/boot、/boot/efi、efivarfs、snap 等），只显示数据磁盘
        if mount == "/boot" or mount.startswith("/boot/") or mount.startswith("/snap") or fsname in ("efivarfs", "none", "shm"):
            continue
        disks.append({"fs": fsname, "size": size, "used": used, "avail": avail,
                      "use": parts[-2].rstrip("%"), "mount": mount})
    blocks = []
    ls_out, _, _ = run(["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,MODEL,MOUNTPOINT,FSTYPE"], timeout=10)
    try:
        blocks = json.loads(ls_out or "{}").get("blockdevices", [])
    except ValueError:
        blocks = []

    ip_out, _, _ = run(["ip", "-j", "addr", "show"], timeout=8)
    try:
        addrs = json.loads(ip_out or "[]")
    except ValueError:
        addrs = []
    nics = []
    for a in addrs:
        name = a.get("ifname", "")
        if not name:
            continue
        v4 = [x.get("local", "") + "/" + str(x.get("prefixlen", "")) for x in a.get("addr_info", []) if x.get("family") == "inet"]
        v6 = [x.get("local", "") + "/" + str(x.get("prefixlen", "")) for x in a.get("addr_info", []) if x.get("family") == "inet6"]
        rx = tx = 0
        try:
            rx = int(open("/sys/class/net/%s/statistics/rx_bytes" % name).read().strip())
            tx = int(open("/sys/class/net/%s/statistics/tx_bytes" % name).read().strip())
        except (OSError, ValueError):
            pass
        speed = ""
        try:
            s = open("/sys/class/net/%s/speed" % name).read().strip()
            if s and s != "-1":
                speed = s + " Mbps"
        except OSError:
            pass
        try:
            oper = open("/sys/class/net/%s/operstate" % name).read().strip()
        except OSError:
            oper = ""
        nics.append({"name": name, "state": oper, "mac": a.get("address", ""), "mtu": a.get("mtu"),
                     "speed": speed, "ipv4": v4, "ipv6": v6, "rx": rx, "tx": tx})

    ss_out, _, _ = run(["ss", "-H", "-ltnup"], timeout=10)
    listening = []
    for line in ss_out.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        proc = ""
        if len(parts) > 6:
            m = re.search(r'\("([^"]+)"', parts[6])
            proc = m.group(1) if m else ""
        listening.append({"proto": parts[0], "local": parts[4], "proc": proc})
    listening.sort(key=lambda x: (x["proto"], x["local"]))

    route_out, _, _ = run(["ip", "-j", "route", "show", "default"], timeout=8)
    try:
        routes = json.loads(route_out or "[]")
    except ValueError:
        routes = []

    return {"ok": True, "disks": disks, "blocks": blocks, "nics": nics, "listening": listening[:200],
            "listening_total": len(listening), "routes": routes}


# ---------------------------------------------------------------- 自动纠错

SAFE_FIX_IDS = ("failed_units", "disk_cleanup", "apt_lock", "time_sync", "docker_unhealthy", "memory_caches", "nginx_start")


def _mem_info():
    d = {}
    try:
        for line in open("/proc/meminfo", encoding="utf-8").read().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                m = re.match(r"\s*(\d+)", v)
                if m:
                    d[k.strip()] = int(m.group(1)) * 1024
    except OSError:
        pass
    return d


def _disk_pct(mount):
    try:
        st = os.statvfs(mount)
        total = st.f_blocks * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        if total <= 0:
            return None
        return round((total - avail) / total * 100.0, 1)
    except OSError:
        return None


def diagnose_run():
    items = []

    # 1) failed systemd units
    out, _, _ = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=10)
    failed = []
    for line in out.splitlines():
        parts = line.split()
        if parts:
            failed.append(parts[0])
    if failed:
        items.append({"id": "failed_units", "title": "失败的 systemd 单元", "status": "error",
                      "detail": "、".join(failed[:20]), "fixable": True, "fix_label": "重置并重启"})
    else:
        items.append({"id": "failed_units", "title": "失败的 systemd 单元", "status": "ok", "detail": "无失败单元", "fixable": False})

    # 2) disk usage
    disk_issues = []
    for mount in CHECK_MOUNTS:
        if not os.path.isdir(mount):
            continue
        pct = _disk_pct(mount)
        if pct is not None and pct >= 80:
            disk_issues.append("%s 已用 %s%%" % (mount, pct))
    if disk_issues:
        worst = max(float(x.split("已用 ")[1].rstrip("%")) for x in disk_issues)
        items.append({"id": "disk_cleanup", "title": "磁盘空间", "status": "error" if worst >= 90 else "warn",
                      "detail": "；".join(disk_issues), "fixable": True, "fix_label": "清理 apt 缓存与旧日志"})
    else:
        items.append({"id": "disk_cleanup", "title": "磁盘空间", "status": "ok", "detail": "各挂载点使用率 < 80%", "fixable": False})

    # 3) memory
    mem = _mem_info()
    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", 0)
    if total:
        pct_avail = avail / total * 100.0
        if pct_avail < 6:
            items.append({"id": "memory_caches", "title": "可用内存", "status": "warn",
                          "detail": "可用内存仅 %.1f%%（%.1f GB / %.1f GB）" % (pct_avail, avail / 1073741824.0, total / 1073741824.0),
                          "fixable": True, "fix_label": "释放页缓存"})
        else:
            items.append({"id": "memory_caches", "title": "可用内存", "status": "ok",
                          "detail": "可用 %.1f GB / %.1f GB" % (avail / 1073741824.0, total / 1073741824.0), "fixable": False})

    # 4) stale apt locks
    locks = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"]
    lock_present = [p for p in locks if os.path.exists(p)]
    p_out, _, _ = run(["pgrep", "-x", "apt|apt-get|dpkg|unattended-upgr|aptitude"], timeout=6)
    running_apt = bool(p_out.strip())
    if lock_present and not running_apt:
        items.append({"id": "apt_lock", "title": "apt/dpkg 锁文件", "status": "warn",
                      "detail": "存在锁文件但没有 apt/dpkg 进程在运行（上次异常中断残留）", "fixable": True, "fix_label": "清理残留锁"})
    else:
        items.append({"id": "apt_lock", "title": "apt/dpkg 锁文件", "status": "ok",
                      "detail": "apt 运行中" if running_apt else "无残留锁", "fixable": False})

    # 5) nginx
    nginx_bin = shutil.which("nginx")
    if nginx_bin:
        n_out, n_err, n_rc = run(["nginx", "-t"], timeout=10)
        if n_rc != 0:
            items.append({"id": "nginx_cfg", "title": "nginx 配置检查", "status": "error",
                          "detail": ((n_err or n_out).strip().splitlines()[-1] if (n_err or n_out).strip() else "nginx -t 失败")[:200],
                          "fixable": False})
        else:
            act, _, _ = run(["systemctl", "is-active", "nginx"], timeout=6)
            enabled, _, _ = run(["systemctl", "is-enabled", "nginx"], timeout=6)
            if act.strip() != "active" and enabled.strip() == "enabled":
                items.append({"id": "nginx_start", "title": "nginx 服务", "status": "warn",
                              "detail": "nginx 已设开机自启但当前未运行", "fixable": True, "fix_label": "启动 nginx"})
            else:
                items.append({"id": "nginx_cfg", "title": "nginx 配置检查", "status": "ok",
                              "detail": "配置有效 · 服务 %s" % (act.strip() or "unknown"), "fixable": False})

    # 6) time sync
    t_out, _, _ = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=6)
    if t_out.strip() != "yes":
        items.append({"id": "time_sync", "title": "时间同步 (NTP)", "status": "warn",
                      "detail": "系统时间未同步（NTPSynchronized=%s）" % (t_out.strip() or "no"),
                      "fixable": True, "fix_label": "重启 systemd-timesyncd"})
    else:
        items.append({"id": "time_sync", "title": "时间同步 (NTP)", "status": "ok", "detail": "已同步", "fixable": False})

    # 7) docker unhealthy containers
    d_out, _, d_rc = run(["docker", "ps", "--filter", "health=unhealthy", "--format", "{{.Names}}"], timeout=12)
    bad_containers = [x.strip() for x in d_out.splitlines() if x.strip()] if d_rc == 0 else []
    if bad_containers:
        items.append({"id": "docker_unhealthy", "title": "Docker 容器健康", "status": "warn",
                      "detail": "不健康容器：" + "、".join(bad_containers[:10]), "fixable": True, "fix_label": "重启这些容器"})
    else:
        items.append({"id": "docker_unhealthy", "title": "Docker 容器健康", "status": "ok", "detail": "无不健康容器", "fixable": False})

    # 8) load
    try:
        la = os.getloadavg()[0]
        cores = os.cpu_count() or 1
        if la > cores * 1.5:
            items.append({"id": "load", "title": "系统负载", "status": "warn",
                          "detail": "1 分钟负载 %.2f（%d 核）" % (la, cores), "fixable": False})
        else:
            items.append({"id": "load", "title": "系统负载", "status": "ok",
                          "detail": "1 分钟负载 %.2f（%d 核）" % (la, cores), "fixable": False})
    except OSError:
        pass

    st = _read_json(DIAG_STATE_PATH, {})
    return {"ok": True, "items": items, "checked_at": _now(),
            "auto_fix": bool(st.get("auto_fix")), "last_auto_run": st.get("last_run") or "",
            "last_auto_actions": st.get("last_actions") or []}


def memory_release():
    """一键释放内存：清空页缓存 / dentry / inode（drop_caches=3），不影响进程与已分配内存。"""
    before = _mem_info()
    avail_before = before.get("MemAvailable", 0)
    try:
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3\n")
    except OSError as e:
        return {"ok": False, "error": "释放失败：%s" % e}
    time.sleep(0.6)
    after = _mem_info()
    avail_after = after.get("MemAvailable", 0)
    total = after.get("MemTotal", 0)
    freed = max(0, avail_after - avail_before)
    return {
        "ok": True,
        "freed": freed,
        "avail_before": avail_before,
        "avail_after": avail_after,
        "total": total,
        "message": "已释放 %.2f GB 内存（可用 %.2f GB → %.2f GB）" % (
            freed / 1073741824.0, avail_before / 1073741824.0, avail_after / 1073741824.0),
    }


def diagnose_fix(fix_id):
    actions = []

    def act(desc, ok, detail=""):
        actions.append({"action": desc, "ok": bool(ok), "detail": (detail or "")[:300]})

    if fix_id == "failed_units":
        out, _, _ = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=10)
        units = [l.split()[0] for l in out.splitlines() if l.split()]
        run(["systemctl", "reset-failed"], timeout=15)
        act("reset-failed", True)
        for u in units[:20]:
            o, e, rc = run(["systemctl", "restart", u], timeout=40)
            act("重启 %s" % u, rc == 0, (e or o).strip()[:200])
    elif fix_id == "disk_cleanup":
        o, e, rc = run(["apt-get", "clean"], timeout=60)
        act("apt-get clean", rc == 0, (e or o).strip()[:120])
        o, e, rc = run(["journalctl", "--vacuum-size=200M"], timeout=60)
        act("journalctl --vacuum-size=200M", rc == 0, (e or o).strip().splitlines()[-1] if (e or o).strip() else "")
        caches = ["/root/.cache/pip", "/root/.npm/_cacache"]
        try:
            for home in sorted(os.listdir("/home")):
                hp = os.path.join("/home", home)
                if os.path.isdir(hp):
                    caches += [os.path.join(hp, ".cache/pip"), os.path.join(hp, ".npm/_cacache")]
        except OSError:
            pass
        for cache in caches:
            if os.path.isdir(cache):
                try:
                    shutil.rmtree(cache)
                    act("清理 %s" % cache, True)
                except OSError as ex:
                    act("清理 %s" % cache, False, str(ex))
    elif fix_id == "apt_lock":
        p_out, _, _ = run(["pgrep", "-x", "apt|apt-get|dpkg|unattended-upgr|aptitude"], timeout=6)
        if p_out.strip():
            return {"ok": False, "error": "apt/dpkg 正在运行，不能清理锁", "actions": actions}
        for p in ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"):
            try:
                if os.path.exists(p):
                    os.remove(p)
                    act("删除锁文件 %s" % p, True)
            except OSError as ex:
                act("删除锁文件 %s" % p, False, str(ex))
        run(["dpkg", "--configure", "-a"], timeout=120)
    elif fix_id == "time_sync":
        run(["timedatectl", "set-ntp", "true"], timeout=15)
        o, e, rc = run(["systemctl", "restart", "systemd-timesyncd"], timeout=20)
        act("重启 systemd-timesyncd", rc == 0, (e or o).strip()[:200])
    elif fix_id == "docker_unhealthy":
        o, _, rc = run(["docker", "ps", "--filter", "health=unhealthy", "--format", "{{.Names}}"], timeout=12)
        names = [x.strip() for x in o.splitlines() if x.strip()]
        for n in names[:10]:
            o2, e2, rc2 = run(["docker", "restart", n], timeout=60)
            act("docker restart %s" % n, rc2 == 0, (e2 or o2).strip()[:200])
    elif fix_id == "memory_caches":
        try:
            with open("/proc/sys/vm/drop_caches", "w") as f:
                f.write("3\n")
            act("释放页缓存 (drop_caches=3)", True)
        except OSError as ex:
            act("释放页缓存", False, str(ex))
    elif fix_id == "nginx_start":
        o, e, rc = run(["systemctl", "start", "nginx"], timeout=30)
        act("启动 nginx", rc == 0, (e or o).strip()[:200])
    else:
        return {"ok": False, "error": "不支持自动修复的项目：%s" % fix_id}

    ok = all(a["ok"] for a in actions) if actions else True
    return {"ok": ok, "id": fix_id, "actions": actions,
            "message": "已执行 %d 项修复" % len(actions) if ok else "部分修复失败"}


def diagnose_fix_all():
    res = diagnose_run()
    done = []
    for it in res.get("items", []):
        if it.get("fixable") and it.get("status") in ("error", "warn") and it.get("id") in SAFE_FIX_IDS:
            r = diagnose_fix(it["id"])
            done.append({"id": it["id"], "ok": r.get("ok"), "message": r.get("message") or r.get("error") or "", "actions": r.get("actions", [])})
    return {"ok": True, "results": done, "message": "已处理 %d 项" % len(done) if done else "没有需要修复的项目"}


def set_auto_fix(enabled):
    st = _read_json(DIAG_STATE_PATH, {})
    st["auto_fix"] = bool(enabled)
    st["updated_at"] = _now()
    _write_json(DIAG_STATE_PATH, st)
    return {"ok": True, "auto_fix": bool(enabled), "message": "自动纠错已" + ("开启（每 5 分钟检查一次）" if enabled else "关闭")}


def _auto_fix_tick():
    st = _read_json(DIAG_STATE_PATH, {})
    if not st.get("auto_fix"):
        return
    actions = []
    try:
        res = diagnose_run()
        for it in res.get("items", []):
            if it.get("fixable") and it.get("status") in ("error", "warn") and it.get("id") in SAFE_FIX_IDS:
                r = diagnose_fix(it["id"])
                actions.append({"id": it["id"], "ok": r.get("ok"), "message": r.get("message") or r.get("error") or ""})
    except Exception as e:  # noqa: BLE001
        actions.append({"id": "error", "ok": False, "message": repr(e)})
    st = _read_json(DIAG_STATE_PATH, {})
    st["last_run"] = _now()
    st["last_actions"] = actions[-20:]
    _write_json(DIAG_STATE_PATH, st)


def background_loop():
    """启动时恢复海外拦截状态，并定期刷新列表 / 执行自动纠错。"""
    last_geo_check = 0.0
    last_diag = 0.0
    while True:
        now = time.time()
        try:
            if now - last_geo_check >= 600:
                last_geo_check = now
                st = _read_json(GEO_STATE_PATH, {})
                if st.get("enabled"):
                    if not _geo_applied():
                        _geo_apply(True)
                    else:
                        data, err = _fetch_cn_list(force=False)
                        if data and time.time() - float(data.get("updated_at") or 0) >= GEO_LIST_MAX_AGE:
                            _geo_apply(True, force_list=True)
            if now - last_diag >= 300:
                last_diag = now
                st = _read_json(DIAG_STATE_PATH, {})
                if st.get("auto_fix"):
                    _auto_fix_tick()
        except Exception as e:  # noqa: BLE001
            print("ops background error:", repr(e), flush=True)
        time.sleep(30)


# ---------------------------------------------------------------- 路由

# ---------------------------------------------------------------- 数据库备份

BACKUP_BASE = str(_CFG.get("backup_base") or "/var/backups/ayane-db")
BACKUP_SCRIPT = str(_CFG.get("backup_script") or "/usr/local/sbin/ayane-db-backup.py")
BACKUP_LOG = str(_CFG.get("backup_log") or "/var/log/ayane-db-backup.log")


def _bk_pid_alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    return pid > 0 and os.path.exists("/proc/%d" % pid)


def backup_status():
    res = {"ok": True, "base": BACKUP_BASE, "running": False, "run": None, "latest": None,
           "history": [], "files": [], "disk": {}, "keep_daily": 7, "keep_weekly": 4,
           "script_exists": os.path.exists(BACKUP_SCRIPT)}
    try:
        with open(os.path.join(BACKUP_BASE, "running.json"), "r", encoding="utf-8") as f:
            r = json.load(f)
        if _bk_pid_alive(r.get("pid")):
            res["running"] = True
            res["run"] = r
    except Exception:  # noqa: BLE001
        pass
    try:
        with open(os.path.join(BACKUP_BASE, "latest.json"), "r", encoding="utf-8") as f:
            res["latest"] = json.load(f)
    except Exception:  # noqa: BLE001
        pass
    try:
        rdir = os.path.join(BACKUP_BASE, "runs")
        names = sorted((x for x in os.listdir(rdir) if x.endswith(".json")), reverse=True)[:12]
        for fn in names:
            try:
                with open(os.path.join(rdir, fn), "r", encoding="utf-8") as f:
                    m = json.load(f)
                res["history"].append({"ts": m.get("ts"), "ok": m.get("ok"), "total": m.get("total"),
                                       "succeeded": m.get("succeeded"), "duration": m.get("duration"),
                                       "total_size": m.get("total_size")})
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass
    files = []
    for sub in ("mysql", "redis", "postgres", "nats", "sqlite"):
        dp = os.path.join(BACKUP_BASE, sub)
        try:
            for fn in os.listdir(dp):
                if fn.endswith(".part") or fn.endswith(".tmp"):
                    continue
                fp = os.path.join(dp, fn)
                try:
                    st = os.stat(fp)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                files.append({"rel": sub + "/" + fn, "size": st.st_size, "mtime": st.st_mtime,
                              "mtime_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
        except OSError:
            continue
    files.sort(key=lambda x: x["mtime"], reverse=True)
    res["file_count"] = len(files)
    res["files"] = files[:60]
    try:
        du = shutil.disk_usage(BACKUP_BASE if os.path.exists(BACKUP_BASE) else "/")
        res["disk"] = {"total": du.total, "used": du.used, "free": du.free}
    except OSError:
        pass
    return res


def backup_run(payload=None):
    payload = payload or {}
    if not os.path.exists(BACKUP_SCRIPT):
        return {"ok": False, "error": "备份脚本不存在：" + BACKUP_SCRIPT}
    runp = os.path.join(BACKUP_BASE, "running.json")
    try:
        with open(runp, "r", encoding="utf-8") as f:
            r = json.load(f)
        if _bk_pid_alive(r.get("pid")):
            return {"ok": True, "running": True, "message": "已有备份任务在进行中"}
    except Exception:  # noqa: BLE001
        pass
    only = str(payload.get("only") or "").strip()
    cmd = ["python3", BACKUP_SCRIPT, "--quiet"]
    if only and re.match(r"^[a-z0-9_,]+$", only):
        cmd.append("--only=" + only)
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": "启动失败：%s" % str(e)[:160]}
    for _ in range(25):
        if os.path.exists(runp):
            break
        time.sleep(0.1)
    return {"ok": True, "running": True, "message": "已开始备份（约 1~2 分钟）"}


def backup_log(lines_arg="80"):
    try:
        lines = int(lines_arg or 80)
    except (TypeError, ValueError):
        lines = 80
    lines = max(10, min(400, lines))
    try:
        p = subprocess.run(["tail", "-n", str(lines), BACKUP_LOG], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True, timeout=10)
        out = p.stdout or ""
    except Exception:  # noqa: BLE001
        out = ""
    return {"ok": True, "log": out}


# ---------------------------------------------------------------- FRP 客户端 (frpc) — 多节点 / 多格式

FRP_DEFAULT_BIN = "/usr/local/bin/frpc"
FRP_DEFAULT_CONFIG = "/etc/ayane-frpc/frpc.toml"
FRP_DEFAULT_LOG = "/var/log/ayane-frpc.log"
FRP_NODES_PATH = os.path.join(STATE_DIR, "frp_nodes.json")
FRP_CONFIG_MAX = 256 * 1024
FRP_LOG_LINES_MAX = 400
FRP_FORMATS = ("toml", "ini", "json", "yaml")
FRP_EXT = {"toml": "toml", "ini": "ini", "json": "json", "yaml": "yaml"}
_frp_ver_cache = {}
_frp_procs = {}


def _frp_templates():
    return {
        "toml": """# frpc 配置文件（TOML）
# 把本机 8099（宿主机资源监控）映射到 FRPS 的 18099 端口

serverAddr = "frps.example.com"
serverPort = 7000
auth.token = "change-me"

[[proxies]]
name = "host-monitor"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8099
remotePort = 18099
""",
        "ini": """# frpc 配置文件（旧版 INI 格式）
[common]
server_addr = frps.example.com
server_port = 7000
token = change-me

[host-monitor]
type = tcp
local_ip = 127.0.0.1
local_port = 8099
remote_port = 18099
""",
        "json": """{
  "serverAddr": "frps.example.com",
  "serverPort": 7000,
  "auth": {
    "token": "change-me"
  },
  "proxies": [
    {
      "name": "host-monitor",
      "type": "tcp",
      "localIP": "127.0.0.1",
      "localPort": 8099,
      "remotePort": 18099
    }
  ]
}
""",
        "yaml": """# frpc 配置文件（YAML）
serverAddr: frps.example.com
serverPort: 7000
auth:
  token: change-me

proxies:
  - name: host-monitor
    type: tcp
    localIP: 127.0.0.1
    localPort: 8099
    remotePort: 18099
""",
    }


def _frp_cfg_paths():
    """frpc 二进制（全局）与默认节点配置文件 / 日志路径，来自 config.json 的 frpc_bin、frpc_config、frpc_log。"""
    def pick(key, default):
        v = _CFG.get(key)
        return v.strip() if isinstance(v, str) and v.strip() else default
    return (pick("frpc_bin", FRP_DEFAULT_BIN), pick("frpc_config", FRP_DEFAULT_CONFIG),
            pick("frpc_log", FRP_DEFAULT_LOG))


def _frp_valid_nid(nid):
    return isinstance(nid, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", nid) is not None


def _frp_nodes_load():
    """节点注册表（state/frp_nodes.json）；首次使用时把 config.json 里的单节点配置迁移为默认节点。"""
    raw = _read_json(FRP_NODES_PATH, None)
    nodes = []
    if isinstance(raw, dict) and isinstance(raw.get("nodes"), list):
        for n in raw["nodes"]:
            if not isinstance(n, dict):
                continue
            nid = str(n.get("id") or "")
            fmt = str(n.get("format") or "toml").lower()
            cfg = str(n.get("config") or "")
            log = str(n.get("log") or "")
            if not _frp_valid_nid(nid) or fmt not in FRP_FORMATS or not cfg:
                continue
            nodes.append({"id": nid, "name": str(n.get("name") or nid)[:40], "format": fmt,
                          "config": cfg, "log": log or (cfg + ".log"), "created_at": str(n.get("created_at") or "")})
    if not nodes:
        _, cfgp, logp = _frp_cfg_paths()
        nodes = [{"id": "default", "name": "默认节点", "format": "toml", "config": cfgp, "log": logp,
                  "created_at": _now()}]
        _frp_nodes_save(nodes)
    return nodes


def _frp_nodes_save(nodes):
    _write_json(FRP_NODES_PATH, {"nodes": nodes})


def _frp_node(node_id=None):
    nodes = _frp_nodes_load()
    nid = str(node_id or "").strip()
    if not nid:
        return nodes[0]
    for n in nodes:
        if n["id"] == nid:
            return n
    return None


def _frp_state_path(nid):
    return os.path.join(STATE_DIR, "frpc-%s.json" % nid)


def _frp_clear_state(nid):
    try:
        os.remove(_frp_state_path(nid))
    except OSError:
        pass


def _frp_reap(nid):
    """回收本进程启动的 frpc 子进程，避免退出后留下僵尸进程。"""
    p = _frp_procs.get(nid)
    if p is not None and p.poll() is not None:
        _frp_procs.pop(nid, None)


def _proc_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        with open("/proc/%d/stat" % pid, "r") as f:
            data = f.read()
        rp = data.rfind(")")
        if rp != -1 and rp + 2 < len(data) and data[rp + 2] == "Z":
            return False
    except OSError:
        return True
    return True


def _frp_pid(node):
    """返回该节点仍在运行且确实是 frpc 的 PID；状态文件过期或 PID 被复用时自动清理。"""
    st = _read_json(_frp_state_path(node["id"]), {})
    if not isinstance(st, dict):
        return None
    try:
        pid = int(st.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    if not pid:
        return None
    binp, _, _ = _frp_cfg_paths()
    if not _proc_alive(pid):
        _frp_clear_state(node["id"])
        return None
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            cmdline = f.read().decode("utf-8", "replace").replace("\x00", " ")
    except OSError:
        cmdline = ""
    if cmdline and "frpc" not in cmdline and binp not in cmdline:
        _frp_clear_state(node["id"])
        return None
    if cmdline and node["config"] and node["config"] not in cmdline:
        _frp_clear_state(node["id"])
        return None
    return pid


def _tail_text(path, max_bytes=65536, lines=120):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read()
        text = data.decode("utf-8", "replace")
        if size > max_bytes:
            nl = text.find("\n")
            if nl != -1:
                text = text[nl + 1:]
        rows = text.splitlines()
        return "\n".join(rows[-lines:])
    except OSError:
        return ""


def _frp_version(binp):
    if not binp or not os.path.isfile(binp) or not os.access(binp, os.X_OK):
        return ""
    try:
        st = os.stat(binp)
        key = (binp, st.st_mtime, st.st_size)
    except OSError:
        key = (binp, 0, 0)
    if key in _frp_ver_cache:
        return _frp_ver_cache[key]
    out, err, _ = run([binp, "-v"], timeout=5)
    rows = [x.strip() for x in (out or err or "").splitlines() if x.strip()]
    text = rows[0][:40] if rows else ""
    _frp_ver_cache[key] = text
    return text


def frp_status(node_id=None):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    nid = node["id"]
    _frp_reap(nid)
    binp, _, _ = _frp_cfg_paths()
    pid = _frp_pid(node)
    st = _read_json(_frp_state_path(nid), {}) if pid else {}
    try:
        started_ts = float((st or {}).get("started_ts") or 0)
    except (TypeError, ValueError):
        started_ts = 0
    uptime = int(time.time() - started_ts) if pid and started_ts else 0
    cfgp = node["config"]
    try:
        cst = os.stat(cfgp)
        cfg_info = {"path": cfgp, "exists": True, "size": cst.st_size,
                    "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(cst.st_mtime))}
    except OSError:
        cfg_info = {"path": cfgp, "exists": False, "size": 0, "mtime": ""}
    bin_exists = os.path.isfile(binp)
    bin_exec = bin_exists and os.access(binp, os.X_OK)
    return {
        "ok": True,
        "id": nid,
        "name": node["name"],
        "format": node["format"],
        "running": bool(pid),
        "pid": pid or 0,
        "started_at": ((st or {}).get("started_at") or "") if pid else "",
        "uptime_seconds": uptime,
        "binary": {"path": binp, "exists": bin_exists, "executable": bin_exec,
                   "version": _frp_version(binp) if bin_exec else ""},
        "config": cfg_info,
        "log_path": node["log"],
        "created_at": node.get("created_at") or "",
    }


def frp_nodes_status():
    nodes = _frp_nodes_load()
    items = []
    for n in nodes:
        s = frp_status(n["id"])
        if s.get("ok"):
            items.append(s)
    return {"ok": True, "nodes": items, "total": len(items),
            "running": sum(1 for x in items if x.get("running"))}


def frp_log(node_id=None, lines=120):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    try:
        lines = int(lines)
    except (TypeError, ValueError):
        lines = 120
    lines = max(10, min(FRP_LOG_LINES_MAX, lines))
    logp = node["log"]
    if not os.path.isfile(logp):
        return {"ok": True, "id": node["id"], "logs": "", "path": logp}
    return {"ok": True, "id": node["id"], "logs": _tail_text(logp, lines=lines), "path": logp}


def frp_config_get(node_id=None):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    cfgp = node["config"]
    info = {"ok": True, "id": node["id"], "name": node["name"], "format": node["format"],
            "path": cfgp, "exists": False, "content": "", "size": 0, "mtime": ""}
    try:
        st = os.stat(cfgp)
    except OSError:
        return info
    if st.st_size > FRP_CONFIG_MAX:
        return {"ok": False, "error": "配置文件过大（%d 字节，上限 %d）" % (st.st_size, FRP_CONFIG_MAX), "path": cfgp}
    try:
        with open(cfgp, "r", encoding="utf-8", errors="replace") as f:
            text = f.read(FRP_CONFIG_MAX)
    except OSError as e:
        return {"ok": False, "error": "读取配置文件失败：%s" % e, "path": cfgp}
    info.update({"exists": True, "content": text, "size": st.st_size,
                 "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
    return info


def frp_config_save(content, node_id=None):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    nid = node["id"]
    fmt = node["format"]
    cfgp = node["config"]
    binp, _, _ = _frp_cfg_paths()
    if not isinstance(content, str):
        return {"ok": False, "error": "配置内容格式错误"}
    if not content.strip():
        return {"ok": False, "error": "配置内容不能为空"}
    data = content.replace("\r\n", "\n").encode("utf-8")
    if len(data) > FRP_CONFIG_MAX:
        return {"ok": False, "error": "配置过大（%d 字节，上限 %d）" % (len(data), FRP_CONFIG_MAX)}
    parent = os.path.dirname(cfgp) or "/"
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as e:
        return {"ok": False, "error": "创建配置目录失败：%s" % e}
    ext = FRP_EXT.get(fmt, "toml")
    tmp = os.path.join(parent, ".%s.verify-%d.%s" % (os.path.basename(cfgp), os.getpid(), ext))
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
    except OSError as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "error": "写入临时文件失败：%s" % e}
    verified = None
    if os.path.isfile(binp) and os.access(binp, os.X_OK):
        out, err, rc = run([binp, "verify", "-c", tmp], timeout=8)
        if rc != 0:
            try:
                os.remove(tmp)
            except OSError:
                pass
            detail = ((err or "") + "\n" + (out or "")).strip()[:500]
            return {"ok": False, "error": "配置校验未通过：%s" % (detail or "frpc verify 失败")}
        verified = True
    try:
        if os.path.isfile(cfgp):
            shutil.copy2(cfgp, cfgp + ".bak")
        os.replace(tmp, cfgp)
        os.chmod(cfgp, 0o600)
    except OSError as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "error": "保存配置文件失败：%s" % e}
    restart_hint = "配置已保存，重启 frpc 后生效" if _frp_pid(node) else "配置已保存"
    return {"ok": True, "message": restart_hint, "id": nid, "path": cfgp, "size": len(data), "verified": bool(verified)}


def frp_start(node_id=None):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    nid = node["id"]
    _frp_reap(nid)
    binp, _, _ = _frp_cfg_paths()
    cfgp = node["config"]
    logp = node["log"]
    pid = _frp_pid(node)
    if pid:
        res = frp_status(nid)
        res["message"] = "frpc 已在运行（PID %d）" % pid
        return res
    if not os.path.isfile(binp):
        return {"ok": False, "error": "未找到 frpc 可执行文件：%s（请先安装 frpc，或在 config.json 配置 frpc_bin）" % binp}
    if not os.access(binp, os.X_OK):
        return {"ok": False, "error": "frpc 没有执行权限：%s" % binp}
    if not os.path.isfile(cfgp):
        return {"ok": False, "error": "配置文件不存在：%s（请先在下方编辑并保存 frpc 配置）" % cfgp}
    log_parent = os.path.dirname(logp) or "/"
    try:
        os.makedirs(log_parent, exist_ok=True)
    except OSError:
        pass
    try:
        logfh = open(logp, "ab")
    except OSError as e:
        return {"ok": False, "error": "无法打开日志文件 %s：%s" % (logp, e)}
    try:
        logfh.write(("\n[%s] ---- 启动 frpc（%s）：%s -c %s ----\n" % (_now(), node["name"], binp, cfgp)).encode("utf-8"))
        logfh.flush()
        proc = subprocess.Popen(
            [binp, "-c", cfgp], stdin=subprocess.DEVNULL, stdout=logfh, stderr=subprocess.STDOUT,
            cwd=os.path.dirname(cfgp) or "/", start_new_session=True, close_fds=True,
        )
    except OSError as e:
        return {"ok": False, "error": "启动 frpc 失败：%s" % e}
    finally:
        try:
            logfh.close()
        except OSError:
            pass
    _frp_procs[nid] = proc
    _write_json(_frp_state_path(nid), {"pid": proc.pid, "started_at": _now(), "started_ts": time.time(),
                                       "binary": binp, "config": cfgp, "name": node["name"]})
    time.sleep(0.6)
    if proc.poll() is not None:
        _frp_clear_state(nid)
        _frp_procs.pop(nid, None)
        tail = _tail_text(logp, max_bytes=8192, lines=12)
        return {"ok": False, "error": "frpc 启动后立即退出（退出码 %s）\n%s" % (proc.returncode, tail)}
    res = frp_status(nid)
    res["message"] = "frpc 已启动（PID %d）" % proc.pid
    return res


def frp_stop(node_id=None):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    nid = node["id"]
    pid = _frp_pid(node)
    if not pid:
        _frp_clear_state(nid)
        res = frp_status(nid)
        res["message"] = "frpc 未在运行"
        return res
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    deadline = time.time() + 6
    while time.time() < deadline:
        if not _proc_alive(pid):
            break
        time.sleep(0.2)
    if _proc_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.3)
    deadline = time.time() + 2
    while time.time() < deadline:
        _frp_reap(nid)
        if nid not in _frp_procs:
            break
        time.sleep(0.1)
    _frp_clear_state(nid)
    res = frp_status(nid)
    res["message"] = "frpc 已停止"
    return res


def frp_action(action, node_id=None):
    action = str(action or "").strip().lower()
    if not _frp_node(node_id):
        return {"ok": False, "error": "节点不存在"}
    if action == "start":
        return frp_start(node_id)
    if action == "stop":
        return frp_stop(node_id)
    if action == "restart":
        frp_stop(node_id)
        return frp_start(node_id)
    return {"ok": False, "error": "不支持的操作：%s" % action}


def frp_node_create(name, fmt="toml"):
    name = str(name or "").strip()
    fmt = str(fmt or "toml").strip().lower()
    if fmt not in FRP_FORMATS:
        return {"ok": False, "error": "不支持的配置格式（可选：toml / ini / json / yaml）"}
    if not name or len(name) > 40:
        return {"ok": False, "error": "节点名称长度需在 1~40 个字符之间"}
    nodes = _frp_nodes_load()
    if any(n["name"] == name for n in nodes):
        return {"ok": False, "error": "节点名称已存在"}
    nid = "n" + secrets.token_hex(3)
    while any(n["id"] == nid for n in nodes):
        nid = "n" + secrets.token_hex(3)
    _, cfgp, logp = _frp_cfg_paths()
    cfg_dir = os.path.dirname(cfgp) or "/etc/ayane-frpc"
    log_dir = os.path.dirname(logp) or "/var/log"
    ext = FRP_EXT[fmt]
    path = os.path.join(cfg_dir, "nodes", "%s.%s" % (nid, ext))
    log_path = os.path.join(log_dir, "ayane-frpc-%s.log" % nid)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = _frp_templates()[fmt].replace("\r\n", "\n").encode("utf-8")
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, 0o600)
    except OSError as e:
        return {"ok": False, "error": "创建节点配置文件失败：%s" % e}
    node = {"id": nid, "name": name, "format": fmt, "config": path, "log": log_path, "created_at": _now()}
    nodes.append(node)
    _frp_nodes_save(nodes)
    res = frp_status(nid)
    res["message"] = "节点「%s」已创建" % name
    return res


def frp_node_delete(node_id):
    node = _frp_node(node_id)
    if not node:
        return {"ok": False, "error": "节点不存在"}
    if node["id"] == "default":
        return {"ok": False, "error": "默认节点不能删除"}
    frp_stop(node["id"])
    nodes = [n for n in _frp_nodes_load() if n["id"] != node["id"]]
    _frp_nodes_save(nodes)
    for p in (node["config"], node["config"] + ".bak", node["log"]):
        try:
            os.remove(p)
        except OSError:
            pass
    _frp_clear_state(node["id"])
    _frp_procs.pop(node["id"], None)
    return {"ok": True, "id": node["id"], "message": "节点「%s」已删除" % node["name"]}


# ---------------------------------------------------------------- 恶意脚本守护 (ayane-script-guard)

GUARD_DEFAULT_SCRIPT = "/usr/local/sbin/ayane-script-guard.py"
GUARD_DEFAULT_CONFIG = "/etc/ayane-script-guard/config.json"


def _guard_paths():
    def pick(key, default):
        v = _CFG.get(key)
        return v.strip() if isinstance(v, str) and v.strip() else default
    script = pick("guard_script", GUARD_DEFAULT_SCRIPT)
    cfg_path = pick("guard_config", GUARD_DEFAULT_CONFIG)
    cfg = _read_json(cfg_path, {})
    if not isinstance(cfg, dict):
        cfg = {}
    state_dir = cfg.get("state_dir") or "/var/lib/ayane-script-guard"
    log_dir = cfg.get("log_dir") or "/var/log/ayane-script-guard"
    q_dir = cfg.get("quarantine_dir") or os.path.join(state_dir, "quarantine")
    return script, cfg_path, cfg, state_dir, log_dir, q_dir


def _svc_state(name):
    out, _, rc = run(["systemctl", "is-active", name], timeout=5)
    text = (out or "").strip()
    return text if text else ("active" if rc == 0 else "unknown")


def _svc_enabled(name):
    out, _, _ = run(["systemctl", "is-enabled", name], timeout=5)
    return (out or "").strip()


def _tail_jsonl(path, limit=100):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 100
    limit = max(1, min(500, limit))
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 1024 * 1024))
            data = f.read()
    except OSError:
        return []
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out[-limit:][::-1]


def guard_status():
    script, cfg_path, cfg, state_dir, log_dir, q_dir = _guard_paths()
    st = _read_json(os.path.join(state_dir, "status.json"), {})
    if not isinstance(st, dict):
        st = {}
    alerts_total = 0
    try:
        with open(os.path.join(log_dir, "alerts.jsonl"), "r", encoding="utf-8") as f:
            alerts_total = sum(1 for _ in f)
    except OSError:
        pass
    q_count = 0
    try:
        with open(os.path.join(q_dir, "manifest.jsonl"), "r", encoding="utf-8") as f:
            q_count = sum(1 for _ in f)
    except OSError:
        pass
    clam_log = "/var/log/ayane-clamav/scan.log"
    clam_tail = _tail_text(clam_log, max_bytes=4096, lines=8) if os.path.isfile(clam_log) else ""
    return {
        "ok": True,
        "version": st.get("version") or "",
        "service": _svc_state("ayane-script-guard"),
        "service_enabled": _svc_enabled("ayane-script-guard"),
        "ts": st.get("ts") or "",
        "duration_ms": st.get("duration_ms") or 0,
        "interval": st.get("interval") or cfg.get("interval") or 60,
        "alerts_total": alerts_total,
        "quarantine_total": q_count,
        "last_cycle": st.get("last_cycle") or {},
        "watch_dirs": st.get("watch_dirs") or cfg.get("watch_dirs") or [],
        "tmp_dirs": st.get("tmp_dirs") or cfg.get("tmp_dirs") or [],
        "auto_quarantine": bool(cfg.get("auto_quarantine", True)),
        "script": script,
        "config": cfg_path,
        "script_exists": os.path.isfile(script),
        "freshclam": _svc_state("clamav-freshclam"),
        "clamav_daemon": _svc_state("clamav-daemon"),
        "clamav_last_scan": clam_tail,
    }


def guard_alerts(limit=100):
    _, _, _, _, log_dir, _ = _guard_paths()
    items = _tail_jsonl(os.path.join(log_dir, "alerts.jsonl"), limit)
    return {"ok": True, "items": items, "total": len(items)}


def guard_quarantine(limit=100):
    _, _, _, _, _, q_dir = _guard_paths()
    items = _tail_jsonl(os.path.join(q_dir, "manifest.jsonl"), limit)
    return {"ok": True, "items": items, "total": len(items)}


def guard_scan():
    script, cfg_path, _, _, _, _ = _guard_paths()
    if not os.path.isfile(script):
        return {"ok": False, "error": "未找到守护脚本：%s" % script}
    out, err, rc = run(["python3", script, "--once", "--json", "--config", cfg_path], timeout=240)
    data = None
    for line in reversed((out or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
                break
            except ValueError:
                continue
    if rc != 0 or data is None:
        detail = ((err or "") + " " + (out or "")).strip()[:400]
        return {"ok": False, "error": "扫描失败：%s" % (detail or ("退出码 %d" % rc))}
    new_alerts = data.get("new_alerts") or []
    return {"ok": True, "result": data, "new_alerts": new_alerts,
            "message": "扫描完成：用时 %sms，新增告警 %d 条，隔离 %d 个文件" % (data.get("duration_ms", 0), len(new_alerts), data.get("quarantined", 0))}


def guard_clear():
    _, _, _, _, log_dir, _ = _guard_paths()
    path = os.path.join(log_dir, "alerts.jsonl")
    if not os.path.isfile(path):
        return {"ok": True, "message": "没有需要清除的告警"}
    arch = path + ".archived-" + time.strftime("%Y%m%d-%H%M%S")
    try:
        os.replace(path, arch)
    except OSError as e:
        return {"ok": False, "error": "清除告警失败：%s" % e}
    return {"ok": True, "message": "告警记录已清空（已归档到 %s）" % arch}


# ---------------------------------------------------------------- 本地 AI 助手 (llama.cpp OpenAI API)

AI_DEFAULT_BASE = "http://127.0.0.1:8080/v1"
AI_DEFAULT_TIMEOUT = 300
AI_SEARCH_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


def _ai_cfg():
    def pick(key, default):
        v = _CFG.get(key)
        return v.strip() if isinstance(v, str) and v.strip() else default
    try:
        timeout = int(_CFG.get("ai_timeout") or AI_DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout = AI_DEFAULT_TIMEOUT
    try:
        results = int(_CFG.get("ai_search_results") or 5)
    except (TypeError, ValueError):
        results = 5
    try:
        rounds = int(_CFG.get("ai_max_rounds") or 3)
    except (TypeError, ValueError):
        rounds = 3
    return {
        "base_url": pick("ai_base_url", AI_DEFAULT_BASE).rstrip("/"),
        "api_key": _CFG.get("ai_api_key") if isinstance(_CFG.get("ai_api_key"), str) else "",
        "model": pick("ai_model", ""),
        "timeout": max(30, min(1200, timeout)),
        "search_results": max(1, min(10, results)),
        "max_rounds": max(1, min(5, rounds)),
        "cloud_base_url": pick("ai_cloud_base_url", "https://api.deepseek.com").rstrip("/"),
        "cloud_api_key": _CFG.get("ai_cloud_api_key") if isinstance(_CFG.get("ai_cloud_api_key"), str) else "",
    }


def _http_json(url, payload=None, timeout=30, headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "replace")
        return r.status, (json.loads(raw) if raw.strip() else {})


_ai_ctx_cache = {}


def _ai_models(cfg=None):
    cfg = cfg or _ai_cfg()
    headers = {"Authorization": "Bearer " + cfg["api_key"]} if cfg["api_key"] else None
    status, data = _http_json(cfg["base_url"] + "/models", timeout=8, headers=headers)
    ids = []
    for m in (data.get("data") or data.get("models") or []):
        if isinstance(m, dict):
            mid = m.get("id") or m.get("name") or m.get("model") or ""
            if mid:
                ids.append(str(mid))
                try:
                    cl = int(m.get("context_length") or 0)
                except (TypeError, ValueError):
                    cl = 0
                if cl > 0:
                    _ai_ctx_cache[str(mid)] = cl
    return ids


def _ai_model_ctx(cfg, model):
    """本地模型的上下文长度（token）：优先 llama-server /v1/models 的 context_length，其次按名称兜底。"""
    ctx = _ai_ctx_cache.get(model)
    if not ctx:
        try:
            _ai_models(cfg)
        except Exception:  # noqa: BLE001
            pass
        ctx = _ai_ctx_cache.get(model)
    if not ctx and "Ayane-Tiny" in str(model):
        ctx = 256
    try:
        return int(ctx or 0)
    except (TypeError, ValueError):
        return 0


_ai_cloud_cache = {"ts": 0.0, "base": "", "ids": []}


def _ai_cloud_models(cfg):
    key = cfg.get("cloud_api_key") or ""
    if not key:
        return []
    base = cfg.get("cloud_base_url") or "https://api.deepseek.com"
    now = time.time()
    if _ai_cloud_cache.get("base") == base and now - _ai_cloud_cache.get("ts", 0) < 300 and _ai_cloud_cache.get("ids"):
        return list(_ai_cloud_cache["ids"])
    _, data = _http_json(base + "/models", timeout=8, headers={"Authorization": "Bearer " + key})
    ids = []
    for m in (data.get("data") or []):
        if isinstance(m, dict) and m.get("id"):
            ids.append(str(m["id"]))
    _ai_cloud_cache.update({"ts": now, "base": base, "ids": ids})
    return list(ids)


def _ai_resolve(cfg, model):
    """根据模型名选择后端：cloud/<id> → 云端 OpenAI 兼容 API；其余 → 本机 llama-server。"""
    m = str(model or "").strip()
    if m.startswith("cloud/"):
        key = cfg.get("cloud_api_key") or ""
        if not key:
            raise RuntimeError("未配置云端 AI API Key（config.json 的 ai_cloud_api_key）")
        return cfg["cloud_base_url"], key, m[6:], "cloud"
    return cfg["base_url"], cfg["api_key"], m, "local"


def _ai_mask_key(k):
    k = str(k or "")
    if not k:
        return ""
    if len(k) <= 8:
        return "*" * len(k)
    return k[:4] + "****" + k[-4:]


def _write_panel_config(updates):
    """把设置写回面板 config.json（保持原属主与权限），并同步内存 _CFG。"""
    path = os.path.join(BASE_DIR, "config.json")
    st = None
    try:
        st = os.stat(path)
    except OSError:
        pass
    data = _read_json(path, {})
    if not isinstance(data, dict):
        data = {}
    data.update(updates)
    tmp = path + ".tmp-%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    try:
        if st is not None:
            os.chmod(tmp, st.st_mode & 0o777)
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
        else:
            os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    _CFG.clear()
    _CFG.update(data)


def ai_settings_get():
    cfg = _ai_cfg()
    key = cfg.get("cloud_api_key") or ""
    sp = _CFG.get("ai_system_prompt") if isinstance(_CFG.get("ai_system_prompt"), str) else ""
    lkey = cfg.get("api_key") or ""
    return {
        "ok": True,
        "local_base_url": cfg["base_url"],
        "local_key_configured": bool(lkey),
        "local_key_masked": _ai_mask_key(lkey),
        "cloud_base_url": cfg["cloud_base_url"],
        "cloud_key_configured": bool(key),
        "cloud_key_masked": _ai_mask_key(key),
        "model": cfg["model"],
        "system_prompt": sp,
        "timeout": cfg["timeout"],
        "temperature": _CFG.get("ai_temperature"),
        "top_p": _CFG.get("ai_top_p"),
        "max_tokens": _CFG.get("ai_max_tokens"),
        "repeat_penalty": _CFG.get("ai_repeat_penalty"),
        "threads": _CFG.get("ai_threads", 8),
        "ctx_length": _CFG.get("ai_ctx_length", 4096),
        "flash_attn": _CFG.get("ai_flash_attn"),
    }


def ai_settings_save(payload):
    updates = {}
    try:
        if isinstance(payload.get("local_base_url"), str):
            v = payload["local_base_url"].strip().rstrip("/")
            if len(v) > 300 or (v and not re.match(r"^https?://", v, re.I)):
                return {"ok": False, "error": "本地 AI 地址需以 http:// 或 https:// 开头，且不超过 300 字符"}
            updates["ai_base_url"] = v
        if isinstance(payload.get("cloud_base_url"), str):
            v = payload["cloud_base_url"].strip().rstrip("/")
            if len(v) > 300 or (v and not re.match(r"^https?://", v, re.I)):
                return {"ok": False, "error": "云端 API 地址需以 http:// 或 https:// 开头，且不超过 300 字符"}
            updates["ai_cloud_base_url"] = v
        if payload.get("clear_local_api_key") is True:
            updates["ai_api_key"] = ""
        elif isinstance(payload.get("local_api_key"), str) and payload["local_api_key"].strip():
            k = payload["local_api_key"].strip()
            if len(k) > 300 or any(ch.isspace() for ch in k):
                return {"ok": False, "error": "本地 API Key 格式不正确（不能包含空白字符）"}
            updates["ai_api_key"] = k
        if payload.get("clear_api_key") is True:
            updates["ai_cloud_api_key"] = ""
        elif isinstance(payload.get("api_key"), str) and payload["api_key"].strip():
            k = payload["api_key"].strip()
            if len(k) > 300 or any(ch.isspace() for ch in k):
                return {"ok": False, "error": "云端 API Key 格式不正确（不能包含空白字符）"}
            updates["ai_cloud_api_key"] = k
        if isinstance(payload.get("model"), str):
            m = payload["model"].strip()
            if len(m) > 200:
                return {"ok": False, "error": "默认模型名称过长"}
            updates["ai_model"] = m
        if isinstance(payload.get("system_prompt"), str):
            sp = payload["system_prompt"]
            if len(sp) > 8000:
                return {"ok": False, "error": "系统提示词过长（上限 8000 字符）"}
            updates["ai_system_prompt"] = sp.strip()

        def _opt_float(pk, ck, lo, hi, label):
            if pk not in payload:
                return None
            v = payload.get(pk)
            if v is None or (isinstance(v, str) and not v.strip()):
                return (ck, None)
            try:
                fv = float(v)
            except (TypeError, ValueError):
                raise ValueError("%s 必须是数字" % label)
            if fv != fv or fv < lo or fv > hi:
                raise ValueError("%s 超出范围（%s ~ %s）" % (label, lo, hi))
            return (ck, round(fv, 4))

        def _opt_int(pk, ck, lo, hi, label):
            if pk not in payload:
                return None
            v = payload.get(pk)
            if v is None or (isinstance(v, str) and not v.strip()):
                return (ck, None)
            try:
                fv = float(v)
                if fv != int(fv):
                    raise ValueError
                iv = int(fv)
            except (TypeError, ValueError):
                raise ValueError("%s 必须是整数" % label)
            if iv < lo or iv > hi:
                raise ValueError("%s 超出范围（%s ~ %s）" % (label, lo, hi))
            return (ck, iv)

        try:
            for pk, ck, lo, hi, label in (("temperature", "ai_temperature", 0.0, 2.0, "温度"),
                                          ("top_p", "ai_top_p", 0.01, 1.0, "Top-P"),
                                          ("repeat_penalty", "ai_repeat_penalty", 0.5, 2.0, "重复惩罚")):
                r = _opt_float(pk, ck, lo, hi, label)
                if r:
                    updates[r[0]] = r[1]
            for pk, ck, lo, hi, label in (("max_tokens", "ai_max_tokens", 16, 16384, "最大长度"),
                                          ("threads", "ai_threads", 1, 32, "线程数"),
                                          ("ctx_length", "ai_ctx_length", 512, 32768, "上下文长度")):
                r = _opt_int(pk, ck, lo, hi, label)
                if r:
                    updates[r[0]] = r[1]
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        if "flash_attn" in payload:
            fa = payload.get("flash_attn")
            if isinstance(fa, str):
                low = fa.strip().lower()
                fa = True if low in ("on", "true", "1") else (False if low in ("off", "false", "0") else None)
            updates["ai_flash_attn"] = True if fa is True else (False if fa is False else None)
        _server_before = (int(_CFG.get("ai_threads") or 8), int(_CFG.get("ai_ctx_length") or 4096), _CFG.get("ai_flash_attn"))
        if updates:
            _write_panel_config(updates)
            _ai_cloud_cache["ts"] = 0.0
        _server_after = (int(_CFG.get("ai_threads") or 8), int(_CFG.get("ai_ctx_length") or 4096), _CFG.get("ai_flash_attn"))
        _restart_note = ""
        if _server_after != _server_before:
            ok_r, msg_r = _ai_apply_server_params()
            _restart_note = ("；" + msg_r) if ok_r else ("；但" + msg_r)
    except OSError as e:
        return {"ok": False, "error": "保存设置失败：%s" % e}
    res = ai_settings_get()
    res["message"] = "AI 设置已保存" + _restart_note
    return res


def ai_status():
    cfg = _ai_cfg()
    reachable = False
    local_models = []
    err = ""
    try:
        local_models = _ai_models(cfg)
        reachable = True
    except Exception as e:  # noqa: BLE001
        err = str(e)[:200]
    cloud_configured = bool(cfg.get("cloud_api_key"))
    cloud_models = []
    cloud_err = ""
    if cloud_configured:
        try:
            cloud_models = _ai_cloud_models(cfg)
        except Exception as e:  # noqa: BLE001
            cloud_err = str(e)[:200]
    combined = local_models + ["cloud/" + m for m in cloud_models]
    return {
        "ok": True,
        "reachable": reachable,
        "error": err,
        "base_url": cfg["base_url"],
        "model": cfg["model"] or (combined[0] if combined else ""),
        "models": combined,
        "local_models": local_models,
        "cloud_models": cloud_models,
        "cloud": {"configured": cloud_configured, "reachable": (not cloud_err) and (bool(cloud_models) or cloud_configured),
                  "error": cloud_err, "base_url": cfg["cloud_base_url"]},
        "service": _svc_state("ayane-llm"),
        "search_engine": "bing-rss",
        "search_enabled": True,
        "timeout": cfg["timeout"],
    }


def _strip_html(text):
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html_lib.unescape(text)).strip()


_WEATHER_ZH = {
    "sunny": "晴", "clear": "晴", "partly cloudy": "多云", "cloudy": "多云", "overcast": "阴",
    "mist": "薄雾", "fog": "雾", "freezing fog": "冻雾", "patchy rain possible": "局部可能有雨",
    "patchy rain nearby": "周边有零星小雨", "light drizzle": "毛毛雨", "light rain": "小雨",
    "moderate rain": "中雨", "heavy rain": "大雨", "light rain shower": "小阵雨",
    "moderate or heavy rain shower": "中到大阵雨", "thundery outbreaks possible": "可能有雷阵雨",
    "patchy light rain with thunder": "局部雷阵雨", "light snow": "小雪", "moderate snow": "中雪",
    "heavy snow": "大雪", "blizzard": "暴雪", "sleet": "雨夹雪", "haze": "霾",
    "smoky haze": "烟霾", "patchy light drizzle": "零星毛毛雨", "light freezing rain": "小冻雨",
    "moderate or heavy rain with thunder": "中到大雷雨", "patchy light rain": "零星小雨",
}


def _weather_zh(desc):
    d = str(desc or "").strip()
    return _WEATHER_ZH.get(d.lower(), d or "未知")


def _weather_search(q, max_results=5):
    """识别天气类查询并从 wttr.in 取实时天气（失败返回 None 走 Bing）。"""
    s = str(q or "")
    if not re.search(r"天气|气温|温度|下雨|下雪|台风|冷不冷|热不热", s):
        return None
    city = ""
    m = re.search(r"(?:查询|查一下|查查|看看|今天|今日|明天|现在|最近)?\s*([\u4e00-\u9fa5]{2,10}|[A-Za-z][A-Za-z\s]{1,20})\s*(?:今天|今日|明天|现在|最近)?\s*(?:的)?(?:天气|气温|温度|下雨|下雪|冷不冷|热不热)", s)
    if m:
        city = m.group(1).strip()
    if not city:
        m2 = re.search(r"(?:天气|气温|温度)\s*([\u4e00-\u9fa5]{2,10}|[A-Za-z][A-Za-z\s]{1,20})", s)
        if m2:
            city = m2.group(1).strip()
    city = re.sub(r"^(请问|今天|今日|明天|现在|最近|那边|这边|查询|查一下|查查|看看)+", "", city).strip()
    city = re.sub(r"(今天|今日|明天|现在|最近|那边|这边|的)+$", "", city).strip()
    if not city or city in ("怎么样", "如何", "多少", "如何呢", "好不好"):
        return None
    try:
        url = "https://wttr.in/%s?format=j1&lang=zh" % quote(city)
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read(512 * 1024).decode("utf-8", "replace"))
        cc = (data.get("current_condition") or [{}])[0]
        days = data.get("weather") or []
        def _desc(cond):
            lz = cond.get("lang_zh") or []
            if lz and isinstance(lz, list) and lz[0].get("value"):
                return _weather_zh(lz[0]["value"])
            wd = cond.get("weatherDesc") or []
            return _weather_zh(wd[0].get("value") if wd else "")
        cur = _desc(cc)
        parts = ["%s当前天气：%s，气温 %s℃，体感 %s℃，湿度 %s%%，风速 %s km/h" % (
            city, cur, cc.get("temp_C", "?"), cc.get("FeelsLikeC", "?"), cc.get("humidity", "?"), cc.get("windspeedKmph", "?"))]
        if days:
            d0 = days[0]
            parts.append("今天 %s~%s℃" % (d0.get("mintempC", "?"), d0.get("maxtempC", "?")))
            hh0 = d0.get("hourly") or []
            if len(hh0) > 4 and hh0[4].get("weatherDesc"):
                parts.append("白天%s" % _weather_zh((hh0[4].get("weatherDesc") or [{}])[0].get("value")))
        if len(days) > 1:
            d1 = days[1]
            hh = d1.get("hourly") or []
            desc1 = _weather_zh((hh[4].get("weatherDesc") or [{}])[0].get("value")) if len(hh) > 4 and hh[4].get("weatherDesc") else "?"
            parts.append("明天 %s %s~%s℃" % (desc1, d1.get("mintempC", "?"), d1.get("maxtempC", "?")))
        snippet = "；".join(parts) + "。"
        return {"ok": True, "query": q, "engine": "wttr.in", "error": "",
                "results": [{"title": "实时天气：%s（wttr.in）" % city, "url": "https://wttr.in/%s" % quote(city), "snippet": snippet[:500]}]}
    except Exception:  # noqa: BLE001
        return None


def web_search(query, max_results=5):
    q = str(query or "").strip()[:200]
    if not q:
        return {"ok": False, "error": "搜索关键词为空", "query": "", "results": []}
    max_results = max(1, min(10, int(max_results or 5)))
    wx = _weather_search(q, max_results)
    if wx and wx.get("ok"):
        return wx
    url = "https://www.bing.com/search?format=rss&setlang=zh-CN&count=%d&q=%s" % (max_results, quote(q))
    results = []
    last_err = ""
    for attempt_url in (url, "https://cn.bing.com/search?format=rss&setlang=zh-CN&count=%d&q=%s" % (max_results, quote(q))):
        try:
            req = urllib.request.Request(attempt_url, headers={"User-Agent": AI_SEARCH_UA, "Accept": "application/rss+xml, application/xml, text/xml, */*"})
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = r.read(2 * 1024 * 1024)
            root = ET.fromstring(raw)
            items = []
            for it in root.iter("item"):
                title = _strip_html(it.findtext("title") or "")
                link = (it.findtext("link") or "").strip()
                desc = _strip_html(it.findtext("description") or "")
                if link and not link.startswith(("http://", "https://")):
                    continue
                if title or desc:
                    items.append({"title": title[:200], "url": link[:500], "snippet": desc[:500]})
                if len(items) >= max_results:
                    break
            if items:
                results = items
                break
            last_err = "没有搜索到结果"
        except Exception as e:  # noqa: BLE001
            last_err = str(e)[:160]
            continue
    return {"ok": bool(results), "query": q, "engine": "bing-rss", "results": results, "error": "" if results else (last_err or "搜索失败")}


def _ai_extract_reasoning(msg):
    reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
    content = msg.get("content") or ""
    if isinstance(content, list):
        content = "".join(str(x.get("text", "")) for x in content if isinstance(x, dict))
    if not reasoning and " thinking" in content and "<｜end▁of▁thinking｜>" in content:
        parts = re.findall(r"(?s) thinking(.*?)<｜end▁of▁thinking｜>", content)
        reasoning = "\n".join(p.strip() for p in parts if p.strip())
        content = re.sub(r"(?s) thinking.*?<｜end▁of▁thinking｜>", "", content).strip()
    return str(reasoning or "").strip(), str(content or "").strip()


def _ai_num(key, lo, hi):
    """读取数值型 AI 配置；未配置/非法/越界返回 None。"""
    v = _CFG.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if v != v or v < lo or v > hi:
        return None
    return v


def _ai_apply_sampling(body, keep_temperature=False):
    """把面板里自定义的温度 / top-p / 重复惩罚应用到请求体。"""
    if not keep_temperature:
        t = _ai_num("ai_temperature", 0.0, 2.0)
        if t is not None:
            body["temperature"] = float(t)
    tp = _ai_num("ai_top_p", 0.01, 1.0)
    if tp is not None:
        body["top_p"] = float(tp)
    rp = _ai_num("ai_repeat_penalty", 0.5, 2.0)
    if rp is not None:
        body["repeat_penalty"] = float(rp)


def _ai_apply_server_params():
    """把线程数 / 上下文长度 / Flash Attention 写入 systemd override 并重启本地 llama-server。"""
    try:
        threads = int(_ai_num("ai_threads", 1, 32) or 8)
        ctx = int(_ai_num("ai_ctx_length", 512, 32768) or 4096)
        fa = _CFG.get("ai_flash_attn")
        args = ["/opt/ayane-llm/bin/llama-b12377/llama-server",
                "--models-dir", "/opt/ayane-llm/models", "--models-max", "2",
                "-t", str(threads), "-c", str(ctx)]
        if fa is True:
            args += ["--flash-attn", "on"]
        elif fa is False:
            args += ["--flash-attn", "off"]
        args += ["--api-key-file", "/etc/ayane-llm/api_key", "--host", "127.0.0.1", "--port", "8080", "--jinja"]
        d = "/etc/systemd/system/ayane-llm.service.d"
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "override.conf"), "w", encoding="utf-8") as f:
            f.write("# managed by host-monitor AI settings\n[Service]\nExecStart=\nExecStart=" + " ".join(args) + "\n")
        subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=20)
        subprocess.run(["systemctl", "restart", "ayane-llm"], check=True, timeout=30)
        time.sleep(1.5)
        st = subprocess.run(["systemctl", "is-active", "ayane-llm"], capture_output=True, text=True, timeout=10).stdout.strip()
        fa_txt = "on" if fa is True else ("off" if fa is False else "auto")
        return st == "active", "已重启本地 llama-server 应用参数（-t %s，-c %s，flash-attn=%s）" % (threads, ctx, fa_txt)
    except Exception as e:  # noqa: BLE001
        return False, "应用本地服务参数失败：%s" % str(e)[:160]


def _ai_call_model(cfg, base_url, api_key, model, messages, think, provider="local", max_tokens=None, stop=None, temperature=None):
    headers = {"Authorization": "Bearer " + api_key} if api_key else None
    body = {"model": model, "messages": messages, "stream": False}
    if provider == "cloud":
        _umax = _ai_num("ai_max_tokens", 16, 16384)
        body["max_tokens"] = int(max_tokens) if max_tokens else (int(_umax) if _umax else 4096)
        if temperature is not None:
            body["temperature"] = temperature
    else:
        body["temperature"] = temperature if temperature is not None else (0.5 if think else 0.6)
        body["max_tokens"] = int(max_tokens) if max_tokens else (1200 if think else 600)
        if stop:
            body["stop"] = list(stop)
    _ai_apply_sampling(body, keep_temperature=(temperature is not None))
    _, data = _http_json(base_url + "/chat/completions", payload=body, timeout=cfg["timeout"], headers=headers)
    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError("模型没有返回 choices")
    msg = choices[0].get("message") or {}
    reasoning, content = _ai_extract_reasoning(msg)
    return reasoning, content, data.get("usage") or {}


_AI_SMALLTALK = {
    "hi", "hello", "hey", "hiya", "yo", "ok", "okay", "thanks", "thank", "thx", "bye", "goodmorning", "goodnight",
    "test", "ping", "你好", "您好", "嗨", "哈喽", "在吗", "在不在", "在么", "早上好", "上午好", "中午好", "下午好",
    "晚上好", "早安", "晚安", "谢谢", "感谢", "多谢", "再见", "拜拜", "好", "好的", "嗯", "嗯嗯", "哦", "测试",
    "你是谁", "你叫什么", "你叫什么名字", "介绍一下你自己", "你能做什么", "你会做什么", "你是什么模型",
}


def _ai_smalltalk(query):
    """寒暄/身份类短问题：不触发联网搜索与知识库检索，避免塞入无关资料把本地小模型带偏。"""
    s = str(query or "").strip().lower()
    s = re.sub(r"[\s，。！？!?,.~～…、·:：;；\-]+", "", s)
    s = re.sub(r"啊呀呐吧呢了吗嘛哈+$", "", s)
    if not s:
        return True
    if s in _AI_SMALLTALK:
        return True
    if len(s) <= 3 and not re.search(r"[\u4e00-\u9fff]", s):
        return True
    return False


_AI_SEARCH_INTENT = re.compile(
    r"搜索|搜一下|搜下|查一下|查查|上网查|百度|google|必应|bing|新闻|最新|今天|今日|现在|实时|当前|最近|"
    r"天气|气温|汇率|股价|股票|比分|赛程|油价|金价|价格|发布|版本|更新|今年|20[2-3]\d|几点|日期|星期几",
    re.I,
)
_AI_NO_SEARCH = re.compile(
    r"讲.{0,3}(笑话|故事|段子)|写.{0,6}(诗|作文|代码|函数|程序|文案|祝福|文案|小说|总结)|"
    r"翻译|等于几|算一下|计算|解释一下|什么是|是什么|怎么写|怎么理解|举例|列.{0,2}举",
    re.I,
)


def _ai_search_keywords(query):
    """把口语问题提炼成搜索关键词，避免把整句寒暄/疑问词丢给搜索引擎导致乱搜。"""
    s = str(query or "").strip()
    orig = s
    s = re.sub(r"^(请问一下|请问|请帮我|帮我|帮忙|麻烦|我想知道|想知道|告诉我|能不能|可以|你能|你可以|请)+", "", s)
    s = re.sub(r"(搜索一下|搜一下|搜索|查一下|查查|上网查|百度一下|google一下|必应一下|看一下|说说|讲讲|介绍一下|介绍下)", " ", s, flags=re.I)
    s = re.sub(r"[，。！？!?,.~～…；;：:、（）()\"'“”‘’]+", " ", s)
    s = re.sub(r"(怎么样|怎么样呢|是多少|是什么|怎么|如何|为什么|多少|哪些|哪个|哪里|哪儿|吗|呢|啊|呀|吧|的|了|是|我|你|我们|你们|一下|一个|这个|那个|请问)", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = s[:48].strip()
    return s or orig[:48]


def _calc_eval(expr):
    funcs = {"sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan, "asin": math.asin,
             "acos": math.acos, "atan": math.atan, "log": math.log, "log10": math.log10, "ln": math.log,
             "exp": math.exp, "abs": abs, "round": round, "floor": math.floor, "ceil": math.ceil,
             "pow": pow, "fact": math.factorial}
    consts = {"pi": math.pi, "e": math.e}
    node = ast.parse(expr, mode="eval")

    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand)
            if isinstance(n.op, ast.USub):
                return -v
            if isinstance(n.op, ast.UAdd):
                return +v
            raise ValueError("op")
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, ast.Add):
                return a + b
            if isinstance(n.op, ast.Sub):
                return a - b
            if isinstance(n.op, ast.Mult):
                return a * b
            if isinstance(n.op, ast.Div):
                return a / b
            if isinstance(n.op, ast.FloorDiv):
                return a // b
            if isinstance(n.op, ast.Mod):
                return a % b
            if isinstance(n.op, ast.Pow):
                if abs(b) > 10000:
                    raise ValueError("too big")
                return a ** b
            raise ValueError("op")
        if isinstance(n, ast.Name) and n.id in consts:
            return consts[n.id]
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in funcs and not n.keywords:
            args = [ev(a) for a in n.args]
            if len(args) > 2:
                raise ValueError("args")
            return funcs[n.func.id](*args)
        raise ValueError("unsupported")

    return ev(node)


def _ai_calc(query):
    """安全计算器：解析纯算式/中文计算题，返回 {"expr","result"}；不是纯计算返回 None。"""
    s = str(query or "").strip()
    if not s:
        return None
    t = s.replace("×", "*").replace("÷", "/").replace("－", "-").replace("＋", "+").replace("（", "(").replace("）", ")").replace("^", "**")
    t = re.sub(r"等于(几|多少|什么)?[？?。!！\s]*$", "", t)
    t = re.sub(r"(请问)?(是)?(多少|几)[？?。!！\s]*$", "", t)
    t = re.sub(r"^(请问|请|帮我|麻烦|帮忙)?\s*(计算一下|计算|算一下|算算|求一下|求|解)\s*", "", t)
    t = re.sub(r"([0-9.]+)\s*的\s*([0-9]+)\s*次方", r"\1**\2", t)
    t = re.sub(r"([0-9.]+)\s*的平方", r"\1**2", t)
    t = re.sub(r"([0-9.]+)\s*的立方", r"\1**3", t)
    t = re.sub(r"根号\s*([0-9.]+)", r"sqrt(\1)", t)
    t = t.strip(" ？?。!！,，")
    if not re.search(r"\d", t) or len(t) > 120:
        return None
    if not re.fullmatch(r"[0-9a-zA-Z_\.\s\+\-\*/%\(\)**,]+", t):
        return None
    if not re.search(r"[\+\-\*/%]|sqrt|sin|cos|tan|log|ln|exp|pow|abs|round|floor|ceil|fact|\*\*", t):
        return None
    try:
        val = _calc_eval(t)
    except Exception:  # noqa: BLE001
        return None
    if isinstance(val, complex) or isinstance(val, bool) or val is None:
        return None
    if isinstance(val, float):
        if val != val or val in (float("inf"), float("-inf")):
            return None
        if abs(val - round(val)) < 1e-9:
            val_s = str(int(round(val)))
        else:
            val_s = "%.10g" % val
    else:
        val_s = str(val)
    return {"expr": t, "result": val_s}


def _ai_realtime(query):
    """时间/日期/星期类问题直接由服务器时钟给出北京时间，避免模型瞎猜。"""
    s = str(query or "").strip()
    if not s:
        return ""
    now = datetime.now(timezone(timedelta(hours=8)))
    wd = "一二三四五六日"[now.weekday()]
    if re.search(r"(几点|几时|什么时间|现在时间|当前时间|现在几点|今天时间)", s):
        return now.strftime("%Y-%m-%d %H:%M:%S") + "（北京时间 UTC+8，星期" + wd + "）"
    if re.search(r"(今天|今日|现在|当前).*(几号|日期|星期几|周几|哪一天|什么日子|几月几号)|^(今天|今日)?(几号|几月几号|星期几|周几|日期)$|今天几号|今天星期几|今天周几", s):
        return now.strftime("%Y年%m月%d日 %H:%M") + "（北京时间 UTC+8，星期" + wd + "）"
    return ""


_AI_CODE_RE = re.compile(
    r"代码|编程|函数|脚本|程序|项目|开发|实现|报错|异常|debug|bug|修复|重构|接口|api|框架|算法|数据结构|"
    r"单元测试|python|javascript|typescript|java|golang|c\+\+|rust|react|vue|sql|docker|git|正则|shell|bash|"
    r"爬虫|多线程|并发|优化性能|设计模式|后端|前端|数据库设计|写.{0,6}(个|一个).{0,10}(程序|工具|类|模块|组件|服务|网站|应用)",
    re.I,
)
_AI_REASON_RE = re.compile(r"推理|证明|逻辑|解方程|方程|概率|数列|排列|组合|奥数|次方|平方|立方|根号|"
                           r"计算|等于几|等于多少|乘以|除以|加上|减去|求.{0,8}(面积|体积|速度|概率|解|值)|分析一下|比较.{0,12}(优缺点|区别)|优缺点")
_AI_KNOW_RE = re.compile(r"什么是|是什么|介绍一下|解释一下|解释|原理|百科|历史|科普|为什么|区别|对比|比较|"
                         r"定义|概念|是谁|哪里|哪一年|何时|怎么回事|有什么影响|有什么用|怎么形成|如何工作")
_AI_WRITE_RE = re.compile(r"翻译|改写|润色|总结一下|写.{0,6}(文章|作文|诗|故事|报告|文案|邮件|方案|计划|简历|演讲稿)")
_AI_PUZZLE_RE = re.compile(r"脑筋急转弯|谜语|推理题|逻辑题|智力题|找规律|思考题")


def _ai_complex(query):
    """判断问题是否属于需要更强模型的知识百科/推理计算/编程项目/写作类（用于本地模型自动云增强）。"""
    s = str(query or "").strip()
    if _ai_smalltalk(s) or len(s) < 5:
        return False
    if re.search(r"数据库备份|nginx|frp|监控面板|漏洞预警|服务器|备份恢复|运维", s, re.I) and not _AI_CODE_RE.search(s):
        # 本地知识库能答的运维问题优先本地 + RAG
        return False
    if _AI_CODE_RE.search(s) or _AI_REASON_RE.search(s) or _AI_KNOW_RE.search(s) or _AI_WRITE_RE.search(s) or _AI_PUZZLE_RE.search(s):
        return True
    return False


def _ai_direct_answer(query):
    """纯时间/日期/纯算式问题直接由程序给出精确答案，不经过模型，避免小模型算错或改日期。"""
    s = str(query or "").strip()
    if not s:
        return ""
    rt = _ai_realtime(s)
    if rt:
        rest = re.sub(r"(请问|请|告诉我|现在|当前|目前|今天|今日|的|是|了|吗|呢|吧|啊|一下|时间|日期|几点|几时|什么|几号|几月几号|星期几|周几|哪一天|什么日子|哪年|今年|[？?。!！,，\s])", "", s)
        if not rest:
            if re.search(r"几点|几时|什么时间|时间", s):
                return "现在是北京时间 %s。" % rt.split("（")[0].strip()
            return "今天是 %s。" % rt
    c = _ai_calc(s)
    if c:
        return "%s = %s" % (c["expr"].replace("**", "^"), c["result"])
    return ""


def _ai_need_web_search(query):
    """只有确实需要外部/实时信息时才自动联网搜索；闲聊、创作、编程、概念解释等自足问题不搜，避免乱搜干扰回答。"""
    s = str(query or "").strip()
    if _ai_smalltalk(s) or len(s) < 4:
        return False
    if _AI_NO_SEARCH.search(s):
        return False
    return bool(_AI_SEARCH_INTENT.search(s))


def _fit_local_convo(convo, model_ctx, want, k=1.5):
    """把本地模型的对话裁剪到上下文预算内（Qwen BPE 中文约 0.6~1 token/字，k=1.5 留足余量），返回安全的 max_tokens。"""
    want = int(max(64, min(int(want or 384), model_ctx // 2, 1024)))

    def _est(msgs):
        return int(sum(len(m.get("content") or "") for m in msgs) * k + len(msgs) * 12)

    target = max(96, model_ctx - want - 24)
    while len(convo) > 2 and _est(convo) > target:
        del convo[1]
    if _est(convo) > target and convo:
        over = _est(convo) - target
        last = convo[-1]
        last["content"] = (last.get("content") or "")[:max(24, len(last.get("content") or "") - int(over / k) - 8)]
    if _est(convo) > target and convo and convo[0].get("role") == "system":
        over = _est(convo) - target
        convo[0]["content"] = (convo[0].get("content") or "")[:max(0, len(convo[0].get("content") or "") - int(over / k) - 8)]
        if not convo[0]["content"]:
            del convo[0]
    return max(32, min(want, model_ctx - _est(convo) - 12))


def ai_chat(payload):
    cfg = _ai_cfg()
    raw_msgs = payload.get("messages")
    if not isinstance(raw_msgs, list) or not raw_msgs:
        return {"ok": False, "error": "messages 不能为空"}
    messages = []
    for m in raw_msgs[-20:]:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "user")
        if role not in ("user", "assistant"):
            continue
        content = str(m.get("content") or "")[:8000]
        if content.strip():
            messages.append({"role": role, "content": content})
    if not messages:
        return {"ok": False, "error": "没有有效的对话内容"}
    think = bool(payload.get("think", True))
    search = bool(payload.get("search", True))
    model = str(payload.get("model") or cfg["model"] or "").strip()
    if not model:
        try:
            ids = _ai_models(cfg)
            model = ids[0] if ids else "local"
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": "无法连接本地 AI 服务（%s）：%s" % (cfg["base_url"], str(e)[:160])}
    try:
        base_url, api_key, real_model, provider = _ai_resolve(cfg, model)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:200]}
    _dans = _ai_direct_answer(messages[-1]["content"])
    if _dans:
        return {"ok": True, "reply": _dans, "reasoning": "", "searches": [], "rag_sources": [], "model": model,
                "provider": provider, "effective_model": real_model, "enhanced": False, "elapsed_ms": 0,
                "stats": {"tokens": 0, "seconds": 0.0, "tps": 0.0, "prompt_tokens": 0}, "usage": {}}
    enhanced = False
    if provider == "local" and bool(payload.get("enhance", False)) and cfg.get("cloud_api_key") and _ai_complex(messages[-1]["content"]):
        try:
            base_url, api_key, real_model, provider = _ai_resolve(cfg, "cloud/deepseek-flash")
            enhanced = True
        except Exception:  # noqa: BLE001
            pass
    model_ctx = _ai_model_ctx(cfg, real_model) if provider == "local" else 0
    small_ctx = 0 < model_ctx <= 1024
    if provider == "local":
        _ctx_cap = int(_ai_num("ai_ctx_length", 512, 32768) or 4096)
        if not model_ctx or model_ctx > _ctx_cap:
            model_ctx = _ctx_cap
    _custom_sp = _CFG.get("ai_system_prompt") if isinstance(_CFG.get("ai_system_prompt"), str) else ""
    if provider == "local":
        if small_ctx:
            # 极小上下文模型（如 Ayane-Tiny 256 tokens）：不带系统提示，只保留最后一句用户输入并保守截断，避免 400 超长
            sys_prompt = ""
        else:
            # 本地小模型难以遵循 [[SEARCH]] 工具协议；联网搜索改为后端预搜索后把精简参考资料放进系统提示词
            sys_prompt = _custom_sp.strip() or "你是「宿主机资源监控」内置的 AI 助手，请用中文简洁准确地回答用户问题。"
            if search:
                sys_prompt += "\n下面会附带联网搜索的参考资料；请主要依据资料简要作答，不要输出任何搜索指令，也不要重复用户的问题。"
            else:
                sys_prompt += "\n当前未开启联网搜索，请直接根据已有知识回答。"
    else:
        sys_prompt = _custom_sp.strip() or (
            "你是「宿主机资源监控」运维面板内置的 AI 助手。"
            "请用中文简洁准确地回答用户问题，必要时分点说明；给出服务器命令时务必谨慎并说明风险。"
        )
        if search:
            sys_prompt += (
                "\n你可以联网搜索：当你需要实时或未知信息时，只输出一行搜索指令，格式严格为 [[SEARCH: 搜索关键词]]，"
                "不要额外解释；系统会把搜索结果发给你，你再据此回答。不需要搜索时直接回答，不要输出 [[SEARCH]]。"
            )
        else:
            sys_prompt += "\n当前未开启联网搜索，请直接根据已有知识回答，不要输出 [[SEARCH]]。"
    if think and not small_ctx:
        sys_prompt += "\n深度思考模式：先简要推理再给出最终答案，回答保持简洁。"
    if not small_ctx:
        _calc = _ai_calc(messages[-1]["content"])
        if _calc:
            sys_prompt += "\n\n【计算器精确结果】%s = %s。回答计算问题时必须直接使用这个精确结果，不要自行心算。" % (_calc["expr"], _calc["result"])
        _rt = _ai_realtime(messages[-1]["content"])
        if _rt:
            sys_prompt += "\n\n【当前时间】%s。回答时间/日期/星期问题时以此为准，不要猜测。" % _rt
    if small_ctx:
        last_user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        budget = max(8, min(40, int((model_ctx - 110) / 3.0) - len(sys_prompt) - 8))
        messages = [{"role": "user", "content": last_user[:budget]}]
    convo = ([{"role": "system", "content": sys_prompt}] if sys_prompt else []) + messages
    gen_max = None
    if small_ctx:
        # 按最坏情况 3 token/字符（UTF-8 中文逐字节级 BPE）估算，确保不超上下文
        est_tok = int((len(sys_prompt) + 18 + sum(len(m["content"]) for m in messages)) * 3.0)
        gen_max = max(8, min(120, model_ctx - est_tok - 6))
    skip_retrieval = _ai_smalltalk(messages[-1]["content"])
    need_search = _ai_need_web_search(messages[-1]["content"])
    t0 = time.time()
    searches = []
    reasoning_parts = []
    usage_total = {}
    final_reply = ""
    first_tok_t = None
    tok_counter = 0
    rounds = cfg["max_rounds"] if (search and provider == "cloud" and not small_ctx and not skip_retrieval) else 0
    if search and not small_ctx and not skip_retrieval and need_search:
        q0 = _ai_search_keywords(messages[-1]["content"])
        res0 = web_search(q0, cfg["search_results"])
        searches.append(res0)
        if res0.get("results"):
            if provider == "local":
                clines = ["【联网搜索参考资料：%s】" % q0]
                for i, it in enumerate(res0["results"][:4], 1):
                    clines.append("%d. %s：%s" % (i, (it.get("title") or "")[:60], (it.get("snippet") or "")[:160]))
                sys_prompt += "\n\n" + "\n".join(clines)
                convo[0]["content"] = sys_prompt
            else:
                slines = ["【自动联网搜索：%s】" % q0]
                for i, it in enumerate(res0["results"], 1):
                    slines.append("%d. %s\n   %s\n   %s" % (i, it["title"], it["url"], it["snippet"]))
                convo.append({"role": "user", "content": "系统已自动执行联网搜索，结果如下：\n\n" + "\n".join(slines) +
                              "\n\n请基于以上搜索结果回答我上面的问题；如仍需更多信息可输出 [[SEARCH: 关键词]]，否则直接给出最终回答（不要输出 [[SEARCH]]）。"})
    rag_sources = []
    if bool(payload.get("rag", False)) and not small_ctx and not skip_retrieval:
        try:
            rag_sources = rag_search(messages[-1]["content"], 5 if provider == "local" else 6)
        except Exception:  # noqa: BLE001
            rag_sources = []
        if rag_sources:
            rk_text = 380 if provider == "local" else 500
            rlines = ["【知识库参考资料（来自本机文档，可引用）】"]
            for i, r in enumerate(rag_sources, 1):
                rlines.append("[%d] %s（%s）：%s" % (i, r.get("title") or "", r.get("src") or "", (r.get("text") or "")[:rk_text].replace("\n", " ")))
            sys_prompt += "\n\n请优先依据下面的参考资料准确回答，并尽量注明参考编号 [n]；如果资料没有提到相关内容，请明确说明资料未提及，不要编造。\n" + "\n".join(rlines)
            convo[0]["content"] = sys_prompt
    if provider == "local" and not small_ctx:
        _umax = _ai_num("ai_max_tokens", 16, 16384)
        gen_max = _fit_local_convo(convo, model_ctx, gen_max or _umax or (512 if think else 384))
    for rnd in range(rounds + 1):
        try:
            reasoning, content, usage = _ai_call_model(cfg, base_url, api_key, real_model, convo, think, provider, max_tokens=gen_max,
                                                        stop=(["\n\nuser:", "\nuser:"] if small_ctx else None),
                                                        temperature=(0.2 if small_ctx else None))
        except Exception as e:  # noqa: BLE001
            detail = str(e)[:200]
            if "timed out" in detail.lower() or "timeout" in detail.lower():
                detail = "请求超时（%ss）" % cfg["timeout"]
            return {"ok": False, "error": "模型调用失败：%s" % detail}
        if reasoning:
            reasoning_parts.append(reasoning)
        if usage:
            for k, v in usage.items():
                if isinstance(v, int):
                    usage_total[k] = usage_total.get(k, 0) + v
        queries = re.findall(r"\[\[\s*SEARCH\s*[:：]\s*([^\]\n]{1,120})\]\]", content, re.I)
        if search and rnd < rounds and queries:
            convo.append({"role": "assistant", "content": content})
            blocks = []
            for q in [_ai_search_keywords(x) for x in queries[:2]]:
                res = web_search(q, cfg["search_results"])
                searches.append(res)
                if res.get("results"):
                    lines = ["【搜索：%s】" % q]
                    for i, it in enumerate(res["results"], 1):
                        lines.append("%d. %s\n   %s\n   %s" % (i, it["title"], it["url"], it["snippet"]))
                    blocks.append("\n".join(lines))
                else:
                    blocks.append("【搜索：%s】未找到结果（%s）" % (q, res.get("error") or ""))
            convo.append({"role": "user", "content": "系统已执行联网搜索，结果如下：\n\n" + "\n\n".join(blocks) +
                          "\n\n请基于以上搜索结果回答我最初的问题；若还需要更多信息可继续输出 [[SEARCH: 关键词]]，否则直接给出最终回答（不要再输出 [[SEARCH]]）。"})
            continue
        final_reply = re.sub(r"\[\[\s*SEARCH\s*[:：][^\]]*\]\]", "", content, flags=re.I).strip()
        if final_reply or reasoning:
            break
    if not final_reply:
        final_reply = "（模型没有返回内容，请重试或换一种问法）"
    _tokens = int(usage_total.get("completion_tokens") or 0)
    _secs = max(0.01, time.time() - t0)
    _stats = {"tokens": _tokens, "seconds": round(_secs, 2),
              "tps": round(_tokens / _secs, 1) if _tokens else 0.0,
              "prompt_tokens": int(usage_total.get("prompt_tokens") or 0)}
    return {
        "ok": True,
        "reply": final_reply,
        "reasoning": "\n\n".join(p for p in reasoning_parts if p),
        "searches": [{"query": s.get("query", ""), "ok": s.get("ok", False), "results": (s.get("results") or [])[:6]} for s in searches],
        "rag_sources": rag_sources,
        "model": model,
        "provider": provider,
        "effective_model": real_model,
        "enhanced": enhanced,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "stats": _stats,
        "usage": usage_total,
    }



def ai_chat_stream(payload):
    """SSE 流式对话生成器：依次 yield 事件 dict（type: status/search/reasoning/content/new_round/error/done）。"""
    cfg = _ai_cfg()
    raw_msgs = payload.get("messages")
    if not isinstance(raw_msgs, list) or not raw_msgs:
        yield {"type": "error", "error": "messages 不能为空"}
        return
    messages = []
    for m in raw_msgs[-20:]:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "user")
        if role not in ("user", "assistant"):
            continue
        content = str(m.get("content") or "")[:8000]
        if content.strip():
            messages.append({"role": role, "content": content})
    if not messages:
        yield {"type": "error", "error": "没有有效的对话内容"}
        return
    think = bool(payload.get("think", True))
    search = bool(payload.get("search", True))
    model = str(payload.get("model") or cfg["model"] or "").strip()
    if not model:
        try:
            ids = _ai_models(cfg)
            model = ids[0] if ids else "local"
        except Exception as e:  # noqa: BLE001
            yield {"type": "error", "error": "无法连接本地 AI 服务（%s）：%s" % (cfg["base_url"], str(e)[:160])}
            return
    try:
        base_url, api_key, real_model, provider = _ai_resolve(cfg, model)
    except Exception as e:  # noqa: BLE001
        yield {"type": "error", "error": str(e)[:200]}
        return
    _dans = _ai_direct_answer(messages[-1]["content"])
    if _dans:
        yield {"type": "content", "delta": _dans}
        yield {"type": "done", "reply": _dans, "reasoning": "", "searches": [], "rag_sources": [], "model": model,
               "provider": provider, "effective_model": real_model, "enhanced": False, "elapsed_ms": 0,
               "stats": {"tokens": 0, "seconds": 0.0, "tps": 0.0, "prompt_tokens": 0}, "usage": {}}
        return
    enhanced = False
    if provider == "local" and bool(payload.get("enhance", False)) and cfg.get("cloud_api_key") and _ai_complex(messages[-1]["content"]):
        try:
            base_url, api_key, real_model, provider = _ai_resolve(cfg, "cloud/deepseek-flash")
            enhanced = True
        except Exception:  # noqa: BLE001
            pass
    model_ctx = _ai_model_ctx(cfg, real_model) if provider == "local" else 0
    small_ctx = 0 < model_ctx <= 1024
    if provider == "local":
        _ctx_cap = int(_ai_num("ai_ctx_length", 512, 32768) or 4096)
        if not model_ctx or model_ctx > _ctx_cap:
            model_ctx = _ctx_cap
    _custom_sp = _CFG.get("ai_system_prompt") if isinstance(_CFG.get("ai_system_prompt"), str) else ""
    if provider == "local":
        if small_ctx:
            # 极小上下文模型（如 Ayane-Tiny 256 tokens）：不带系统提示，只保留最后一句用户输入并保守截断，避免 400 超长
            sys_prompt = ""
        else:
            # 本地小模型难以遵循 [[SEARCH]] 工具协议；联网搜索改为后端预搜索后把精简参考资料放进系统提示词
            sys_prompt = _custom_sp.strip() or "你是「宿主机资源监控」内置的 AI 助手，请用中文简洁准确地回答用户问题。"
            if search:
                sys_prompt += "\n下面会附带联网搜索的参考资料；请主要依据资料简要作答，不要输出任何搜索指令，也不要重复用户的问题。"
            else:
                sys_prompt += "\n当前未开启联网搜索，请直接根据已有知识回答。"
    else:
        sys_prompt = _custom_sp.strip() or (
            "你是「宿主机资源监控」运维面板内置的 AI 助手。"
            "请用中文简洁准确地回答用户问题，必要时分点说明；给出服务器命令时务必谨慎并说明风险。"
        )
        if search:
            sys_prompt += (
                "\n你可以联网搜索：当你需要实时或未知信息时，只输出一行搜索指令，格式严格为 [[SEARCH: 搜索关键词]]，"
                "不要额外解释；系统会把搜索结果发给你，你再据此回答。不需要搜索时直接回答，不要输出 [[SEARCH]]。"
            )
        else:
            sys_prompt += "\n当前未开启联网搜索，请直接根据已有知识回答，不要输出 [[SEARCH]]。"
    if think and not small_ctx:
        sys_prompt += "\n深度思考模式：先简要推理再给出最终答案，回答保持简洁。"
    if not small_ctx:
        _calc = _ai_calc(messages[-1]["content"])
        if _calc:
            sys_prompt += "\n\n【计算器精确结果】%s = %s。回答计算问题时必须直接使用这个精确结果，不要自行心算。" % (_calc["expr"], _calc["result"])
        _rt = _ai_realtime(messages[-1]["content"])
        if _rt:
            sys_prompt += "\n\n【当前时间】%s。回答时间/日期/星期问题时以此为准，不要猜测。" % _rt
    if small_ctx:
        last_user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        budget = max(8, min(40, int((model_ctx - 110) / 3.0) - len(sys_prompt) - 8))
        messages = [{"role": "user", "content": last_user[:budget]}]
    convo = ([{"role": "system", "content": sys_prompt}] if sys_prompt else []) + messages
    gen_max = None
    if small_ctx:
        # 按最坏情况 3 token/字符（UTF-8 中文逐字节级 BPE）估算，确保不超上下文
        est_tok = int((len(sys_prompt) + 18 + sum(len(m["content"]) for m in messages)) * 3.0)
        gen_max = max(8, min(120, model_ctx - est_tok - 6))
    skip_retrieval = _ai_smalltalk(messages[-1]["content"])
    need_search = _ai_need_web_search(messages[-1]["content"])
    t0 = time.time()
    searches = []
    reasoning_parts = []
    usage_total = {}
    final_reply = ""
    first_tok_t = None
    tok_counter = 0
    rounds = cfg["max_rounds"] if (search and provider == "cloud" and not small_ctx and not skip_retrieval) else 0
    if search and not small_ctx and not skip_retrieval and need_search:
        q0 = _ai_search_keywords(messages[-1]["content"])
        yield {"type": "status", "message": "正在联网搜索：%s" % q0}
        res0 = web_search(q0, cfg["search_results"])
        searches.append(res0)
        yield {"type": "search", "query": q0, "ok": bool(res0.get("ok")), "results": (res0.get("results") or [])[:6]}
        if res0.get("results"):
            if provider == "local":
                clines = ["【联网搜索参考资料：%s】" % q0]
                for i, it in enumerate(res0["results"][:4], 1):
                    clines.append("%d. %s：%s" % (i, (it.get("title") or "")[:60], (it.get("snippet") or "")[:160]))
                sys_prompt += "\n\n" + "\n".join(clines)
                convo[0]["content"] = sys_prompt
            else:
                slines = ["【自动联网搜索：%s】" % q0]
                for i, it in enumerate(res0["results"], 1):
                    slines.append("%d. %s\n   %s\n   %s" % (i, it["title"], it["url"], it["snippet"]))
                convo.append({"role": "user", "content": "系统已自动执行联网搜索，结果如下：\n\n" + "\n".join(slines) +
                              "\n\n请基于以上搜索结果回答我上面的问题；如仍需更多信息可输出 [[SEARCH: 关键词]]，否则直接给出最终回答（不要输出 [[SEARCH]]）。"})
    rag_sources = []
    if bool(payload.get("rag", False)) and not small_ctx and not skip_retrieval:
        try:
            rag_sources = rag_search(messages[-1]["content"], 5 if provider == "local" else 6)
        except Exception:  # noqa: BLE001
            rag_sources = []
        if rag_sources:
            yield {"type": "rag", "sources": rag_sources}
            rk_text = 380 if provider == "local" else 500
            rlines = ["【知识库参考资料（来自本机文档，可引用）】"]
            for i, r in enumerate(rag_sources, 1):
                rlines.append("[%d] %s（%s）：%s" % (i, r.get("title") or "", r.get("src") or "", (r.get("text") or "")[:rk_text].replace("\n", " ")))
            sys_prompt += "\n\n请优先依据下面的参考资料准确回答，并尽量注明参考编号 [n]；如果资料没有提到相关内容，请明确说明资料未提及，不要编造。\n" + "\n".join(rlines)
            convo[0]["content"] = sys_prompt
    if provider == "local" and not small_ctx:
        _umax = _ai_num("ai_max_tokens", 16, 16384)
        gen_max = _fit_local_convo(convo, model_ctx, gen_max or _umax or (512 if think else 384))
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    for rnd in range(rounds + 1):
        round_reasoning = ""
        round_content = ""
        if provider == "cloud":
            _umax = _ai_num("ai_max_tokens", 16, 16384)
            body = {"model": real_model, "messages": convo, "stream": True,
                    "max_tokens": int(_umax) if _umax else 4096,
                    "stream_options": {"include_usage": True}}
            _ai_apply_sampling(body, keep_temperature=False)
        else:
            body = {"model": real_model, "messages": convo,
                    "temperature": 0.2 if small_ctx else (0.5 if think else 0.6),
                    "max_tokens": gen_max or (1200 if think else 600), "stream": True,
                    "stream_options": {"include_usage": True}}
            if small_ctx:
                body["stop"] = ["\n\nuser:", "\nuser:"]
            _ai_apply_sampling(body, keep_temperature=small_ctx)
        req = urllib.request.Request(base_url + "/chat/completions", data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=cfg["timeout"]) as resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", "replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data_s = line[5:].strip()
                    if data_s == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_s)
                    except ValueError:
                        continue
                    us = chunk.get("usage")
                    if isinstance(us, dict):
                        for k, v in us.items():
                            if isinstance(v, int):
                                usage_total[k] = usage_total.get(k, 0) + v
                    chs = chunk.get("choices") or []
                    if not chs:
                        continue
                    delta = chs[0].get("delta") or {}
                    rc = delta.get("reasoning_content") or delta.get("reasoning") or ""
                    if rc:
                        round_reasoning += rc
                        if first_tok_t is None:
                            first_tok_t = time.time()
                        tok_counter += 1
                        yield {"type": "reasoning", "delta": rc}
                    ct = delta.get("content") or ""
                    if isinstance(ct, list):
                        ct = "".join(str(x.get("text", "")) for x in ct if isinstance(x, dict))
                    if ct:
                        round_content += ct
                        if first_tok_t is None:
                            first_tok_t = time.time()
                        tok_counter += 1
                        yield {"type": "content", "delta": ct}
        except Exception as e:  # noqa: BLE001
            detail = str(e)[:200]
            if "timed out" in detail.lower() or "timeout" in detail.lower():
                detail = "请求超时（%ss）" % cfg["timeout"]
            yield {"type": "error", "error": "模型调用失败：%s" % detail}
            return
        if round_reasoning:
            reasoning_parts.append(round_reasoning)
        queries = re.findall(r"\[\[\s*SEARCH\s*[:：]\s*([^\]\n]{1,120})\]\]", round_content, re.I)
        if search and rnd < rounds and queries:
            convo.append({"role": "assistant", "content": round_content})
            blocks = []
            for q in [_ai_search_keywords(x) for x in queries[:2]]:
                yield {"type": "status", "message": "正在联网搜索：%s" % q}
                res = web_search(q, cfg["search_results"])
                searches.append(res)
                yield {"type": "search", "query": q, "ok": bool(res.get("ok")), "results": (res.get("results") or [])[:6]}
                if res.get("results"):
                    lines = ["【搜索：%s】" % q]
                    for i, it in enumerate(res["results"], 1):
                        lines.append("%d. %s\n   %s\n   %s" % (i, it["title"], it["url"], it["snippet"]))
                    blocks.append("\n".join(lines))
                else:
                    blocks.append("【搜索：%s】未找到结果（%s）" % (q, res.get("error") or ""))
            convo.append({"role": "user", "content": "系统已执行联网搜索，结果如下：\n\n" + "\n\n".join(blocks) +
                          "\n\n请基于以上搜索结果回答我最初的问题；若还需要更多信息可继续输出 [[SEARCH: 关键词]]，否则直接给出最终回答（不要再输出 [[SEARCH]]）。"})
            yield {"type": "new_round", "round": rnd + 2}
            continue
        final_reply = re.sub(r"\[\[\s*SEARCH\s*[:：][^\]]*\]\]", "", round_content, flags=re.I).strip()
        break
    if not final_reply:
        final_reply = "（模型没有返回内容，请重试或换一种问法）"
    _tokens = int(usage_total.get("completion_tokens") or 0) or tok_counter
    _gen_secs = max(0.01, time.time() - (first_tok_t or t0))
    _stats = {"tokens": _tokens, "seconds": round(_gen_secs, 2),
              "tps": round(_tokens / _gen_secs, 1) if _tokens else 0.0,
              "prompt_tokens": int(usage_total.get("prompt_tokens") or 0)}
    yield {
        "type": "done",
        "reply": final_reply,
        "reasoning": "\n\n".join(p for p in reasoning_parts if p),
        "searches": [{"query": s.get("query", ""), "ok": s.get("ok", False), "results": (s.get("results") or [])[:6]} for s in searches],
        "rag_sources": rag_sources,
        "model": model,
        "provider": provider,
        "effective_model": real_model,
        "enhanced": enhanced,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "stats": _stats,
        "usage": usage_total,
    }


# ---------------------------------------------------------------- 本地知识库 RAG（运维日志 / 文档检索）

RAG_INDEX_PATH = os.path.join(STATE_DIR, "rag_index.json")
RAG_DEFAULT_DIRS = ["/sas-ubuntu2/运维日志", "/sas-ubuntu2/网站"]
RAG_EXTS = (".md", ".markdown", ".txt", ".rst")
RAG_MAX_FILE_BYTES = 2 * 1024 * 1024
RAG_CHUNK_SIZE = 520
RAG_CHUNK_OVERLAP = 80
_rag_mem = {"mtime": 0.0, "chunks": None}


def _rag_dirs():
    dirs = _CFG.get("rag_dirs")
    if isinstance(dirs, list) and dirs:
        return [str(x) for x in dirs if isinstance(x, str) and x.strip()]
    return list(RAG_DEFAULT_DIRS)


def _rag_collect_files():
    out = []
    skip_names = ("README.md.bak", "node_modules", "__pycache__", ".git", ".venv", "venv")
    for item in _rag_dirs():
        if os.path.isfile(item):
            out.append(item)
            continue
        if not os.path.isdir(item):
            continue
        for root, dirs, files in os.walk(item):
            dirs[:] = [d for d in dirs if d not in skip_names]
            for fn in files:
                low = fn.lower()
                if not low.endswith(RAG_EXTS) or ".bak" in low or ".corrupt" in low:
                    continue
                fp = os.path.join(root, fn)
                try:
                    if os.path.getsize(fp) > RAG_MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                out.append(fp)
    return sorted(set(out))


def _rag_split_chunks(text, src, title_default):
    chunks = []
    title = title_default
    buf = []
    size = 0

    def flush():
        nonlocal buf, size
        if not buf:
            return
        body = re.sub(r"\n{3,}", "\n\n", "\n".join(buf)).strip()
        if len(body) >= 30:
            chunks.append({"src": src, "title": title, "text": body[:RAG_CHUNK_SIZE]})
        # 保留尾部重叠
        tail = body[-RAG_CHUNK_OVERLAP:] if len(body) > RAG_CHUNK_OVERLAP else ""
        buf = [tail] if tail else []
        size = len(tail)

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        m = re.match(r"^#{1,4}\s+(.+)$", line.strip())
        if m:
            flush()
            title = m.group(1).strip()[:60]
            continue
        if not line.strip():
            if buf and size > 0:
                buf.append("")
            continue
        # 轻量去 markdown 标记
        clean = re.sub(r"`{1,3}", "", line)
        clean = re.sub(r"\*{1,3}([^*]+)\*{1,3}", r"\1", clean)
        clean = re.sub(r"^\s*[-*+]\s+", "· ", clean)
        buf.append(clean)
        size += len(clean) + 1
        if size >= RAG_CHUNK_SIZE:
            flush()
    flush()
    return chunks


def _rag_tokens(text):
    t = (text or "").lower()
    toks = []
    # 英文/数字词
    for w in re.findall(r"[a-z0-9_./-]{2,}", t):
        toks.append(w)
    # 中文连续段 → 单字 + 二元组
    for seg in re.findall(r"[\u4e00-\u9fff]+", t):
        for ch in seg:
            toks.append(ch)
        for i in range(len(seg) - 1):
            toks.append(seg[i:i + 2])
    return toks


def _rag_load_mem():
    try:
        st = os.stat(RAG_INDEX_PATH)
    except OSError:
        return None
    if _rag_mem["chunks"] is not None and _rag_mem["mtime"] == st.st_mtime:
        return _rag_mem
    data = _read_json(RAG_INDEX_PATH, None)
    if not isinstance(data, dict) or not isinstance(data.get("chunks"), list):
        return None
    docs = []
    df = Counter()
    for i, ch in enumerate(data["chunks"]):
        toks = _rag_tokens((ch.get("title") or "") + " " + (ch.get("text") or ""))
        tf = Counter(toks)
        for k in tf:
            df[k] += 1
        docs.append({"i": i, "chunk": ch, "tf": tf, "len": max(1, sum(tf.values()))})
    _rag_mem.update({"mtime": st.st_mtime, "chunks": docs, "df": df, "meta": data, "n": len(docs)})
    return _rag_mem


def rag_build():
    t0 = time.time()
    files = _rag_collect_files()
    all_chunks = []
    per_file = []
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                text = f.read(RAG_MAX_FILE_BYTES)
        except OSError:
            continue
        if not text.strip():
            continue
        title_default = os.path.splitext(os.path.basename(fp))[0]
        chs = _rag_split_chunks(text, fp, title_default)
        all_chunks.extend(chs)
        per_file.append({"src": fp, "chunks": len(chs)})
    data = {"built_at": time.strftime("%Y-%m-%d %H:%M:%S"), "files": len(per_file), "chunks": all_chunks,
            "sources": per_file[:200], "dirs": _rag_dirs()}
    _ensure_state_dir()
    tmp = RAG_INDEX_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, RAG_INDEX_PATH)
    _rag_mem.update({"mtime": 0.0, "chunks": None})
    _rag_load_mem()
    return {"ok": True, "files": len(per_file), "chunks": len(all_chunks), "elapsed_ms": int((time.time() - t0) * 1000),
            "built_at": data["built_at"], "dirs": data["dirs"], "message": "知识库索引已重建：%d 个文件，%d 个片段，用时 %d ms" % (len(per_file), len(all_chunks), int((time.time() - t0) * 1000))}


def rag_status():
    mem = _rag_load_mem()
    if mem is None:
        return {"ok": True, "indexed": False, "files": 0, "chunks": 0, "built_at": "", "dirs": _rag_dirs()}
    meta = mem.get("meta") or {}
    return {"ok": True, "indexed": True, "files": meta.get("files", 0), "chunks": mem.get("n", 0),
            "built_at": meta.get("built_at", ""), "dirs": meta.get("dirs") or _rag_dirs()}


def rag_search(query, top_k=4):
    q = str(query or "").strip()
    if not q:
        return []
    mem = _rag_load_mem()
    if mem is None:
        return []
    try:
        top_k = max(1, min(8, int(top_k)))
    except (TypeError, ValueError):
        top_k = 4
    qt = Counter(_rag_tokens(q))
    if not qt:
        return []
    n = max(1, mem["n"])
    df = mem["df"]
    idf = {t: math.log(1.0 + (n - df.get(t, 0) + 0.5) / (df.get(t, 0) + 0.5)) for t in qt}
    scored = []
    for d in mem["chunks"]:
        tf = d["tf"]
        score = 0.0
        for t, qc in qt.items():
            c = tf.get(t, 0)
            if c:
                score += idf[t] * (c * 2.2) / (c + 1.2 + 0.6 * d["len"] / 60.0) * (1.0 + min(qc, 3) * 0.5)
        if score > 0:
            scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    if not scored or scored[0][0] < 10.0:
        return []
    floor = max(10.0, scored[0][0] * 0.25)
    out = []
    seen = set()
    for sc, d in scored:
        if sc < floor:
            break
        ch = d["chunk"]
        key = ch.get("src")
        if key in seen and len(out) < top_k:
            continue
        seen.add(key)
        out.append({"src": ch.get("src") or "", "title": ch.get("title") or "", "score": round(sc, 2),
                    "text": (ch.get("text") or "")[:420]})
        if len(out) >= top_k:
            break
    return out


def handle_get(path, query):
    if path == "/api/ai/rag/status":
        return rag_status()
    if path == "/api/ai/settings":
        return ai_settings_get()
    if path == "/api/ai/status":
        return ai_status()
    if path == "/api/ai/search":
        return web_search(_q(query, "q", ""), _q(query, "limit", "5"))
    if path == "/api/guard/status":
        return guard_status()
    if path == "/api/guard/alerts":
        return guard_alerts(_q(query, "limit", "100"))
    if path == "/api/guard/quarantine":
        return guard_quarantine(_q(query, "limit", "100"))
    if path == "/api/frp/nodes":
        return frp_nodes_status()
    if path == "/api/frp/status":
        return frp_status(_q(query, "id", ""))
    if path == "/api/frp/config":
        return frp_config_get(_q(query, "id", ""))
    if path == "/api/frp/log":
        return frp_log(_q(query, "id", ""), _q(query, "lines", "120"))
    if path == "/api/geo/status":
        return geo_status()
    if path == "/api/files/list":
        return files_list(_q(query, "path", "/"))
    if path == "/api/files/read":
        return files_read(_q(query, "path", ""))
    if path == "/api/files/search":
        return files_search(_q(query, "path", "/"), _q(query, "q", ""), _q(query, "refresh", ""))
    if path == "/api/files/index/status":
        return fm_index_status(_q(query, "path", "/"))
    if path == "/api/files/fetch/progress":
        return files_fetch_progress()
    if path == "/api/files/fetch/tasks":
        return files_fetch_tasks()
    if path == "/api/users/list":
        return users_list()
    if path == "/api/ssh/info":
        return ssh_info()
    if path == "/api/services":
        return services_list()
    if path == "/api/service/logs":
        try:
            lines = int(_q(query, "lines", "120") or 120)
        except ValueError:
            lines = 120
        return service_logs(_q(query, "name", ""), lines)
    if path == "/api/logs":
        try:
            lines = int(_q(query, "lines", "200") or 200)
        except ValueError:
            lines = 200
        return logs_get(_q(query, "unit", ""), lines, _q(query, "q", ""))
    if path == "/api/updates":
        return updates_list()
    if path == "/api/updates/progress":
        return updates_progress()
    if path == "/api/system":
        return system_info()
    if path == "/api/diagnose":
        return diagnose_run()
    if path == "/api/backup/status":
        return backup_status()
    if path == "/api/backup/log":
        return backup_log(_q(query, "lines", "80"))
    return None


def handle_post(path, payload):
    if path == "/api/ai/rag/rebuild":
        return rag_build()
    if path == "/api/ai/rag/search":
        return {"ok": True, "items": rag_search(payload.get("q"), payload.get("top_k", 4))}
    if path == "/api/ai/settings":
        return ai_settings_save(payload)
    if path == "/api/files/index/warm":
        return _fm_index_warm(_norm(payload.get("path")) or "/")
    if path == "/api/files/index/refresh":
        return fm_index_refresh(payload.get("path"))
    if path in ("/api/files/save", "/api/files/mkdir", "/api/files/newfile", "/api/files/delete",
                "/api/files/rename", "/api/files/upload", "/api/files/upload/init", "/api/files/fetch"):
        for key in ("path", "dir", "new_path"):
            v = payload.get(key)
            if isinstance(v, str) and v:
                _fm_index_invalidate(v)
    if path == "/api/ai/chat":
        return ai_chat(payload)
    if path == "/api/guard/scan":
        return guard_scan()
    if path == "/api/guard/clear":
        return guard_clear()
    if path == "/api/frp/nodes/create":
        return frp_node_create(payload.get("name"), payload.get("format") or "toml")
    if path == "/api/frp/nodes/delete":
        return frp_node_delete(payload.get("id"))
    if path == "/api/frp/action":
        return frp_action(payload.get("action"), payload.get("id"))
    if path == "/api/frp/config":
        return frp_config_save(payload.get("content"), payload.get("id"))
    if path == "/api/geo/toggle":
        return _geo_apply(bool(payload.get("enable")))
    if path == "/api/geo/refresh":
        return geo_refresh()
    if path == "/api/geo/whitelist":
        return geo_whitelist_save(payload.get("whitelist"))
    if path == "/api/files/save":
        return files_save(payload.get("path"), payload.get("content", ""))
    if path == "/api/files/mkdir":
        return files_mkdir(payload.get("path"))
    if path == "/api/files/newfile":
        return files_newfile(payload.get("path"))
    if path == "/api/files/delete":
        return files_delete(payload.get("path"))
    if path == "/api/files/rename":
        return files_rename(payload.get("path"), payload.get("new_path"))
    if path == "/api/files/upload":
        return files_upload(payload.get("path"), payload.get("name"), payload.get("content_base64"))
    if path == "/api/files/upload/init":
        return files_upload_init(payload.get("dir"), payload.get("name"), payload.get("size"))
    if path == "/api/files/upload/cancel":
        return files_upload_cancel(payload.get("id"))
    if path == "/api/files/fetch":
        return files_fetch_start(payload.get("path"), payload.get("url"), payload.get("name"))
    if path == "/api/files/fetch/cancel":
        return files_fetch_cancel(payload.get("id"))
    if path == "/api/users/add":
        return users_add(payload.get("username"), payload.get("password"), bool(payload.get("sudo")), payload.get("shell") or "/bin/bash")
    if path == "/api/users/delete":
        return users_delete(payload.get("username"), bool(payload.get("remove_home")))
    if path == "/api/users/passwd":
        return users_passwd(payload.get("username"), payload.get("password"))
    if path == "/api/users/lock":
        return users_lock(payload.get("username"), bool(payload.get("lock", True)))
    if path == "/api/service/action":
        return service_action(payload.get("name"), payload.get("action"))
    if path == "/api/updates/refresh":
        return updates_refresh()
    if path == "/api/updates/upgrade":
        return updates_upgrade()
    if path == "/api/memory/release":
        return memory_release()
    if path == "/api/diagnose/fix":
        fid = str(payload.get("id") or "")
        if fid == "all":
            return diagnose_fix_all()
        return diagnose_fix(fid)
    if path == "/api/diagnose/autofix":
        return set_auto_fix(bool(payload.get("enabled")))
    if path == "/api/backup/run":
        return backup_run(payload)
    return None
