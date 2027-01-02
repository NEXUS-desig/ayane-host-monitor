#!/usr/bin/env python3
"""Ayane Script Guard — 恶意脚本实时守护（零第三方依赖，Python 3 标准库）。

功能：
  1. WebShell 扫描：扫描网站目录中的脚本文件（php/jsp/asp/py/sh...），命中一句话木马 / 命令执行特征时告警并隔离
  2. 临时目录监控：/tmp、/var/tmp、/dev/shm 中新增的可执行文件/脚本，发现反弹 shell、下载执行等恶意模式时告警并隔离
  3. 持久化监控：cron / systemd 单元 / 启动脚本 / profile / authorized_keys 基线，新增或篡改时告警
  4. 进程监控：检查临时目录运行的进程、反弹 shell、常见挖矿进程名
  5. 输出：/var/log/ayane-script-guard/alerts.jsonl（告警）、status.json（状态）、quarantine/manifest.jsonl（隔离记录）

用法：
  ayane-script-guard.py --daemon           前台守护循环（systemd 使用）
  ayane-script-guard.py --once [--json]    单次扫描
  ayane-script-guard.py --config PATH      指定配置文件（默认 /etc/ayane-script-guard/config.json）
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import signal
import stat
import sys
import time

VERSION = "1.0.0"
DEFAULT_CONFIG = "/etc/ayane-script-guard/config.json"
DEFAULTS = {
    "watch_dirs": ["/sas-ubuntu2/网站"],
    "tmp_dirs": ["/tmp", "/var/tmp", "/dev/shm"],
    "state_dir": "/var/lib/ayane-script-guard",
    "log_dir": "/var/log/ayane-script-guard",
    "quarantine_dir": "/var/lib/ayane-script-guard/quarantine",
    "interval": 60,
    "auto_quarantine": True,
    "max_file_bytes": 524288,
    "max_files": 30000,
    "webshell_exts": [".php", ".phtml", ".php5", ".php7", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py", ".sh"],
    "skip_dirs": [".git", "node_modules", "__pycache__", ".venv", "venv", ".cache"],
}

WEBSHELL_RULES = [
    (re.compile(r"eval\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b", re.I), "high", "PHP 一句话木马 eval($_POST/$_GET...)"),
    (re.compile(r"(?:assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)", re.I), "high", "命令执行函数直接接收请求参数"),
    (re.compile(r"base64_decode\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)", re.I), "high", "base64_decode 直接解码请求参数"),
    (re.compile(r"(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*base64_decode", re.I), "high", "常见混淆解码链 (gzinflate(base64_decode))"),
    (re.compile(r"preg_replace\s*\(\s*['\"]\s*/[^\n]{1,160}/[a-z]*e[a-z]*\s*['\"]", re.I), "high", "preg_replace /e 代码执行"),
    (re.compile(r"call_user_func\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)", re.I), "high", "call_user_func 动态调用请求参数"),
    (re.compile(r"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(", re.I), "high", "请求参数作为函数直接调用"),
    (re.compile(r"<%\s*(?:eval|execute|Run)\s*\(?\s*Request", re.I), "high", "ASP 请求参数代码执行"),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter", re.I), "high", "JSP 请求参数命令执行"),
    (re.compile(r"file_put_contents\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)", re.I), "medium", "file_put_contents 写入请求参数"),
    (re.compile(r"eval\s*\(\s*base64_decode\s*\(", re.I), "medium", "eval(base64_decode(...)) 混淆代码"),
]
WEBSHELL_NAMES = ["wso.php", "wso2.php", "c99.php", "r57.php", "b374k.php", "webshell.php", "eval.php", "cmd.php", "shell.php", "backdoor.php", "phpstudy.php"]

TMP_SCRIPT_RULES = [
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I), "下载后直接管道执行 (curl/wget | sh)"),
    (re.compile(r"/dev/(?:tcp|udp)/", re.I), "反弹 shell (/dev/tcp)"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[a-z]*e\s", re.I), "netcat -e 反弹 shell"),
    (re.compile(r"\bsocat\b[^\n]{0,120}\bexec:", re.I), "socat exec 反弹 shell"),
    (re.compile(r"base64\s+(?:-d|--decode)[^\n|]{0,160}\|\s*(?:ba|z|da)?sh\b", re.I), "base64 -d | sh 执行"),
    (re.compile(r"\b(?:crontab\s+-|/var/spool/cron)", re.I), "crontab 注入"),
    (re.compile(r"(?:xmrig|kdevtmpfsi|kinsing|xmr-stak|minergate|stratum\+tcp|supportxmr|pool\.minexmr)", re.I), "挖矿特征"),
    (re.compile(r"\bhistory\s+-c\b", re.I), "清除命令历史"),
    (re.compile(r"rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+/(?:\s|$|\*)", re.I), "rm -rf / 破坏命令"),
    (re.compile(r">>\s*/etc/(?:cron|cron\.d|systemd|rc\.local|profile)", re.I), "写入系统自启动文件"),
]
PERSIST_SUSPICIOUS = [
    (re.compile(r"(?:/tmp/|/dev/shm/|/var/tmp/)[^\s'\"]*", re.I), "自启动项引用临时目录"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I), "自启动项下载执行"),
    (re.compile(r"/dev/(?:tcp|udp)/|\bnc\b[^\n]{0,80}\s-[a-z]*e\s|base64\s+-d[^\n|]{0,120}\|", re.I), "自启动项反弹 shell"),
]
PROC_RULES = [
    (re.compile(r"/dev/(?:tcp|udp)/", re.I), "反弹 shell (/dev/tcp)"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[a-z]*e\s", re.I), "netcat -e 反弹 shell"),
    (re.compile(r"\bsocat\b[^\n]{0,120}\bexec:", re.I), "socat exec 反弹 shell"),
    (re.compile(r"(?:^|/)(?:xmrig|kdevtmpfsi|kinsing|kthreaddi|dbused)(?:\s|$)", re.I), "挖矿进程名"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I), "下载后管道执行"),
]
PERSIST_PATTERNS = ["/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/etc/anacrontab",
                    "/etc/rc.local", "/etc/profile.d/*.sh", "/etc/bash.bashrc",
                    "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*/*.service",
                    "/root/.bashrc", "/root/.profile", "/root/.ssh/authorized_keys",
                    "/home/*/.bashrc", "/home/*/.profile", "/home/*/.ssh/authorized_keys"]
TMP_SKIP_PREFIXES = ("systemd-private-", "snap-private-tmp", "hsperfdata_", ".X11-unix", ".XIM-unix", ".ICE-unix",
                     ".font-unix", ".Test-unix", "ssh-", "mcsmanager-", "ayane-", "frp_fmt_test", "frp-e2e")


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def sha256_file(path, limit=None):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                if limit and f.tell() > limit:
                    break
    except OSError:
        return ""
    return h.hexdigest()


class Guard:
    def __init__(self, cfg_path):
        self.cfg_path = cfg_path
        self.cfg = dict(DEFAULTS)
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                user = json.load(f)
            if isinstance(user, dict):
                self.cfg.update(user)
        except (OSError, ValueError):
            pass
        self.state_dir = self.cfg["state_dir"]
        self.log_dir = self.cfg["log_dir"]
        self.quarantine_dir = self.cfg["quarantine_dir"]
        for d in (self.state_dir, self.log_dir, self.quarantine_dir):
            os.makedirs(d, exist_ok=True)
        self.alerts_path = os.path.join(self.log_dir, "alerts.jsonl")
        self.status_path = os.path.join(self.state_dir, "status.json")
        self.baseline_path = os.path.join(self.state_dir, "baseline.json")
        self.seen_path = os.path.join(self.state_dir, "seen.json")
        self.manifest_path = os.path.join(self.quarantine_dir, "manifest.jsonl")
        self.seen = self._load_json(self.seen_path, {})
        self.baseline = self._load_json(self.baseline_path, {})
        if not isinstance(self.seen, dict):
            self.seen = {}
        if not isinstance(self.baseline, dict):
            self.baseline = {}
        self.new_alerts = []
        self.counts = {"webshell": 0, "tmp": 0, "persist": 0, "process": 0}
        self.quarantined = 0

    @staticmethod
    def _load_json(path, default):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _save_json(self, path, data):
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
        except OSError:
            pass

    def alert(self, atype, severity, path, detail, action=""):
        key = "%s|%s|%s" % (atype, path, detail[:80])
        if key in self.seen:
            return False
        rec = {"ts": now_iso(), "type": atype, "severity": severity, "path": path, "detail": detail, "action": action}
        self.seen[key] = rec["ts"]
        self.new_alerts.append(rec)
        self.counts[atype] = self.counts.get(atype, 0) + 1
        try:
            with open(self.alerts_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return True

    def quarantine(self, path, reason):
        if not self.cfg.get("auto_quarantine", True):
            return "reported"
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                return "skipped"
            digest = sha256_file(path)
            base = os.path.basename(path.rstrip("/"))[:80] or "file"
            dest = os.path.join(self.quarantine_dir, "%s_%s" % (time.strftime("%Y%m%d-%H%M%S"), base))
            n = 1
            while os.path.exists(dest):
                n += 1
                dest = os.path.join(self.quarantine_dir, "%s_%d_%s" % (time.strftime("%Y%m%d-%H%M%S"), n, base))
            import shutil
            shutil.move(path, dest)
            try:
                os.chmod(dest, 0)
            except OSError:
                pass
            rec = {"ts": now_iso(), "original_path": path, "quarantine_path": dest, "sha256": digest, "reason": reason}
            with open(self.manifest_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.quarantined += 1
            return "quarantined"
        except OSError as e:
            return "failed: %s" % e

    # ---------- 1. WebShell ----------
    def _read_head(self, path, limit=300000):
        try:
            with open(path, "rb") as f:
                return f.read(limit).decode("utf-8", "replace")
        except OSError:
            return ""

    def scan_webshells(self):
        exts = tuple(x.lower() for x in self.cfg.get("webshell_exts") or [])
        skip = set(self.cfg.get("skip_dirs") or [])
        max_bytes = int(self.cfg.get("max_file_bytes") or 524288)
        budget = int(self.cfg.get("max_files") or 30000)
        seen_files = 0
        for root_dir in self.cfg.get("watch_dirs") or []:
            if not os.path.isdir(root_dir):
                continue
            for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
                dirnames[:] = [d for d in dirnames if d not in skip and not os.path.islink(os.path.join(dirpath, d))]
                for fn in filenames:
                    low = fn.lower()
                    if not low.endswith(exts):
                        continue
                    seen_files += 1
                    if seen_files > budget:
                        return
                    path = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes or st.st_size == 0:
                        continue
                    text = self._read_head(path)
                    matched = None
                    for rx, sev, label in WEBSHELL_RULES:
                        if rx.search(text):
                            matched = (sev, label)
                            break
                    if matched:
                        sev, label = matched
                        action = self.quarantine(path, "webshell: " + label) if sev == "high" else "reported"
                        self.alert("webshell", sev, path, label, action)
                    elif low in WEBSHELL_NAMES:
                        self.alert("webshell", "medium", path, "文件名疑似 WebShell（%s）" % fn, "reported")

    # ---------- 2. 临时目录脚本/可执行文件 ----------
    def scan_tmp(self):
        script_exts = (".sh", ".bash", ".py", ".pl", ".rb", ".php", ".js", ".bat", ".ps1", ".elf")
        for root_dir in self.cfg.get("tmp_dirs") or []:
            if not os.path.isdir(root_dir):
                continue
            for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
                depth = dirpath[len(root_dir):].count(os.sep)
                if depth >= 3:
                    dirnames[:] = []
                dirnames[:] = [d for d in dirnames if not d.startswith(TMP_SKIP_PREFIXES)]
                if os.path.basename(dirpath).startswith(TMP_SKIP_PREFIXES):
                    dirnames[:] = []
                    continue
                for fn in filenames:
                    if fn.startswith(TMP_SKIP_PREFIXES):
                        continue
                    path = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > 4 * 1024 * 1024:
                        continue
                    with open(path, "rb") as f:
                        head = f.read(4)
                    is_elf = head == b"\x7fELF"
                    is_script = fn.lower().endswith(script_exts) or bool(st.st_mode & 0o111)
                    if not (is_elf or is_script):
                        continue
                    # 跳过 /tmp 中 Java/JNI 解压出来的共享库（如 libsqlitejdbc.so、libjansi.so）
                    low = fn.lower()
                    if is_elf and (low.endswith(".so") or ".so." in low or low.endswith((".dll", ".dylib", ".jar"))):
                        continue
                    if st.st_mtime < time.time() - 30 * 86400 and not is_elf:
                        # 只看最近 30 天内的临时脚本（旧的单独报告一次也可，这里直接看内容）
                        pass
                    text = "" if is_elf else self._read_head(path, 200000)
                    hit = None
                    if text:
                        for rx, label in TMP_SCRIPT_RULES:
                            if rx.search(text):
                                hit = label
                                break
                    if hit:
                        action = self.quarantine(path, "tmp script: " + hit)
                        self.alert("tmp", "high", path, hit, action)
                    elif is_elf and (st.st_mode & 0o111):
                        self.alert("tmp", "medium", path, "临时目录出现 ELF 可执行文件（%d 字节）" % st.st_size, "reported")

    # ---------- 3. 持久化配置（cron/systemd/自启动/authorized_keys） ----------
    def _persist_files(self):
        import glob
        out = []
        for pat in PERSIST_PATTERNS:
            try:
                out.extend(sorted(p for p in glob.glob(pat) if os.path.isfile(p)))
            except OSError:
                pass
        # 跳过我们自己的服务
        return [p for p in out if "ayane-script-guard" not in p]

    def scan_persist(self):
        current = {}
        changed = []
        for path in self._persist_files():
            h = sha256_file(path)
            if not h:
                continue
            current[path] = h
            old = self.baseline.get(path)
            if old is None:
                # 首次建立基线：仍检查已知可疑内容
                changed.append((path, "new"))
            elif old != h:
                changed.append((path, "changed"))
        if not self.baseline:
            # 首次运行：只建立基线，避免把已有配置全部当新告警（但仍检查可疑特征）
            changed = [(p, "new") for p in current]
        for path, how in changed:
            text = self._read_head(path, 200000)
            hit = None
            for rx, label in PERSIST_SUSPICIOUS:
                if rx.search(text):
                    hit = label
                    break
            if hit:
                self.alert("persist", "high", path, "%s（%s）" % (hit, "新增" if how == "new" else "被修改"), "reported")
            elif self.baseline:
                self.alert("persist", "medium", path, "自启动/持久化配置%s" % ("新增" if how == "new" else "被修改"), "reported")
        # 删除的文件
        if self.baseline:
            for path in list(self.baseline.keys()):
                if path not in current and os.path.exists(path) is False:
                    pass
        self.baseline = current
        self._save_json(self.baseline_path, self.baseline)

    # ---------- 4. 进程 ----------
    def scan_processes(self):
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except OSError:
            return
        for pid in pids:
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    raw = f.read(4096)
            except OSError:
                continue
            if not raw:
                continue
            cmd = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            exe = ""
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
            except OSError:
                pass
            hit = None
            for rx, label in PROC_RULES:
                if rx.search(cmd):
                    hit = label
                    break
            if not hit and (exe.startswith("/tmp/") or exe.startswith("/dev/shm/") or exe.startswith("/var/tmp/")):
                hit = "临时目录运行的可执行进程"
            if hit:
                self.alert("process", "high", "pid=%s exe=%s" % (pid, exe or "?"), "%s | %s" % (hit, cmd[:160]), "reported")

    def scan_once(self):
        t0 = time.time()
        self.new_alerts = []
        self.counts = {"webshell": 0, "tmp": 0, "persist": 0, "process": 0}
        self.quarantined = 0
        for fn in (self.scan_persist, self.scan_webshells, self.scan_tmp, self.scan_processes):
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                try:
                    with open(os.path.join(self.log_dir, "guard.log"), "a", encoding="utf-8") as f:
                        f.write("[%s] scan %s error: %s\n" % (now_iso(), fn.__name__, e))
                except OSError:
                    pass
        # 限制 seen 大小
        if len(self.seen) > 5000:
            items = sorted(self.seen.items(), key=lambda kv: kv[1])[-3000:]
            self.seen = dict(items)
        self._save_json(self.seen_path, self.seen)
        dur = int((time.time() - t0) * 1000)
        total = 0
        try:
            with open(self.alerts_path, "r", encoding="utf-8") as f:
                total = sum(1 for _ in f)
        except OSError:
            pass
        status = {
            "ok": True, "version": VERSION, "ts": now_iso(), "duration_ms": dur,
            "pid": os.getpid(), "interval": self.cfg.get("interval", 60),
            "alerts_total": total, "quarantined_total": self._quarantine_count(),
            "last_cycle": {"new_alerts": len(self.new_alerts), "quarantined": self.quarantined, "counts": self.counts},
            "watch_dirs": self.cfg.get("watch_dirs") or [], "tmp_dirs": self.cfg.get("tmp_dirs") or [],
            "auto_quarantine": bool(self.cfg.get("auto_quarantine", True)),
        }
        self._save_json(self.status_path, status)
        return {"ok": True, "ts": status["ts"], "duration_ms": dur, "new_alerts": self.new_alerts,
                "alerts_total": total, "quarantined": self.quarantined, "counts": self.counts}

    def _quarantine_count(self):
        try:
            with open(self.manifest_path, "r", encoding="utf-8") as f:
                return sum(1 for _ in f)
        except OSError:
            return 0


_running = True


def _stop(_sig, _frame):
    global _running
    _running = False


def main():
    ap = argparse.ArgumentParser(description="Ayane Script Guard")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()
    if args.version:
        print(VERSION)
        return 0
    g = Guard(args.config)
    if args.once:
        res = g.scan_once()
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print("scan done in %dms: %d new alerts, %d quarantined" % (res["duration_ms"], len(res["new_alerts"]), res["quarantined"]))
            for a in res["new_alerts"]:
                print("  [%s] %s %s :: %s (%s)" % (a["severity"], a["type"], a["path"], a["detail"], a["action"]))
        return 0
    # 守护模式
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    interval = max(10, int(g.cfg.get("interval") or 60))
    try:
        with open(os.path.join(g.log_dir, "guard.log"), "a", encoding="utf-8") as f:
            f.write("[%s] ayane-script-guard %s started (pid %d, interval %ds)\n" % (now_iso(), VERSION, os.getpid(), interval))
    except OSError:
        pass
    while _running:
        try:
            g.scan_once()
        except Exception as e:  # noqa: BLE001
            try:
                with open(os.path.join(g.log_dir, "guard.log"), "a", encoding="utf-8") as f:
                    f.write("[%s] cycle error: %s\n" % (now_iso(), e))
            except OSError:
                pass
        t_end = time.time() + interval
        while _running and time.time() < t_end:
            time.sleep(0.5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
