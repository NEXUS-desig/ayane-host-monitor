#!/usr/bin/env python3
"""End-to-end API tests for the FRP (frpc) endpoints.

Run against a test instance whose config.json points the frpc paths at a scratch
directory, e.g.:

    {"host":"127.0.0.1","port":18097,"username":"admin","password":"test-pass-123",
     "frpc_bin":"/tmp/hmfrp/frpc","frpc_config":"/tmp/hmfrp/frpc.toml","frpc_log":"/tmp/hmfrp/frpc.log"}

The test itself creates a fake `frpc` shell script at /tmp/hmfrp/frpc that
supports `-v` / `verify` / `-c` (runs a heartbeat loop) so no real FRP server
is required.
"""
import base64
import json
import os
import shutil
import stat
import time
import urllib.error
import urllib.request

BASE = os.environ.get("HM_BASE", "http://127.0.0.1:18097")
HM_USER = os.environ.get("HM_USER", "admin")
HM_PASS = os.environ.get("HM_PASS", "test-pass-123")
AUTH = "Basic " + base64.b64encode(("%s:%s" % (HM_USER, HM_PASS)).encode()).decode()
FRP_DIR = os.environ.get("HM_FRP_DIR", "/tmp/hmfrp")
FAKE = """#!/bin/sh
if [ "$1" = "-v" ]; then echo "0.99.0-test"; exit 0; fi
if [ "$1" = "verify" ]; then
  if [ "$2" != "-c" ] || [ ! -f "$3" ]; then echo "verify: missing file" >&2; exit 2; fi
  if grep -q "INVALID" "$3" 2>/dev/null; then echo "parse error: invalid config" >&2; exit 1; fi
  echo "config ok"; exit 0
fi
if [ "$1" = "startfail" ]; then echo "simulated startup failure"; exit 3; fi
echo "fake frpc starting args=$*"
trap 'echo "fake frpc stopping"; exit 0' TERM INT
i=0
while true; do i=$((i+1)); echo "heartbeat $i"; sleep 1; done
"""
PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS", name)
    else:
        FAIL += 1
        print("FAIL", name, extra)


def jreq(method, path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    h = {"Authorization": AUTH}
    if body is not None:
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read()
            st = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        st = e.code
    try:
        return st, json.loads(raw.decode())
    except Exception:
        return st, {"raw": raw[:300].decode("utf-8", "replace")}


def main():
    if os.path.isdir(FRP_DIR):
        shutil.rmtree(FRP_DIR)
    os.makedirs(FRP_DIR)
    fake = os.path.join(FRP_DIR, "frpc")
    with open(fake, "w") as f:
        f.write(FAKE)
    os.chmod(fake, 0o755)
    cfg_path = os.path.join(FRP_DIR, "frpc.toml")
    log_path = os.path.join(FRP_DIR, "frpc.log")

    # 1. initial status: binary present, config missing, not running
    st, j = jreq("GET", "/api/frp/status")
    check("status api", st == 200 and j.get("ok") is True, j)
    check("not running initially", j.get("running") is False and j.get("pid") == 0, j)
    check("binary detected with version", j.get("binary", {}).get("executable") is True and j.get("binary", {}).get("version") == "0.99.0-test", j.get("binary"))
    check("config missing initially", j.get("config", {}).get("exists") is False, j.get("config"))
    check("paths from config.json", j.get("binary", {}).get("path") == fake and j.get("config", {}).get("path") == cfg_path and j.get("log_path") == log_path, j)

    # 2. GET config when missing
    st, j = jreq("GET", "/api/frp/config")
    check("get config missing", j.get("ok") is True and j.get("exists") is False and j.get("content") == "", j)

    # 3. start without config -> error
    st, j = jreq("POST", "/api/frp/action", {"action": "start"})
    check("start fails without config", j.get("ok") is False and "配置文件不存在" in (j.get("error") or ""), j)

    # 4. save valid config
    good = 'serverAddr = "127.0.0.1"\nserverPort = 7000\n\n[[proxies]]\nname = "mon"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 8099\nremotePort = 28099\n'
    st, j = jreq("POST", "/api/frp/config", {"content": good})
    check("save valid config", j.get("ok") is True and j.get("verified") is True, j)
    check("config file written 0600", os.path.isfile(cfg_path) and stat.S_IMODE(os.stat(cfg_path).st_mode) == 0o600, oct(os.stat(cfg_path).st_mode) if os.path.exists(cfg_path) else "missing")
    st, j = jreq("GET", "/api/frp/config")
    check("read back config", j.get("ok") is True and j.get("exists") is True and j.get("content") == good, j)

    # 5. invalid config rejected by frpc verify, original preserved
    st, j = jreq("POST", "/api/frp/config", {"content": "INVALID toml"})
    check("invalid config rejected", j.get("ok") is False and "校验" in (j.get("error") or ""), j)
    check("original config preserved", open(cfg_path, encoding="utf-8").read() == good)

    # 6. empty config rejected
    st, j = jreq("POST", "/api/frp/config", {"content": "   \n"})
    check("empty config rejected", j.get("ok") is False, j)

    # 7. bad action
    st, j = jreq("POST", "/api/frp/action", {"action": "explode"})
    check("unknown action rejected", j.get("ok") is False, j)

    # 8. start
    st, j = jreq("POST", "/api/frp/action", {"action": "start"})
    check("start ok", j.get("ok") is True and j.get("running") is True and int(j.get("pid") or 0) > 0, j)
    pid1 = j.get("pid")
    st, j = jreq("GET", "/api/frp/status")
    check("status running", j.get("running") is True and j.get("pid") == pid1 and j.get("uptime_seconds") >= 0, j)

    # 9. idempotent start
    st, j = jreq("POST", "/api/frp/action", {"action": "start"})
    check("start idempotent", j.get("ok") is True and j.get("pid") == pid1 and "已在运行" in (j.get("message") or ""), j)

    # 10. log contains startup marker
    time.sleep(1.2)
    st, j = jreq("GET", "/api/frp/log?lines=50")
    check("log api", j.get("ok") is True and "fake frpc starting" in (j.get("logs") or "") and "heartbeat" in (j.get("logs") or ""), (j.get("logs") or "")[-200:])

    # 11. overwriting config keeps a .bak copy of previous version
    good2 = good + "# v2\n"
    st, j = jreq("POST", "/api/frp/config", {"content": good2})
    check("save v2 creates .bak", j.get("ok") is True and os.path.isfile(cfg_path + ".bak") and open(cfg_path + ".bak", encoding="utf-8").read() == good, j)

    # 12. restart -> new pid, still running
    time.sleep(1.2)
    st, j = jreq("POST", "/api/frp/action", {"action": "restart"})
    check("restart ok", j.get("ok") is True and j.get("running") is True and int(j.get("pid") or 0) > 0, j)
    check("restart new pid", j.get("pid") != pid1, (pid1, j.get("pid")))
    pid2 = j.get("pid")

    # 13. stop
    st, j = jreq("POST", "/api/frp/action", {"action": "stop"})
    check("stop ok", j.get("ok") is True and j.get("running") is False, j)
    time.sleep(0.3)
    gone = not os.path.exists("/proc/%d" % pid2)
    dbg = ""
    if not gone:
        try:
            dbg = open("/proc/%d/stat" % pid2).read()[:120] + " | " + open("/proc/%d/cmdline" % pid2).read().replace("\0", " ")
        except OSError as e:
            dbg = str(e)
    check("process actually gone and reaped (no zombie)", gone, dbg)
    st, j = jreq("GET", "/api/frp/status")
    check("status stopped", j.get("running") is False and j.get("pid") == 0, j)

    # 14. stop again -> harmless
    st, j = jreq("POST", "/api/frp/action", {"action": "stop"})
    check("stop when stopped ok", j.get("ok") is True and "未在运行" in (j.get("message") or ""), j)

    # 15. log still readable after stop (contains shutdown marker)
    st, j = jreq("GET", "/api/frp/log?lines=80")
    check("log shows shutdown", "fake frpc stopping" in (j.get("logs") or ""), (j.get("logs") or "")[-200:])

    # ---------- 多节点 / 多格式 ----------
    st, j = jreq("GET", "/api/frp/nodes")
    check("nodes list has default", j.get("ok") is True and j.get("total") == 1 and j["nodes"][0]["id"] == "default" and j["nodes"][0]["format"] == "toml", j)

    created = {}
    for fmt, label in (("ini", "INI 节点"), ("json", "JSON 节点"), ("yaml", "YAML 节点")):
        st, j = jreq("POST", "/api/frp/nodes/create", {"name": label, "format": fmt})
        check("create %s node" % fmt, j.get("ok") is True and j.get("format") == fmt and str(j.get("id", "")).startswith("n"), j)
        if j.get("ok"):
            created[fmt] = j["id"]
            cp = j["config"]["path"]
            check("%s node file exists with ext" % fmt, os.path.isfile(cp) and cp.endswith("." + fmt) and os.path.dirname(cp).endswith("/nodes"), cp)
            check("%s node template non-empty" % fmt, open(cp, encoding="utf-8").read().strip() != "")
            check("%s node separate log" % fmt, (j.get("log_path") or "").endswith("%s.log" % j["id"]), j.get("log_path"))
    check("all formats created", len(created) == 3, created)

    st, j = jreq("POST", "/api/frp/nodes/create", {"name": "INI 节点", "format": "ini"})
    check("duplicate node name rejected", j.get("ok") is False and "已存在" in (j.get("error") or ""), j)
    st, j = jreq("POST", "/api/frp/nodes/create", {"name": "bad", "format": "xml"})
    check("bad format rejected", j.get("ok") is False, j)
    st, j = jreq("POST", "/api/frp/nodes/create", {"name": "  ", "format": "toml"})
    check("empty node name rejected", j.get("ok") is False, j)

    samples = {
        "ini": "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\ntoken = abc\n\n[mon]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 8099\nremote_port = 28099\n",
        "json": '{"serverAddr":"127.0.0.1","serverPort":7000,"auth":{"token":"abc"},"proxies":[{"name":"mon","type":"tcp","localIP":"127.0.0.1","localPort":8099,"remotePort":28099}]}\n',
        "yaml": "serverAddr: 127.0.0.1\nserverPort: 7000\nauth:\n  token: abc\nproxies:\n  - name: mon\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 8099\n    remotePort: 28099\n",
    }
    for fmt, text in samples.items():
        st, j = jreq("POST", "/api/frp/config", {"id": created[fmt], "content": text})
        check("save %s config by node id" % fmt, j.get("ok") is True and j.get("verified") is True and j.get("id") == created[fmt], j)
        st, j = jreq("GET", "/api/frp/config?id=" + created[fmt])
        check("read back %s config" % fmt, j.get("ok") is True and j.get("content") == text and j.get("format") == fmt, j)

    st, j = jreq("GET", "/api/frp/config")
    check("legacy config API targets default node", j.get("id") == "default" and j.get("format") == "toml" and j.get("content") == good2, j)

    st, j = jreq("POST", "/api/frp/action", {"id": "default", "action": "start"})
    check("start default node", j.get("ok") is True and j.get("running") is True, j)
    st, j = jreq("POST", "/api/frp/action", {"id": created["ini"], "action": "start"})
    check("start ini node", j.get("ok") is True and j.get("running") is True, j)
    pid_ini = j.get("pid")
    st, j = jreq("GET", "/api/frp/nodes")
    ids_running = sorted(n["id"] for n in j["nodes"] if n["running"])
    check("multi-node running concurrently", j.get("running") == 2 and ids_running == sorted(["default", created["ini"]]), (j.get("running"), ids_running))
    time.sleep(1.2)
    st, j = jreq("GET", "/api/frp/log?id=" + created["ini"] + "&lines=30")
    check("ini node has its own log", "fake frpc starting" in (j.get("logs") or ""), (j.get("logs") or "")[-160:])

    st, j = jreq("POST", "/api/frp/nodes/delete", {"id": created["ini"]})
    check("delete running node", j.get("ok") is True, j)
    time.sleep(0.3)
    check("deleted node process gone and reaped", not os.path.exists("/proc/%d" % pid_ini), pid_ini)
    check("deleted node file removed", not os.path.exists(os.path.join(FRP_DIR, "nodes", created["ini"] + ".ini")), "still exists")
    st, j = jreq("GET", "/api/frp/nodes")
    check("node removed from list", all(n["id"] != created["ini"] for n in j["nodes"]) and j.get("running") == 1, j)
    st, j = jreq("GET", "/api/frp/status?id=" + created["ini"])
    check("deleted node status rejected", j.get("ok") is False and "不存在" in (j.get("error") or ""), j)

    st, j = jreq("POST", "/api/frp/nodes/delete", {"id": "default"})
    check("default node cannot be deleted", j.get("ok") is False, j)

    jreq("POST", "/api/frp/action", {"id": "default", "action": "stop"})
    for nid in list(created.values()):
        if nid != created["ini"]:
            jreq("POST", "/api/frp/nodes/delete", {"id": nid})
    st, j = jreq("GET", "/api/frp/nodes")
    check("cleanup leaves only default node", j.get("total") == 1 and j["nodes"][0]["id"] == "default" and j.get("running") == 0, j)

    print("\n%d passed, %d failed" % (PASS, FAIL))
    shutil.rmtree(FRP_DIR, ignore_errors=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
