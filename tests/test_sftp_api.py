#!/usr/bin/env python3
"""End-to-end API tests for the SFTP-style transfer endpoints (run against a test instance)."""
import base64
import hashlib
import io
import json
import os
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

BASE = os.environ.get("HM_BASE", "http://127.0.0.1:18099")
HM_USER = os.environ.get("HM_USER", "admin")
HM_PASS = os.environ.get("HM_PASS", "test-pass-123")
AUTH = "Basic " + base64.b64encode(("%s:%s" % (HM_USER, HM_PASS)).encode()).decode()
WORK = "/tmp/hmtest-up"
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


def req(method, path, body=None, headers=None, auth=True):
    h = dict(headers or {})
    if auth:
        h["Authorization"] = AUTH
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def jreq(method, path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    h = {"Content-Type": "application/json"} if body is not None else {}
    st, hd, raw = req(method, path, body, h)
    try:
        return st, json.loads(raw.decode())
    except Exception:
        return st, {"raw": raw[:200]}


def q(s):
    return urllib.parse.quote(s, safe="")


def main():
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    # refresh dir listing after out-of-band fs changes is fine (same host)

    # 1. mkdir via API
    sub = WORK + "/子目录"
    st, j = jreq("POST", "/api/files/mkdir", {"path": sub})
    check("mkdir api", j.get("ok") is True, j)

    # 2. small upload
    data = b"hello world"
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "hello.txt", "size": len(data)})
    check("init small", j.get("ok") and j.get("offset") == 0 and not j.get("done"), j)
    uid = j["id"]
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=0" % q(uid), data, {"Content-Type": "application/octet-stream"})
    jj = json.loads(raw)
    check("chunk small done", st == 200 and jj.get("ok") and jj.get("done") is True, (st, jj))
    check("small content", open(WORK + "/hello.txt", "rb").read() == data)
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=0" % q(uid), data, {"Content-Type": "application/octet-stream"})
    check("re-upload same file allowed", raw.find(b'"done":true') >= 0, raw[:200])

    # zero-byte
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "empty.txt", "size": 0})
    check("zero-byte init done", j.get("ok") and j.get("done") is True and os.path.getsize(WORK + "/empty.txt") == 0, j)

    # 3. multi-chunk 20MB
    big = os.urandom(20 * 1024 * 1024 + 123)
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "大文件 big.bin", "size": len(big)})
    check("init big", j.get("ok"), j)
    uid = j["id"]
    CH = 8 * 1024 * 1024
    off = 0
    done = False
    while off < len(big) and not done:
        part = big[off:off + CH]
        st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=%d" % (q(uid), off), part, {"Content-Type": "application/octet-stream"})
        jj = json.loads(raw)
        ok = jj.get("ok")
        done = bool(jj.get("done"))
        off = int(jj.get("offset", off))
        if not ok:
            check("big chunk at %d" % off, False, jj)
            break
    got = open(WORK + "/大文件 big.bin", "rb").read()
    check("big upload hash", hashlib.sha256(got).hexdigest() == hashlib.sha256(big).hexdigest() and len(got) == len(big))

    # 4. resume: first chunk, then init again reports offset, then finish
    data2 = os.urandom(10 * 1024 * 1024)
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "resume.bin", "size": len(data2)})
    uid2 = j["id"]
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=0" % q(uid2), data2[:CH], {"Content-Type": "application/octet-stream"})
    check("resume first chunk", json.loads(raw).get("offset") == CH, raw[:200])
    # .part must be hidden from list
    st, j = jreq("GET", "/api/files/list?path=" + q(WORK))
    names = [e["name"] for e in j.get("entries", [])]
    check("part hidden in list", not any(n.startswith(".ayane-upload-") for n in names), names)
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "resume.bin", "size": len(data2)})
    check("re-init returns offset", j.get("offset") == CH and not j.get("done"), j)
    # wrong offset → 409 with offset
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=0" % q(uid2), b"x" * 10, {"Content-Type": "application/octet-stream"})
    jj = json.loads(raw)
    check("wrong offset 409", st == 409 and jj.get("offset") == CH, (st, jj))
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=%s&offset=%d" % (q(uid2), CH), data2[CH:], {"Content-Type": "application/octet-stream"})
    jj = json.loads(raw)
    check("resume finish", jj.get("ok") and jj.get("done") is True, jj)
    check("resume content", open(WORK + "/resume.bin", "rb").read() == data2)

    # 5. cancel
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "cancel.bin", "size": 1000000})
    uid3 = j["id"]
    req("POST", "/api/files/upload/chunk?id=%s&offset=0" % q(uid3), b"z" * 1000, {"Content-Type": "application/octet-stream"})
    st, j = jreq("POST", "/api/files/upload/cancel", {"id": uid3})
    check("cancel ok", j.get("ok") is True, j)
    st, j = jreq("GET", "/api/files/list?path=" + q(WORK))
    names = [e["name"] for e in j.get("entries", [])]
    check("no part files after cancel", not any(n.startswith(".ayane-upload-") for n in names), names)

    # 6. invalid name / dir
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "../evil", "size": 1})
    check("invalid name rejected", j.get("ok") is False, j)
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK, "name": "a/b", "size": 1})
    check("slash name rejected", j.get("ok") is False, j)
    st, j = jreq("POST", "/api/files/upload/init", {"dir": WORK + "/nope", "name": "x", "size": 1})
    check("missing dir rejected", j.get("ok") is False, j)

    # 7. auth required
    st, hd, raw = req("GET", "/api/files/list?path=/", auth=False)
    check("auth 401", st == 401, st)
    st, hd, raw = req("POST", "/api/files/upload/chunk?id=x&offset=0", b"abc", {"Content-Type": "application/octet-stream"}, auth=False)
    check("chunk auth 401", st == 401, st)

    # 8. streaming download + Range
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/hello.txt"))
    check("download full", st == 200 and raw == data and hd.get("Accept-Ranges") == "bytes" and hd.get("Content-Length") == str(len(data)), (st, hd))
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/hello.txt"), headers={"Range": "bytes=0-4"})
    check("range 0-4", st == 206 and raw == b"hello" and hd.get("Content-Range") == "bytes 0-4/11", (st, hd, raw))
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/hello.txt"), headers={"Range": "bytes=6-"})
    check("range 6-", st == 206 and raw == b"world" and hd.get("Content-Range") == "bytes 6-10/11", (st, hd, raw))
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/hello.txt"), headers={"Range": "bytes=-5"})
    check("range suffix", st == 206 and raw == b"world", (st, hd, raw))
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/hello.txt"), headers={"Range": "bytes=50-60"})
    check("range 416", st == 416 and hd.get("Content-Range") == "bytes */11", (st, hd))
    st, hd, raw = req("GET", "/api/files/download?path=" + q(WORK + "/nope.txt"))
    check("download 404", st == 404, st)

    # 9. large download (60MB file through streaming, >50MB old limit)
    bigpath = WORK + "/stream60.bin"
    blob = os.urandom(60 * 1024 * 1024)
    open(bigpath, "wb").write(blob)
    st, hd, raw = req("GET", "/api/files/download?path=" + q(bigpath))
    check("large download 60MB", st == 200 and len(raw) == len(blob) and hashlib.sha256(raw).digest() == hashlib.sha256(blob).digest(), (st, len(raw)))
    rng = blob[50 * 1024 * 1024: 50 * 1024 * 1024 + 1024]
    st, hd, raw = req("GET", "/api/files/download?path=" + q(bigpath), headers={"Range": "bytes=%d-%d" % (50 * 1024 * 1024, 50 * 1024 * 1024 + 1023)})
    check("large range 206", st == 206 and raw == rng, (st, len(raw)))
    os.remove(bigpath)

    # 10. directory zip stream
    zd = WORK + "/打包测试"
    os.makedirs(zd + "/sub/空目录", exist_ok=True)
    open(zd + "/a.txt", "w", encoding="utf-8").write("A" * 100)
    open(zd + "/sub/中文 文件名.txt", "w", encoding="utf-8").write("中文内容")
    open(zd + "/.ayane-upload-deadbeef.part", "wb").write(b"PART")
    os.symlink("/etc/hostname", zd + "/link-out")
    st, hd, raw = req("GET", "/api/files/download-dir?path=" + q(zd))
    check("zip status/type", st == 200 and hd.get("Content-Type") == "application/zip" and ".zip" in hd.get("Content-Disposition", ""), (st, hd))
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
        nl = zf.namelist()
        check("zip entries", ("打包测试/a.txt" in nl and "打包测试/sub/中文 文件名.txt" in nl and "打包测试/sub/空目录/" in nl), nl)
        check("zip content", zf.read("打包测试/a.txt") == b"A" * 100 and zf.read("打包测试/sub/中文 文件名.txt").decode("utf-8") == "中文内容")
        check("zip skips part+symlink", not any(".part" in n for n in nl) and not any("link-out" in n for n in nl), nl)
    except Exception as e:  # noqa: BLE001
        check("zip parse", False, repr(e))
    st, hd, raw = req("GET", "/api/files/download-dir?path=" + q(WORK + "/nope"))
    check("zip missing dir 404", st == 404, st)

    # 11. page + js served
    st, hd, raw = req("GET", "/")
    check("index page has dual pane", st == 200 and b"fmLcQueue" in raw and b"20261226b" in raw)
    st, hd, raw = req("GET", "/static/ops.js")
    check("ops.js new code", st == 200 and b"fmLcQueue" in raw and b"/api/files/upload/chunk" in raw)

    print("\nRESULT: %d passed, %d failed" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
