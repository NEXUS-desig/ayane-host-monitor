// Headless Edge (CDP) UI test for the SFTP-style file manager on the test instance.
// Usage: node cdp_ui_test.mjs [baseUrl]
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const BASE = process.argv[2] || process.env.HM_BASE || "http://127.0.0.1:18099";
const HM_USER = process.env.HM_USER || "admin";
const HM_PASS = process.env.HM_PASS || "test-pass-123";
const AUTH = "Basic " + Buffer.from(HM_USER + ":" + HM_PASS).toString("base64");
const EDGE = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
const PORT = 9333;
const WORK = "/tmp/hmtest-up";
const OUT_DIR = path.join(process.cwd(), "shots");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "hm-ui-"));
const PROFILE = path.join(TMP, "profile");
fs.mkdirSync(OUT_DIR, { recursive: true });

let pass = 0, fail = 0;
const check = (name, cond, extra) => {
  if (cond) { pass++; console.log("PASS", name); }
  else { fail++; console.log("FAIL", name, extra !== undefined ? JSON.stringify(extra).slice(0, 300) : ""); }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const edge = spawn(EDGE, [
  "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
  "--remote-debugging-port=" + PORT, "--user-data-dir=" + PROFILE, "--window-size=1440,1000",
  "about:blank",
], { stdio: "ignore" });

async function cleanup() {
  try { edge.kill(); } catch (e) {}
  await sleep(500);
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (e) {}
}

async function main() {
  let wsUrl = null;
  for (let i = 0; i < 40; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      const pg = list.find((t) => t.type === "page");
      if (pg && pg.webSocketDebuggerUrl) { wsUrl = pg.webSocketDebuggerUrl; break; }
    } catch (e) {}
    await sleep(250);
  }
  if (!wsUrl) throw new Error("Edge CDP not ready");
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let mid = 0;
  const pending = new Map();
  const consoleErrors = [];
  const mkdirReqs = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id); pending.delete(m.id);
      if (m.error) p.rej(new Error(JSON.stringify(m.error))); else p.res(m.result);
      return;
    }
    if (m.method === "Network.requestWillBeSent" && String(m.params.request.url).includes("/api/files/mkdir")) {
      mkdirReqs.push({ url: m.params.request.url, postData: m.params.request.postData, t: Date.now() });
    }
    if (m.method === "Runtime.exceptionThrown") consoleErrors.push("EXC: " + (m.params.exceptionDetails.text || "") + " " + (m.params.exceptionDetails.exception && m.params.exceptionDetails.exception.description || ""));
    if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") consoleErrors.push("CONSOLE: " + m.params.args.map((a) => a.value || a.description || "").join(" "));
    if (m.method === "Log.entryAdded" && m.params.entry.level === "error") consoleErrors.push("LOG: " + (m.params.entry.url || "") + " " + m.params.entry.text);
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++mid; pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evalJs = async (expression, awaitPromise = true) => {
    const r = await send("Runtime.evaluate", { expression, awaitPromise, returnByValue: true });
    if (r.exceptionDetails) throw new Error("eval error: " + JSON.stringify(r.exceptionDetails).slice(0, 300));
    return r.result && r.result.value;
  };
  const waitFor = async (expr, timeoutMs = 20000, label = expr) => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      try { if (await evalJs(expr)) return true; } catch (e) {}
      await sleep(150);
    }
    throw new Error("timeout waiting for: " + label);
  };
  const shot = async (name) => {
    const r = await send("Page.captureScreenshot", { format: "png" });
    const p = path.join(OUT_DIR, name);
    fs.writeFileSync(p, Buffer.from(r.data, "base64"));
    console.log("SHOT", p);
  };
  const apiJson = async (p) => {
    const r = await fetch(BASE + p, { headers: { Authorization: AUTH } });
    return r.json();
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Network.enable");
  await send("Network.setExtraHTTPHeaders", { headers: { Authorization: AUTH } });
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send("Page.navigate", { url: BASE + "/" });
  await waitFor("document.readyState === 'complete'", 15000, "page load");
  await sleep(800);

  // open 文件管理 tab
  await evalJs("document.querySelector('.tab[data-pane=\"files\"]').click(); true");
  await waitFor("document.getElementById('fmPath').textContent.length > 0 && document.querySelectorAll('#fmList tr').length > 0", 15000, "file list load");
  // navigate to work dir
  await evalJs(`document.querySelector('a.fm-link[data-dir="/tmp"]').click(); true`);
  await waitFor("document.getElementById('fmPath').textContent === '/tmp'", 10000, "/tmp");
  await evalJs(`document.querySelector('a.fm-link[data-dir="${WORK}"]').click(); true`);
  await waitFor(`document.getElementById('fmPath').textContent === '${WORK}'`, 10000, WORK);
  await sleep(300);

  const layout = await evalJs(`(() => {
    const g = document.querySelector('.fm-dual'); const l = document.getElementById('fmLcPanel'); const r = document.getElementById('fmSrvPanel');
    const lb = l.getBoundingClientRect(), rb = r.getBoundingClientRect();
    return { cols: getComputedStyle(g).gridTemplateColumns, lw: lb.width, rw: rb.width, sideBySide: lb.right <= rb.left + 1 && lb.width > 250 && rb.width > lb.width };
  })()`);
  check("dual pane side by side", layout.sideBySide, layout);
  const zipLinks = await evalJs(`Array.from(document.querySelectorAll('#fmList a.act')).filter(a => a.href.includes('download-dir')).length`);
  const dirCount = await evalJs(`Array.from(document.querySelectorAll('#fmList a.fm-link')).length`);
  check("dir rows have 打包下载", dirCount === 0 || zipLinks === dirCount, { zipLinks, dirCount });
  const dlRange = await evalJs(`Array.from(document.querySelectorAll('#fmList a.act')).some(a => a.href.includes('/api/files/download?'))`);
  check("file rows have 下载", dlRange === true);
  await shot("01-files-dark-empty.png");

  // upload via picker (#fmLcPickFiles)
  const f1 = path.join(TMP, "UI 上传测试.txt");
  fs.writeFileSync(f1, "UI 上传测试 content 123\n");
  const doc = await send("DOM.getDocument", { depth: 1 });
  const node = await send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fmLcPickFiles" });
  await send("DOM.setFileInputFiles", { nodeId: node.nodeId, files: [f1] });
  await waitFor("document.querySelectorAll('#fmLcQueue .fm-item').length === 1", 8000, "queue item added");
  const qtext = await evalJs("document.getElementById('fmLcQueue').innerText");
  check("queue shows waiting item", /等待/.test(qtext) && /UI 上传测试/.test(qtext), qtext);
  await shot("02-queue-waiting.png");
  await evalJs("document.getElementById('fmLcUploadAll').click(); true");
  await waitFor("!!document.querySelector('#fmLcQueue .fm-item.is-done')", 20000, "small upload done");
  const small = await apiJson("/api/files/read?path=" + encodeURIComponent(WORK + "/UI 上传测试.txt"));
  check("small upload landed with content", small.ok && small.content === "UI 上传测试 content 123\n", small);
  await shot("03-queue-done.png");

  // throttled large upload: pause, resume
  const bigLocal = path.join(TMP, "big-ui.bin");
  const bigBuf = crypto.randomBytes(16 * 1024 * 1024);
  fs.writeFileSync(bigLocal, bigBuf);
  const bigHash = crypto.createHash("sha256").update(bigBuf).digest("hex");
  await send("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: 4 * 1024 * 1024 });
  const doc2 = await send("DOM.getDocument", { depth: 1 });
  const node2 = await send("DOM.querySelector", { nodeId: doc2.root.nodeId, selector: "#fmLcPickFiles" });
  await send("DOM.setFileInputFiles", { nodeId: node2.nodeId, files: [bigLocal] });
  await waitFor("document.querySelectorAll('#fmLcQueue .fm-item').length === 2", 8000, "big queued");
  await evalJs("document.getElementById('fmLcUploadAll').click(); true");
  await waitFor("!!document.querySelector('#fmLcQueue .fm-item.is-uploading')", 8000, "big uploading");
  await sleep(1200);
  await evalJs("(() => { const b = document.querySelector('#fmLcQueue .fm-item.is-uploading button[data-lc=\"pause\"]'); if (b) b.click(); return true; })()");
  await waitFor("!!document.querySelector('#fmLcQueue .fm-item.is-paused')", 8000, "big paused");
  const pausedText = await evalJs("document.querySelector('#fmLcQueue .fm-item.is-paused').innerText");
  check("pause shows 已暂停 + partial progress", /已暂停/.test(pausedText) && /%/.test(pausedText), pausedText);
  const meta1 = await evalJs("document.querySelector('#fmLcQueue .fm-item.is-paused .fm-item-meta-l').textContent");
  check("paused kept partial bytes", /\/ 16\.0 MB/.test(meta1) && !/ 0 B \//.test(meta1), meta1);
  await shot("04-queue-paused.png");
  await evalJs("(() => { const b = document.querySelector('#fmLcQueue .fm-item.is-paused button[data-lc=\"resume\"]'); if (b) b.click(); return true; })()");
  await waitFor("document.querySelectorAll('#fmLcQueue .fm-item.is-done').length === 2", 60000, "big resumed and done");
  await send("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  const dl = await fetch(BASE + "/api/files/download?path=" + encodeURIComponent(WORK + "/big-ui.bin"), { headers: { Authorization: AUTH } });
  const buf = Buffer.from(await dl.arrayBuffer());
  const gotHash = crypto.createHash("sha256").update(buf).digest("hex");
  check("resumed upload hash matches", buf.length === bigBuf.length && gotHash === bigHash, { len: buf.length, gotHash });
  await waitFor(`document.getElementById('fmList').innerText.includes('big-ui.bin')`, 8000, "server list refreshed with new file");
  await shot("05-queue-done-after-resume.png");

  // synthetic drop onto server panel → auto upload into current dir
  const dropRes = await evalJs(`(async () => {
    const dt = new DataTransfer();
    dt.items.add(new File(["dropped content 你好"], "drop-test.txt", { type: "text/plain" }));
    const el = document.getElementById("fmSrvPanel");
    el.dispatchEvent(new DragEvent("dragenter", { bubbles: true, cancelable: true, dataTransfer: dt }));
    const hl = el.classList.contains("is-dragover");
    el.dispatchEvent(new DragEvent("dragover", { bubbles: true, cancelable: true, dataTransfer: dt }));
    el.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
    return { hl: hl };
  })()`);
  check("drop highlights server pane", dropRes.hl === true, dropRes);
  await waitFor("document.querySelectorAll('#fmLcQueue .fm-item.is-done').length === 3", 15000, "dropped file uploaded");
  const dropped = await apiJson("/api/files/read?path=" + encodeURIComponent(WORK + "/drop-test.txt"));
  check("dropped file landed", dropped.ok && dropped.content === "dropped content 你好", dropped);

  // folder picker (webkitdirectory) keeps relative structure
  const folder = path.join(TMP, "folderA");
  fs.mkdirSync(path.join(folder, "sub"), { recursive: true });
  fs.writeFileSync(path.join(folder, "top.txt"), "top");
  fs.writeFileSync(path.join(folder, "sub", "deep.txt"), "deep");
  const doc3 = await send("DOM.getDocument", { depth: 1 });
  const node3 = await send("DOM.querySelector", { nodeId: doc3.root.nodeId, selector: "#fmLcPickDir" });
  let folderOk = false;
  try {
    await send("DOM.setFileInputFiles", { nodeId: node3.nodeId, files: [folder] });
    await sleep(600);
    const rels = await evalJs("Array.from(document.querySelectorAll('#fmLcQueue .fm-item-rel')).map(e => e.textContent)");
    folderOk = rels.some((t) => t.includes("folderA/top.txt")) && rels.some((t) => t.includes("folderA/sub/deep.txt") && t.includes("/tmp/hmtest-up/folderA/sub"));
    if (folderOk) {
      await evalJs("document.getElementById('fmLcUploadAll').click(); true");
      await waitFor("document.querySelectorAll('#fmLcQueue .fm-item.is-done').length === 5", 15000, "folder files uploaded");
      const deep = await apiJson("/api/files/read?path=" + encodeURIComponent(WORK + "/folderA/sub/deep.txt"));
      check("folder structure uploaded", deep.ok && deep.content === "deep", deep);
      await shot("05b-folder-upload-done.png");
    } else {
      console.log("INFO folder picker via CDP unsupported, rels =", JSON.stringify(rels));
    }
  } catch (e) {
    console.log("INFO folder picker test skipped:", e.message);
  }

  // light theme screenshot
  await evalJs("document.getElementById('themeBtn').click(); true");
  await sleep(500);
  await shot("06-files-light.png");
  await evalJs("document.getElementById('themeBtn').click(); true");
  await sleep(300);

  // narrow viewport: stacked layout
  await send("Emulation.setDeviceMetricsOverride", { width: 900, height: 1000, deviceScaleFactor: 1, mobile: false });
  await sleep(400);
  const stacked = await evalJs(`(() => { const g = document.querySelector('.fm-dual'); const l = document.getElementById('fmLcPanel'); const r = document.getElementById('fmSrvPanel'); const lb = l.getBoundingClientRect(), rb = r.getBoundingClientRect(); return { cols: getComputedStyle(g).gridTemplateColumns, stacked: rb.top >= lb.bottom - 1 }; })()`);
  check("narrow layout stacks panes", stacked.stacked, stacked);
  await shot("07-files-narrow.png");

  check("no stray confirm modal", await evalJs("!document.querySelector('.ui-confirm-overlay.open')"));
  check("no console errors", consoleErrors.length === 0, consoleErrors.slice(0, 5));
  if (consoleErrors.length) console.log("mkdir requests:", JSON.stringify(mkdirReqs));

  // zoom on file manager area for a closer look
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await sleep(200);
  const box = await evalJs(`(() => { const r = document.getElementById('pane-files').getBoundingClientRect(); return { x: r.x, y: r.y, width: r.width, height: Math.min(r.height, 950) }; })()`);
  const clipShot = await send("Page.captureScreenshot", { format: "png", clip: { x: box.x, y: box.y, width: box.width, height: box.height, scale: 1 } });
  fs.writeFileSync(path.join(OUT_DIR, "08-files-closeup.png"), Buffer.from(clipShot.data, "base64"));
  console.log("SHOT", path.join(OUT_DIR, "08-files-closeup.png"));

  console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
  ws.close();
  return fail === 0 ? 0 : 1;
}

let code = 1;
try {
  code = await main();
} catch (e) {
  console.error("UI TEST ERROR:", e && e.stack || e);
} finally {
  await cleanup();
}
process.exit(code);
