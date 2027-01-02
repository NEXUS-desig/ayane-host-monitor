/* Host monitor 扩展面板：文件管理 / 用户管理 / SSH 登录 / 海外拦截 / 服务 / 日志 / 更新 / 磁盘网络 / 自动纠错 */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const T = (zh, vars) => { try { return window.AyaneI18n ? window.AyaneI18n.t(zh, vars) : zh; } catch (e) { return zh; } };
  const fmtSize = (n) => {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  };
  let toastTimer = null;
  function toast(msg, ok) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "toast show " + (ok ? "ok" : "bad");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast"; }, 3800);
  }
  async function api(path) {
    const res = await fetch(path, { cache: "no-store", headers: { Accept: "application/json" } });
    let j = null;
    try { j = await res.json(); } catch (e) { j = { ok: false, error: "HTTP " + res.status }; }
    if (j && j.ok === undefined) j.ok = res.ok;
    return j;
  }
  async function post(path, body) {
    const res = await fetch(path, {
      method: "POST", cache: "no-store",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body || {}),
    });
    let j = null;
    try { j = await res.json(); } catch (e) { j = { ok: false, error: "HTTP " + res.status }; }
    if (j && j.ok === undefined) j.ok = res.ok;
    return j;
  }
  function busy(btn, on, text) {
    if (!btn) return;
    if (on) { btn.dataset.old = btn.textContent; btn.disabled = true; if (text) btn.textContent = text; }
    else { btn.disabled = false; if (btn.dataset.old) btn.textContent = btn.dataset.old; }
  }

  /* ---------------- 标签页 ---------------- */
  const loaders = {};
  let activePane = "overview";
  function showPane(name) {
    activePane = name;
    document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("is-active", b.dataset.pane === name));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("is-active", p.id === "pane-" + name));
    if (name === "overview" && typeof window.__hostmonRedraw === "function") { setTimeout(function () { window.__hostmonRedraw(); }, 30); }
    if (loaders[name]) { try { loaders[name](); } catch (e) { console.error(e); } }
  }
  document.addEventListener("click", (ev) => {
    const tab = ev.target && ev.target.closest ? ev.target.closest("#tabs .tab") : null;
    if (tab) showPane(tab.dataset.pane);
  });

  /* ---------------- 文件管理 ---------------- */
  let fmCurrent = "/";
  let fmSearchMode = false;
  let fmIdxPath = "";
  let fmIdxWarmTimer = null;
  function fmIdxRender(j, elapsedMs) {
    const el = $("fmIdxInfo");
    if (!el) return;
    let text = "";
    if (j && j.refreshing && !j.indexed) text = T("索引：构建中…");
    else if (j && j.indexed) {
      text = T("索引：{n} 项 · {age}s 前构建（{build} ms）", { n: j.entries || 0, age: j.age_s == null ? 0 : j.age_s, build: j.build_ms || 0 });
      if (j.truncated) text = T("索引：{n} 项（已截断） · {age}s 前构建（{build} ms）", { n: j.entries || 0, age: j.age_s == null ? 0 : j.age_s, build: j.build_ms || 0 });
      if (j.refreshing) text += " · " + T("后台刷新中…");
    } else text = T("索引：未建立");
    if (elapsedMs != null) text += " · " + T("搜索 {ms} ms", { ms: elapsedMs });
    el.textContent = text;
  }
  async function fmIdxStatus(path) {
    const j = await api("/api/files/index/status?path=" + encodeURIComponent(path || "/"));
    if (j && j.ok && fmIdxPath === path) fmIdxRender(j);
    return j;
  }
  function fmWarm(path) {
    fmIdxPath = path || "/";
    fmIdxRender({ indexed: false, refreshing: false });
    post("/api/files/index/warm", { path: fmIdxPath }).then((r) => {
      if (!r || !r.ok) return;
      if (r.started) {
        fmIdxRender({ indexed: false, refreshing: true });
        clearTimeout(fmIdxWarmTimer);
        fmIdxWarmTimer = setTimeout(() => { if (fmIdxPath === path) fmIdxStatus(path); }, 1500);
      } else {
        fmIdxRender({ indexed: true, entries: r.entries, build_ms: r.build_ms, age_s: 0, refreshing: !!r.refreshing, truncated: r.truncated });
      }
    });
  }
  loaders.files = () => { fmLoad(fmCurrent || "/"); fmTaskResume(); };
  async function fmLoad(path) {
    const j = await api("/api/files/list?path=" + encodeURIComponent(path || "/"));
    if (!j.ok) { toast(j.error || T("读取目录失败"), false); return; }
    fmSearchMode = false;
    fmCurrent = j.path;
    $("fmPath").textContent = j.path;
    $("fmPathInput").value = j.path;
    lcEnsuredDirs.add(j.path);
    j.entries.forEach((e) => { if (e.type === "dir") lcEnsuredDirs.add(e.path); });
    $("fmUp").disabled = j.path === "/";
    if (fmIdxPath !== j.path) fmWarm(j.path);
    const rows = j.entries.map((e) => {
      const icon = e.type === "dir" ? "📁" : e.type === "link" ? "🔗" : "📄";
      const nameHtml = e.type === "dir"
        ? '<a href="#" class="fm-link no-i18n" data-dir="' + esc(e.path) + '">' + icon + " " + esc(e.name) + "</a>"
        : '<span class="fm-name no-i18n">' + icon + " " + esc(e.name) + "</span>";
      const acts = [];
      if (e.type === "dir") acts.push('<a class="act" href="/api/files/download-dir?path=' + encodeURIComponent(e.path) + '">' + esc(T("打包下载")) + '</a>');
      if (e.type === "file") acts.push('<button class="act" type="button" data-fm="edit" data-path="' + esc(e.path) + '">' + esc(T("编辑")) + '</button>');
      if (e.type === "file") acts.push('<a class="act" href="/api/files/download?path=' + encodeURIComponent(e.path) + '">' + esc(T("下载")) + '</a>');
      acts.push('<button class="act" type="button" data-fm="rename" data-path="' + esc(e.path) + '">' + esc(T("重命名")) + '</button>');
      acts.push('<button class="act danger" type="button" data-fm="delete" data-path="' + esc(e.path) + '">' + esc(T("删除")) + '</button>');
      return "<tr><td>" + nameHtml + "</td><td class=\"num\">" + (e.type === "dir" ? "—" : fmtSize(e.size)) +
        "</td><td class=\"no-i18n\">" + esc(e.mtime) + "</td><td class=\"mono no-i18n\">" + esc(e.mode) + "</td><td class=\"no-i18n\">" + esc(e.owner) +
        '</td><td class="num"><span class="fm-actions">' + acts.join("") + "</span></td></tr>";
    }).join("");
    $("fmList").innerHTML = rows || '<tr><td colspan="6"><div class="empty">' + esc(T("空目录")) + '</div></td></tr>';
  }
  document.addEventListener("click", async (ev) => {
    const a = ev.target && ev.target.closest ? ev.target.closest("a.fm-link") : null;
    if (a) { ev.preventDefault(); fmLoad(a.dataset.dir); return; }
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-fm]") : null;
    if (!b) return;
    const p = b.dataset.path;
    if (b.dataset.fm === "edit") {
      const j = await api("/api/files/read?path=" + encodeURIComponent(p));
      if (!j.ok) { toast(j.error || T("读取失败"), false); return; }
      if (j.binary) { toast(T("二进制文件无法在线编辑，请下载后修改"), false); return; }
      $("fmEditorPanel").hidden = false;
      $("fmEditPath").textContent = p;
      $("fmEditor").value = j.content;
      $("fmEditHint").textContent = T("大小 {size} · 修改于 {mtime}", { size: fmtSize(j.size), mtime: j.mtime });
      $("fmEditorPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (b.dataset.fm === "delete") {
      if (!(await uiConfirm(T("确定删除「{path}」？目录会连同其中内容一起删除，不可恢复。", { path: p }), { okText: T("删除") }))) return;
      const r = await post("/api/files/delete", { path: p });
      toast(r.message || r.error || T(r.ok ? "已删除" : "删除失败"), r.ok);
      if (r.ok) fmLoad(fmCurrent);
    } else if (b.dataset.fm === "rename") {
      const nn = prompt(T("新路径："), p);
      if (!nn || nn === p) return;
      const r = await post("/api/files/rename", { path: p, new_path: nn });
      toast(r.message || r.error || T(r.ok ? "已重命名" : "重命名失败"), r.ok);
      if (r.ok) fmLoad(fmCurrent);
    }
  });
  function bind(id, evName, fn) { const el = $(id); if (el) el.addEventListener(evName, fn); }
  bind("fmGo", "click", () => fmLoad($("fmPathInput").value.trim() || "/"));
  bind("fmPathInput", "keydown", (e) => { if (e.key === "Enter") fmLoad($("fmPathInput").value.trim() || "/"); });
  bind("fmUp", "click", () => { const p = fmCurrent.replace(/\/+$/, ""); const i = p.lastIndexOf("/"); fmLoad(i <= 0 ? "/" : p.slice(0, i)); });
  bind("fmRefresh", "click", () => fmLoad(fmCurrent));
  async function fmSearch() {
    const q = (($("fmSearchQ") && $("fmSearchQ").value) || "").trim();
    if (!q) { fmSearchMode = false; fmLoad(fmCurrent); return; }
    const btn = $("fmSearchGo");
    busy(btn, true, T("搜索中…"));
    try {
      const j = await api("/api/files/search?path=" + encodeURIComponent(fmCurrent) + "&q=" + encodeURIComponent(q));
      if (!j.ok) { toast(j.error || T("搜索失败"), false); return; }
      fmSearchMode = true;
      if (j.index) fmIdxPath = j.path;
      fmIdxRender(j.index ? { indexed: true, entries: j.index.entries, build_ms: j.index.build_ms, age_s: j.index.age_s, refreshing: j.index.refreshing, truncated: j.truncated } : null, j.elapsed_ms);
      $("fmPath").textContent = T("{path} · 搜索「{q}」 · {n} 个结果{suffix}", { path: j.path, q: q, n: j.count, suffix: j.truncated ? T("（已截断）") : "" });
      const rows = j.results.map((e) => {
        const icon = e.type === "dir" ? "📁" : e.type === "link" ? "🔗" : "📄";
        const nameHtml = e.type === "dir"
          ? '<a href="#" class="fm-link no-i18n" data-dir="' + esc(e.path) + '">' + icon + " " + esc(e.name) + "</a>"
          : '<span class="fm-name no-i18n">' + icon + " " + esc(e.name) + "</span>";
        const relHtml = '<div class="no-i18n" style="color:var(--muted);font-family:var(--mono);font-size:10.5px;white-space:normal;word-break:break-all">' + esc(e.rel) + "</div>";
        const acts = [];
        if (e.type === "dir") acts.push('<a class="act" href="/api/files/download-dir?path=' + encodeURIComponent(e.path) + '">' + esc(T("打包下载")) + '</a>');
        if (e.type === "file") acts.push('<button class="act" type="button" data-fm="edit" data-path="' + esc(e.path) + '">' + esc(T("编辑")) + '</button>');
        if (e.type === "file") acts.push('<a class="act" href="/api/files/download?path=' + encodeURIComponent(e.path) + '">' + esc(T("下载")) + '</a>');
        acts.push('<button class="act" type="button" data-fm="rename" data-path="' + esc(e.path) + '">' + esc(T("重命名")) + '</button>');
        acts.push('<button class="act danger" type="button" data-fm="delete" data-path="' + esc(e.path) + '">' + esc(T("删除")) + '</button>');
        return "<tr><td>" + nameHtml + relHtml + "</td><td class=\"num\">" + (e.type === "dir" ? "—" : fmtSize(e.size)) +
          "</td><td class=\"no-i18n\">" + esc(e.mtime) + "</td><td class=\"mono no-i18n\">" + esc(e.mode) + "</td><td class=\"no-i18n\">" + esc(e.owner) +
          '</td><td class="num"><span class="fm-actions">' + acts.join("") + "</span></td></tr>";
      }).join("");
      $("fmList").innerHTML = rows || '<tr><td colspan="6"><div class="empty">' + esc(T("没有匹配的文件或目录")) + '</div></td></tr>';
    } finally {
      busy(btn, false);
    }
  }
  bind("fmSearchGo", "click", fmSearch);
  bind("fmSearchQ", "keydown", (e) => { if (e.key === "Enter") fmSearch(); });
  bind("fmIdxRefresh", "click", async () => {
    const btn = $("fmIdxRefresh");
    busy(btn, true, T("重建中…"));
    const r = await post("/api/files/index/refresh", { path: fmCurrent });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "索引已刷新" : "索引刷新失败"), r.ok);
    if (r.ok) {
      fmIdxPath = fmCurrent;
      fmIdxRender({ indexed: true, entries: r.entries, build_ms: r.build_ms, age_s: 0, refreshing: false, truncated: r.truncated });
      if (fmSearchMode) fmSearch();
    }
  });
  /* ---- 下载任务弹窗 ---- */
  let fmTaskTab = "running";
  let fmTaskTimer = null;
  let fmTaskPrevRunning = 0;

  function fmTaskTime(epoch) {
    if (!epoch) return "";
    const d = new Date(Number(epoch) * 1000);
    const p = (n) => String(n).padStart(2, "0");
    return (d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }
  function fmTaskTitle(t) {
    if (t.name) return t.name;
    const u = String(t.url || "");
    if (/^magnet:/i.test(u)) {
      const m = /[?&]dn=([^&]+)/.exec(u);
      if (m) { try { return decodeURIComponent(m[1].replace(/\+/g, " ")); } catch (e) { return m[1]; } }
      return T("磁力任务");
    }
    if (/^ed2k:\/\/\|file\|/i.test(u)) {
      const parts = u.split("|");
      if (parts[2]) { try { return decodeURIComponent(parts[2]); } catch (e) { return parts[2]; } }
      return T("电驴任务");
    }
    if (/^thunder:/i.test(u)) return T("迅雷任务");
    try {
      const clean = u.split("?")[0].split("#")[0];
      const b = clean.substring(clean.lastIndexOf("/") + 1);
      return decodeURIComponent(b) || u;
    } catch (e) { return u; }
  }
  function fmTaskProgressLine(t) {
    let s = t.message || T("正在下载…");
    if (t.done_bytes) s += T(" · 已下载 {done}{tot}", { done: fmtSize(t.done_bytes), tot: t.total_bytes ? " / " + fmtSize(t.total_bytes) : "" });
    if (t.speed) s += " · " + t.speed;
    if (t.eta) s += T(" · 剩余 {eta}", { eta: t.eta });
    if (t.source) s += " · " + t.source;
    return s;
  }
  function fmTaskCard(t) {
    const title = fmTaskTitle(t);
    const kind = T(t.kind || "链接");
    const started = t.started_at ? fmTaskTime(t.started_at) : "";
    let badge, bar = "", cancelBtn = "";
    if (t.running) {
      badge = '<span class="badge warn"><i></i>' + esc(T("进行中")) + '</span>';
      cancelBtn = '<button class="act fm-task-cancel" data-id="' + esc(t.id) + '" type="button">' + esc(T("取消")) + '</button>';
      let inner;
      if (t.percent != null) {
        const v = Math.max(2, Math.min(100, Number(t.percent) || 0));
        inner = '<div class="bar upd-bar"><i style="width:' + v + '%"></i></div><div class="upd-progress-text"><span>' + esc(fmTaskProgressLine(t)) + '</span><span class="mono">' + v + '%</span></div>';
      } else {
        inner = '<div class="bar upd-bar indeterminate"><i></i></div><div class="upd-progress-text"><span>' + esc(fmTaskProgressLine(t)) + '</span><span class="mono">…</span></div>';
      }
      bar = '<div class="upd-progress">' + inner + "</div>";
    } else if (t.ok) {
      badge = '<span class="badge ok"><i></i>' + esc(T("已完成")) + '</span>';
    } else if (t.cancelled) {
      badge = '<span class="badge"><i></i>' + esc(T("已取消")) + '</span>';
    } else {
      badge = '<span class="badge bad"><i></i>' + esc(T("失败")) + '</span>';
    }
    let extra = "";
    if (!t.running) {
      let msg = t.message || T(t.ok ? "下载完成" : "下载失败");
      if (t.finished_at && t.started_at) {
        const dur = Math.max(0, Math.round(Number(t.finished_at) - Number(t.started_at)));
        const durTxt = dur >= 60 ? T("{m} 分 {s} 秒", { m: Math.floor(dur / 60), s: dur % 60 }) : T("{s} 秒", { s: dur });
        msg += T(" · 用时 {d}", { d: durTxt });
      }
      extra = '<div class="fm-task-msg">' + esc(msg) + "</div>";
    }
    return '<div class="fm-task"><div class="fm-task-top"><span class="fm-task-name no-i18n" title="' + esc(t.url || title) + '">' + esc(title) + "</span>" + badge + cancelBtn + "</div>" +
      '<div class="fm-task-sub">' + esc(kind) + esc(T(" · 保存到 {dir}", { dir: t.dir || "" })) + (started ? esc(T(" · 开始于 {t}", { t: started })) : "") + "</div>" + bar + extra + "</div>";
  }
  function fmTaskUpdateBtn(tasks) {
    const btn = $("fmTaskBtn");
    if (!btn) return;
    const n = tasks.filter((t) => t.running).length;
    btn.textContent = n ? T("下载任务 ({n})", { n: n }) : T("下载任务");
  }
  function fmTaskRender(tasks) {
    const running = tasks.filter((t) => t.running);
    const done = tasks.filter((t) => !t.running && t.ok);
    const failed = tasks.filter((t) => !t.running && !t.ok);
    $("fmCntRunning").textContent = running.length;
    $("fmCntDone").textContent = done.length;
    $("fmCntFailed").textContent = failed.length;
    fmTaskUpdateBtn(tasks);
    const list = fmTaskTab === "running" ? running : fmTaskTab === "done" ? done : failed;
    const box = $("fmTaskList");
    if (!box) return;
    if (!list.length) {
      const txt = fmTaskTab === "running" ? T("当前没有进行中的下载任务") : fmTaskTab === "done" ? T("暂无已完成的下载") : T("暂无失败的下载");
      box.innerHTML = '<div class="fm-empty">' + esc(txt) + "</div>";
      return;
    }
    box.innerHTML = list.map(fmTaskCard).join("");
  }
  async function fmTaskLoad() {
    let j;
    try { j = await api("/api/files/fetch/tasks"); } catch (e) { return; }
    if (!j || !j.ok) return;
    const tasks = j.tasks || [];
    fmTaskRender(tasks);
    const nowRunning = tasks.filter((t) => t.running).length;
    if (fmTaskPrevRunning > 0 && nowRunning === 0) {
      const last = tasks.find((t) => !t.running);
      if (last) {
        const okMsg = last.ok ? (last.message || T("下载完成")) : (last.cancelled ? T("已取消下载") : (last.message || T("下载失败")));
        toast(okMsg, !!last.ok);
      }
      fmLoad(fmCurrent);
    }
    fmTaskPrevRunning = nowRunning;
  }
  function fmTaskOpenModal(tab) {
    if (tab) fmTaskTab = tab;
    document.querySelectorAll("#fmTaskTabs .fm-mtab").forEach((b) => b.classList.toggle("is-active", b.dataset.tab === fmTaskTab));
    const ov = $("fmTaskOverlay");
    ov.classList.add("open");
    ov.setAttribute("aria-hidden", "false");
    fmTaskLoad();
    if (!fmTaskTimer) fmTaskTimer = setInterval(fmTaskLoad, 1000);
  }
  function fmTaskCloseModal() {
    const ov = $("fmTaskOverlay");
    ov.classList.remove("open");
    ov.setAttribute("aria-hidden", "true");
    if (fmTaskTimer) { clearInterval(fmTaskTimer); fmTaskTimer = null; }
  }
  $("fmTaskTabs").addEventListener("click", (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest(".fm-mtab") : null;
    if (!b) return;
    fmTaskTab = b.dataset.tab;
    document.querySelectorAll("#fmTaskTabs .fm-mtab").forEach((x) => x.classList.toggle("is-active", x === b));
    fmTaskLoad();
  });
  $("fmTaskList").addEventListener("click", async (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest(".fm-task-cancel") : null;
    if (!b) return;
    b.disabled = true;
    b.textContent = T("取消中…");
    let r;
    try {
      r = await post("/api/files/fetch/cancel", { id: Number(b.dataset.id) });
    } catch (e) {
      toast(T("取消失败：{msg}", { msg: e.message }), false);
      b.disabled = false;
      b.textContent = T("取消");
      return;
    }
    toast(r.message || r.error || T(r.ok ? "正在取消下载任务…" : "取消失败"), r.ok);
    fmTaskLoad();
  });
  bind("fmTaskClose", "click", fmTaskCloseModal);
  $("fmTaskOverlay").addEventListener("click", (ev) => { if (ev.target === $("fmTaskOverlay")) fmTaskCloseModal(); });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && $("fmTaskOverlay").classList.contains("open")) fmTaskCloseModal(); });
  bind("fmTaskBtn", "click", () => fmTaskOpenModal());
  async function fmTaskResume() {
    let j;
    try { j = await api("/api/files/fetch/tasks"); } catch (e) { return; }
    if (!j || !j.ok) return;
    const tasks = j.tasks || [];
    fmTaskPrevRunning = tasks.filter((t) => t.running).length;
    fmTaskUpdateBtn(tasks);
  }
  bind("fmFetchBtn", "click", async () => {
    const urlEl = $("fmFetchUrl");
    const url = ((urlEl && urlEl.value) || "").trim();
    if (!url) { toast(T("请输入下载链接"), false); return; }
    const btn = $("fmFetchBtn");
    busy(btn, true, T("开始下载…"));
    let r;
    try {
      r = await post("/api/files/fetch", { path: fmCurrent, url: url });
    } catch (e) {
      busy(btn, false);
      toast(T("下载失败：{msg}", { msg: e.message }), false);
      return;
    }
    busy(btn, false);
    if (!r.ok) { toast(r.error || T("下载失败"), false); return; }
    if (urlEl) urlEl.value = "";
    if (r.running && r.message) toast(r.message, true);
    fmTaskOpenModal("running");
  });
  bind("fmFetchUrl", "keydown", (e) => { if (e.key === "Enter") { const b = $("fmFetchBtn"); if (b) b.click(); } });
  bind("fmMkdir", "click", async () => {
    const n = prompt(T("新目录路径："), fmCurrent.replace(/\/+$/, "") + "/" + T("新建目录"));
    if (!n) return;
    const r = await post("/api/files/mkdir", { path: n });
    toast(r.message || r.error || T(r.ok ? "已创建" : "创建失败"), r.ok);
    if (r.ok) fmLoad(fmCurrent);
  });
  bind("fmNewFile", "click", async () => {
    const n = prompt(T("新文件路径："), fmCurrent.replace(/\/+$/, "") + "/" + T("新建文件.txt"));
    if (!n) return;
    const r = await post("/api/files/newfile", { path: n });
    toast(r.message || r.error || T(r.ok ? "已创建" : "创建失败"), r.ok);
    if (r.ok) fmLoad(fmCurrent);
  });
  bind("fmSave", "click", async () => {
    const btn = $("fmSave"); busy(btn, true, T("保存中…"));
    const r = await post("/api/files/save", { path: $("fmEditPath").textContent, content: $("fmEditor").value });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已保存" : "保存失败"), r.ok);
    if (r.ok) fmLoad(fmCurrent);
  });
  bind("fmCloseEdit", "click", () => { $("fmEditorPanel").hidden = true; });

  /* ---- 本机待上传队列 + 分片上传（类 SFTP 传输） ---- */
  const UPLOAD_CHUNK = 8 * 1024 * 1024;
  const UPLOAD_PARALLEL = 2;
  const lcItems = [];
  const lcEnsuredDirs = new Set();
  let lcSeq = 0;
  let lcActive = 0;

  function fmtDur(sec) {
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return T("{s} 秒", { s: sec });
    if (sec < 3600) return T("{m} 分 {s} 秒", { m: Math.floor(sec / 60), s: String(sec % 60).padStart(2, "0") });
    return T("{h} 小时 {m} 分", { h: Math.floor(sec / 3600), m: Math.floor((sec % 3600) / 60) });
  }
  function lcJoinDir(base, sub) {
    const b = String(base || "/").replace(/\/+$/, "") || "/";
    if (!sub) return b;
    return (b === "/" ? "" : b) + "/" + String(sub).replace(/^\/+/, "").replace(/\/+$/, "");
  }
  function lcTarget(it) { return lcJoinDir(it.rootDir, it.subDir); }
  function lcStateLabel(st) { return T({ waiting: "等待", uploading: "上传中", paused: "已暂停", done: "已完成", failed: "失败" }[st] || st); }
  function lcMetaInfo(it) {
    let pct = 0;
    if (it.total > 0) pct = Math.min(100, Math.floor(it.sent * 100 / it.total));
    else if (it.status === "done") pct = 100;
    let left = "";
    if (it.status === "waiting") left = T("{size} · 等待上传", { size: fmtSize(it.total) });
    else if (it.status === "uploading") left = fmtSize(it.sent) + " / " + fmtSize(it.total) + (it.speed > 0 ? " · " + fmtSize(it.speed) + "/s" : "") + (it.eta > 0 ? T(" · 剩余 {eta}", { eta: fmtDur(it.eta) }) : "");
    else if (it.status === "paused") left = T("已暂停 · {sent} / {total}", { sent: fmtSize(it.sent), total: fmtSize(it.total) });
    else if (it.status === "done") left = T("已完成 · {size}", { size: fmtSize(it.total) });
    else if (it.status === "failed") left = T("失败 · {sent} / {total}", { sent: fmtSize(it.sent), total: fmtSize(it.total) });
    return { pct: pct, left: left };
  }
  function lcRender() {
    const box = $("fmLcQueue");
    if (!box) return;
    const n = lcItems.length;
    const sub = $("fmLcSub");
    if (sub) sub.textContent = n ? T("{n} 项 · {size}", { n: n, size: fmtSize(lcItems.reduce((a, it) => a + it.total, 0)) }) : T("0 项");
    const empty = $("fmLcEmpty");
    if (empty) empty.style.display = n ? "none" : "";
    if (!n) { box.innerHTML = ""; return; }
    box.innerHTML = lcItems.map((it) => {
      const info = lcMetaInfo(it);
      const btns = [];
      if (it.status === "waiting") btns.push('<button class="act" type="button" data-lc="start" data-id="' + it.id + '">' + esc(T("上传")) + '</button>');
      if (it.status === "uploading") btns.push('<button class="act" type="button" data-lc="pause" data-id="' + it.id + '">' + esc(T("暂停")) + '</button>');
      if (it.status === "paused" || it.status === "failed") btns.push('<button class="act" type="button" data-lc="resume" data-id="' + it.id + '">' + esc(T(it.status === "failed" ? "重试" : "继续")) + "</button>");
      if (it.status === "done") btns.push('<button class="act" type="button" data-lc="remove" data-id="' + it.id + '">' + esc(T("移除")) + '</button>');
      else btns.push('<button class="act danger" type="button" data-lc="cancel" data-id="' + it.id + '">' + esc(T(it.status === "uploading" || it.status === "paused" ? "取消" : "移除")) + "</button>");
      const ico = it.subDir ? "🗀" : "📄";
      return '<div class="fm-item is-' + esc(it.status) + '" id="lcRow-' + it.id + '" data-lc-id="' + it.id + '" draggable="' + (it.status === "uploading" ? "false" : "true") + '">' +
        '<div class="fm-item-top"><span class="fm-item-ico" aria-hidden="true">' + ico + "</span>" +
        '<div class="fm-item-main"><div class="fm-item-name no-i18n" title="' + esc(it.rel) + '">' + esc(it.name) + "</div>" +
        '<div class="fm-item-rel no-i18n" title="' + esc(lcTarget(it)) + '">' + esc(it.rel) + " → " + esc(lcTarget(it)) + "</div></div>" +
        '<span class="fm-item-state">' + esc(lcStateLabel(it.status)) + "</span>" +
        '<div class="fm-item-side">' + btns.join("") + "</div></div>" +
        '<div class="fm-item-prog" role="progressbar" aria-label="' + esc(T("上传进度 {name}", { name: it.name })) + '" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + info.pct + '"><i style="width:' + info.pct + '%"></i></div>' +
        '<div class="fm-item-meta"><span class="fm-item-meta-l">' + esc(info.left) + '</span><span class="fm-item-pct">' + info.pct + "%</span></div>" +
        (it.error ? '<div class="fm-item-err no-i18n">' + esc(it.error) + "</div>" : "") +
        "</div>";
    }).join("");
  }
  function lcUpdate(it) {
    const row = $("lcRow-" + it.id);
    if (!row) { lcRender(); return; }
    const info = lcMetaInfo(it);
    const bar = row.querySelector(".fm-item-prog > i");
    if (bar) bar.style.width = info.pct + "%";
    const pb = row.querySelector(".fm-item-prog");
    if (pb) pb.setAttribute("aria-valuenow", String(info.pct));
    const ml = row.querySelector(".fm-item-meta-l");
    if (ml) ml.textContent = info.left;
    const mp = row.querySelector(".fm-item-pct");
    if (mp) mp.textContent = info.pct + "%";
  }
  function lcAddFiles(list, opts) {
    opts = opts || {};
    const root = opts.targetDir || fmCurrent || "/";
    let added = 0;
    for (let i = 0; i < list.length; i++) {
      const ent = list[i];
      const f = ent.file;
      if (!f) continue;
      const rel = String(ent.rel || f.name || "file").replace(/\\/g, "/").replace(/^\/+/, "");
      const parts = rel.split("/").filter(Boolean);
      const name = parts.pop() || f.name || "file";
      const subDir = parts.join("/");
      lcItems.push({
        id: "u" + (++lcSeq),
        file: f,
        rel: rel,
        name: name,
        subDir: subDir,
        rootDir: root,
        status: "waiting",
        sent: 0, total: f.size, speed: 0, eta: 0,
        error: "", uploadId: "", running: false, pausedFlag: false, cancelFlag: false,
        xhr: null, lastTick: 0, lastBytes: 0,
      });
      added++;
    }
    lcRender();
    if (opts.autoStart) lcPump();
    return added;
  }
  function lcXhrChunk(url, blob, onProgress, item) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      x.open("POST", url, true);
      x.setRequestHeader("Content-Type", "application/octet-stream");
      x.upload.onprogress = (e) => { if (onProgress) onProgress(e.loaded); };
      x.onload = () => {
        let j = null;
        try { j = JSON.parse(x.responseText); } catch (e) { j = { ok: false, error: "HTTP " + x.status }; }
        resolve({ status: x.status, json: j || {} });
      };
      x.onerror = () => reject(new Error(T("网络错误")));
      x.onabort = () => reject(new Error(T("已取消")));
      x.onloadend = () => { if (item && item.xhr === x) item.xhr = null; };
      if (item) item.xhr = x;
      x.send(blob);
    });
  }
  function lcAfterDone(item) {
    lcRender();
    toast(T("已上传 {name} → {target}", { name: item.name, target: lcTarget(item) }), true);
    if (!fmSearchMode && fmCurrent === lcTarget(item)) fmLoad(fmCurrent);
  }
  async function lcStart(item) {
    if (item.running) return;
    if (item.status !== "waiting" && item.status !== "paused" && item.status !== "failed") return;
    item.running = true;
    item.status = "uploading";
    item.error = "";
    item.pausedFlag = false;
    item.cancelFlag = false;
    item.lastTick = Date.now();
    item.lastBytes = item.sent;
    lcRender();
    try {
      const dir = lcTarget(item);
      if (!lcEnsuredDirs.has(dir)) {
        const mr = await post("/api/files/mkdir", { path: dir });
        if (!mr.ok && !/已存在/.test(mr.error || "")) throw new Error(mr.error || T("创建目录失败"));
        lcEnsuredDirs.add(dir);
      }
      if (item.cancelFlag) return;
      if (item.pausedFlag) { item.status = "paused"; item.speed = 0; lcRender(); return; }
      const init = await post("/api/files/upload/init", { dir: dir, name: item.name, size: item.total });
      if (!init.ok) throw new Error(init.error || T("初始化上传失败"));
      item.uploadId = init.id || "";
      if (item.cancelFlag) { try { await post("/api/files/upload/cancel", { id: item.uploadId }); } catch (e) {} return; }
      if (init.done) {
        item.sent = item.total;
        item.status = "done";
        lcAfterDone(item);
        return;
      }
      let offset = Number(init.offset) || 0;
      item.sent = offset;
      item.lastTick = Date.now();
      item.lastBytes = offset;
      lcRender();
      let done = false;
      while (offset < item.total) {
        if (item.cancelFlag) return;
        if (item.pausedFlag) { item.status = "paused"; item.speed = 0; lcRender(); return; }
        const end = Math.min(offset + UPLOAD_CHUNK, item.total);
        const blob = item.file.slice(offset, end);
        const url = "/api/files/upload/chunk?id=" + encodeURIComponent(item.uploadId) + "&offset=" + offset;
        const r = await lcXhrChunk(url, blob, (loaded) => { item.sent = offset + loaded; lcUpdate(item); }, item);
        if (item.cancelFlag) return;
        const j = r.json || {};
        if (r.status === 409 && j.offset !== undefined) {
          offset = Number(j.offset) || 0;
          item.sent = offset;
          lcRender();
          continue;
        }
        if (!j.ok) throw new Error(j.error || T("分片上传失败"));
        offset = Number(j.offset !== undefined ? j.offset : end);
        item.sent = offset;
        if (j.done) { done = true; break; }
        lcUpdate(item);
      }
      if (done) {
        item.status = "done";
        item.sent = item.total;
        item.speed = 0;
        item.eta = 0;
        lcAfterDone(item);
      }
    } catch (e) {
      if (item.cancelFlag) return;
      if (item.pausedFlag) { item.status = "paused"; item.speed = 0; lcRender(); return; }
      item.status = "failed";
      item.error = (e && e.message) || T("上传失败");
      item.speed = 0;
      item.eta = 0;
      lcRender();
      toast(T("上传失败：{name}：{err}", { name: item.name, err: item.error }), false);
    } finally {
      item.running = false;
      item.xhr = null;
    }
  }
  function lcPump() {
    while (lcActive < UPLOAD_PARALLEL) {
      const next = lcItems.find((it) => it.status === "waiting" && !it.running);
      if (!next) break;
      lcActive++;
      lcStart(next).catch(() => {}).then(() => { lcActive = Math.max(0, lcActive - 1); lcPump(); });
    }
  }
  setInterval(() => {
    const now = Date.now();
    for (let i = 0; i < lcItems.length; i++) {
      const it = lcItems[i];
      if (it.status === "uploading" && it.running) {
        const dt = (now - (it.lastTick || now)) / 1000;
        if (dt >= 0.4) {
          const db = Math.max(0, it.sent - (it.lastBytes || 0));
          const inst = db / dt;
          it.speed = it.speed > 0 ? it.speed * 0.6 + inst * 0.4 : inst;
          it.eta = it.speed > 1 ? Math.max(0, (it.total - it.sent) / it.speed) : 0;
          it.lastTick = now;
          it.lastBytes = it.sent;
          lcUpdate(it);
        }
      }
    }
  }, 500);
  function lcPause(it) {
    if (it.status !== "uploading") return;
    it.pausedFlag = true;
    it.status = "paused";
    it.speed = 0;
    it.eta = 0;
    lcRender();
  }
  function lcResume(it) {
    if (it.status !== "paused" && it.status !== "failed" && it.status !== "waiting") return;
    it.pausedFlag = false;
    it.error = "";
    if (it.running) { it.status = "uploading"; lcRender(); return; }
    it.status = "waiting";
    lcRender();
    lcPump();
  }
  async function lcCancel(it) {
    const idx = lcItems.indexOf(it);
    if (idx < 0) return;
    it.cancelFlag = true;
    it.pausedFlag = false;
    const hadUpload = !!it.uploadId && it.status !== "done";
    if (it.xhr) { try { it.xhr.abort(); } catch (e) {} }
    lcItems.splice(idx, 1);
    lcRender();
    if (hadUpload) {
      try { await post("/api/files/upload/cancel", { id: it.uploadId }); } catch (e) {}
    }
  }
  (function () {
    const q = $("fmLcQueue");
    if (q) {
      q.addEventListener("click", (ev) => {
        const b = ev.target && ev.target.closest ? ev.target.closest("button[data-lc]") : null;
        if (!b) return;
        const it = lcItems.find((x) => x.id === b.dataset.id);
        if (!it) return;
        const act = b.dataset.lc;
        if (act === "pause") lcPause(it);
        else if (act === "resume" || act === "start") lcResume(it);
        else if (act === "cancel") lcCancel(it);
        else if (act === "remove") { const i = lcItems.indexOf(it); if (i >= 0) lcItems.splice(i, 1); lcRender(); }
      });
      q.addEventListener("dragstart", (ev) => {
        const row = ev.target && ev.target.closest ? ev.target.closest(".fm-item") : null;
        if (!row) return;
        const it = lcItems.find((x) => x.id === row.dataset.lcId);
        if (!it || it.status === "uploading") { ev.preventDefault(); return; }
        ev.dataTransfer.setData("application/x-ayane-upload", it.id);
        ev.dataTransfer.effectAllowed = "copy";
        row.classList.add("is-dragging");
      });
      q.addEventListener("dragend", () => {
        document.querySelectorAll(".fm-item.is-dragging").forEach((r) => r.classList.remove("is-dragging"));
        const lp = $("fmLcPanel"), sp = $("fmSrvPanel");
        if (lp) lp.classList.remove("is-dragover");
        if (sp) sp.classList.remove("is-dragover");
      });
    }
  })();
  bind("fmLcUploadAll", "click", () => {
    const pend = lcItems.filter((it) => (it.status === "waiting" || it.status === "paused" || it.status === "failed") && !it.running);
    if (!pend.length) { toast(T("没有等待上传的文件"), false); return; }
    pend.forEach((it) => { it.pausedFlag = false; it.error = ""; it.status = "waiting"; });
    lcRender();
    lcPump();
  });
  bind("fmLcClear", "click", () => {
    for (let i = lcItems.length - 1; i >= 0; i--) {
      const s = lcItems[i].status;
      if (s === "done" || s === "failed") lcItems.splice(i, 1);
    }
    lcRender();
  });
  bind("fmLcPickFiles", "change", (ev) => {
    const fs = Array.from(ev.target.files || []);
    ev.target.value = "";
    if (!fs.length) return;
    lcAddFiles(fs.map((f) => ({ file: f, rel: f.name })), { targetDir: fmCurrent, autoStart: false });
    toast(T("已加入待上传队列：{n} 个文件", { n: fs.length }), true);
  });
  bind("fmLcPickDir", "change", (ev) => {
    const fs = Array.from(ev.target.files || []);
    ev.target.value = "";
    if (!fs.length) return;
    lcAddFiles(fs.map((f) => ({ file: f, rel: (f.webkitRelativePath || f.name).replace(/\\/g, "/") })), { targetDir: fmCurrent, autoStart: false });
    toast(T("已加入待上传队列：{n} 个文件", { n: fs.length }), true);
  });
  bind("fmLcDrop", "click", () => { const p = $("fmLcPickFiles"); if (p) p.click(); });
  bind("fmLcDrop", "keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); const p = $("fmLcPickFiles"); if (p) p.click(); }
  });
  function lcReadEntry(entry, prefix, out) {
    return new Promise((resolve) => {
      if (!entry) return resolve();
      if (entry.isFile) {
        entry.file((file) => { out.push({ file: file, rel: prefix ? prefix + "/" + entry.name : entry.name }); resolve(); }, () => resolve());
      } else if (entry.isDirectory) {
        const rd = entry.createReader();
        const all = [];
        const next = () => {
          rd.readEntries((batch) => {
            if (!batch || !batch.length) {
              const p2 = prefix ? prefix + "/" + entry.name : entry.name;
              Promise.all(all.map((e) => lcReadEntry(e, p2, out))).then(() => resolve(), () => resolve());
            } else {
              for (let i = 0; i < batch.length; i++) all.push(batch[i]);
              next();
            }
          }, () => resolve());
        };
        next();
      } else resolve();
    });
  }
  async function lcFilesFromDrop(dt) {
    const out = [];
    const items = dt.items ? Array.from(dt.items) : [];
    const roots = [];
    for (let i = 0; i < items.length; i++) {
      if (items[i].kind !== "file") continue;
      const ent = items[i].webkitGetAsEntry ? items[i].webkitGetAsEntry() : null;
      if (ent) roots.push(ent);
    }
    if (roots.length) await Promise.all(roots.map((e) => lcReadEntry(e, "", out)));
    else { const fs = dt.files ? Array.from(dt.files) : []; for (const f of fs) out.push({ file: f, rel: f.name }); }
    return out;
  }
  function lcHasDropTypes(ev) {
    const dt = ev.dataTransfer;
    if (!dt) return false;
    const ts = Array.from(dt.types || []);
    return ts.includes("Files") || ts.includes("application/x-ayane-upload");
  }
  (function () {
    const local = $("fmLcPanel"), srv = $("fmSrvPanel");
    if (!local || !srv) return;
    function wire(el, isServer) {
      let depth = 0;
      el.addEventListener("dragenter", (ev) => {
        if (!lcHasDropTypes(ev)) return;
        ev.preventDefault();
        depth++;
        el.classList.add("is-dragover");
      });
      el.addEventListener("dragover", (ev) => {
        if (!lcHasDropTypes(ev)) return;
        ev.preventDefault();
        try { ev.dataTransfer.dropEffect = "copy"; } catch (e) {}
      });
      el.addEventListener("dragleave", (ev) => {
        if (!lcHasDropTypes(ev)) return;
        depth = Math.max(0, depth - 1);
        if (!depth) el.classList.remove("is-dragover");
      });
      el.addEventListener("drop", async (ev) => {
        if (!lcHasDropTypes(ev)) return;
        const ts = Array.from(ev.dataTransfer.types || []);
        const isInternal = ts.includes("application/x-ayane-upload");
        ev.preventDefault();
        ev.stopPropagation();
        depth = 0;
        el.classList.remove("is-dragover");
        if (isInternal) {
          if (!isServer) return;
          const id = ev.dataTransfer.getData("application/x-ayane-upload");
          const it = lcItems.find((x) => x.id === id);
          if (!it) return;
          if (it.running) { toast(T("该文件正在上传中，先暂停再拖动"), false); return; }
          it.rootDir = fmCurrent || "/";
          it.sent = 0;
          it.error = "";
          it.status = "waiting";
          it.speed = 0;
          it.eta = 0;
          it.pausedFlag = false;
          try { if (it.uploadId) await post("/api/files/upload/cancel", { id: it.uploadId }); } catch (e) {}
          it.uploadId = "";
          lcRender();
          lcPump();
          toast(T("开始上传 {name} → {target}", { name: it.name, target: lcTarget(it) }), true);
          return;
        }
        const files = await lcFilesFromDrop(ev.dataTransfer);
        if (!files.length) { toast(T("没有可上传的文件"), false); return; }
        if (isServer) {
          lcAddFiles(files, { targetDir: fmCurrent, autoStart: true });
          toast(T("开始上传 {n} 个文件 → {dir}", { n: files.length, dir: fmCurrent }), true);
        } else {
          lcAddFiles(files, { targetDir: fmCurrent, autoStart: false });
          toast(T("已加入待上传队列：{n} 个文件", { n: files.length }), true);
        }
      });
    }
    wire(local, false);
    wire(srv, true);
  })();
  lcRender();

  /* ---------------- 用户管理 ---------------- */
  loaders.users = () => usLoad();
  async function usLoad() {
    const j = await api("/api/users/list");
    if (!j.ok) { toast(j.error || T("读取用户失败"), false); return; }
    $("usSub").textContent = T("{n} 个账号", { n: j.users.length });
    $("usList").innerHTML = j.users.map((u) => {
      const st = [];
      st.push(u.locked ? '<span class="badge warn"><i></i>' + esc(T("已锁定")) + '</span>' : '<span class="badge ok"><i></i>' + esc(T("正常")) + '</span>');
      if (u.sudo) st.push('<span class="badge">sudo</span>');
      const acts = [];
      acts.push('<button class="act" type="button" data-us="passwd" data-name="' + esc(u.name) + '">' + esc(T("改密")) + '</button>');
      if (!u.protected) {
        acts.push('<button class="act" type="button" data-us="' + (u.locked ? "unlock" : "lock") + '" data-name="' + esc(u.name) + '">' + esc(T(u.locked ? "解锁" : "锁定")) + "</button>");
        acts.push('<button class="act danger" type="button" data-us="delete" data-name="' + esc(u.name) + '">' + esc(T("删除")) + '</button>');
      }
      return "<tr><td class=\"no-i18n\"><b>" + esc(u.name) + "</b>" + (u.protected ? ' <span class="badge">' + esc(T("受保护")) + '</span>' : "") + '</td><td class="mono">' + u.uid +
        "</td><td class=\"no-i18n\">" + esc(u.groups.join(", ")) + "</td><td class=\"mono no-i18n\">" + esc(u.home) + '</td><td class="mono no-i18n">' + esc(u.shell) +
        "</td><td>" + st.join(" ") + "</td><td class=\"no-i18n\">" + esc(u.last_login || "—") + '</td><td class="num"><span class="fm-actions">' + acts.join("") + "</span></td></tr>";
    }).join("");
  }
  document.addEventListener("click", async (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-us]") : null;
    if (!b) return;
    const name = b.dataset.name, act = b.dataset.us;
    if (act === "passwd") {
      const pw = prompt(T("为 {name} 设置新密码（6 位以上）：", { name: name }));
      if (!pw) return;
      const r = await post("/api/users/passwd", { username: name, password: pw });
      toast(r.message || r.error || T(r.ok ? "已修改" : "修改失败"), r.ok);
    } else if (act === "lock" || act === "unlock") {
      const r = await post("/api/users/lock", { username: name, lock: act === "lock" });
      toast(r.message || r.error || T(r.ok ? "已执行" : "操作失败"), r.ok);
      usLoad();
    } else if (act === "delete") {
      if (!(await uiConfirm(T("确定删除用户「{name}」？", { name: name }), { okText: T("删除用户") }))) return;
      const rm = await uiConfirm(T("是否同时删除该用户的家目录？") + "\n" + T("选择「删除家目录」= 一并删除；选择「保留家目录」= 只删账号。"), { okText: T("删除家目录"), cancelText: T("保留家目录") });
      const r = await post("/api/users/delete", { username: name, remove_home: rm });
      toast(r.message || r.error || T(r.ok ? "已删除" : "删除失败"), r.ok);
      usLoad();
    }
  });
  bind("usAdd", "click", async () => {
    const btn = $("usAdd");
    const username = $("usName").value.trim(), password = $("usPass").value, sudo = $("usSudo").checked;
    if (!username || !password) { toast(T("请填写用户名和密码"), false); return; }
    busy(btn, true, T("创建中…"));
    const r = await post("/api/users/add", { username, password, sudo });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已创建" : "创建失败"), r.ok);
    if (r.ok) { $("usName").value = ""; $("usPass").value = ""; $("usSudo").checked = false; usLoad(); }
  });
  bind("usRefresh", "click", usLoad);

  /* ---------------- SSH 登录信息 ---------------- */
  loaders.ssh = () => sshLoad();
  async function sshLoad() {
    const j = await api("/api/ssh/info");
    if (!j.ok) { toast(j.error || T("读取失败"), false); return; }
    $("sshWho").textContent = (j.who && j.who.length) ? j.who.join("\n") : T("（当前无登录会话）");
    $("sshLast").textContent = (j.last && j.last.length) ? j.last.join("\n") : T("（无记录）");
    $("sshLastb").textContent = (j.lastb && j.lastb.length) ? j.lastb.join("\n") : T("（无失败记录）");
    const lines = [];
    if (j.accepted && j.accepted.length) lines.push(T("=== 成功登录 ===")), lines.push.apply(lines, j.accepted);
    if (j.failed && j.failed.length) lines.push(""), lines.push(T("=== 失败/非法用户 ===")), lines.push.apply(lines, j.failed);
    $("sshLog").textContent = lines.length ? lines.join("\n") : T("（近 7 天无 sshd 登录日志）");
    const cfg = j.config || {};
    const labels = { port: "SSH 端口", passwordauthentication: "密码登录", permitrootlogin: "root 登录", pubkeyauthentication: "公钥登录", maxauthtries: "最大尝试次数" };
    $("sshCfg").innerHTML = Object.keys(labels).map((k) => '<div class="kv"><span>' + esc(T(labels[k])) + '</span><b data-no-i18n>' + esc(cfg[k] || "—") + "</b></div>").join("");
  }
  bind("sshRefresh", "click", sshLoad);

  /* ---------------- 海外拦截 ---------------- */
  loaders.geo = () => geoLoad();
  async function geoLoad() {
    const j = await api("/api/geo/status");
    if (!j.ok) { toast(j.error || T("读取状态失败"), false); return; }
    $("geoState").innerHTML = j.enabled
      ? (j.applied ? '<span class="badge ok"><i></i>' + esc(T("已开启")) + '</span>' : '<span class="badge warn"><i></i>' + esc(T("已开启但规则未生效")) + '</span>')
      : '<span class="badge"><i></i>' + esc(T("未开启")) + '</span>';
    const rows = [
      [T("状态"), j.enabled ? (j.applied ? T("已开启（nftables 规则生效中）") : T("已开启但规则丢失（将自动重建）")) : T("未开启")],
      [T("拦截模式"), j.mode ? T(j.mode) : T("全部入站端口")],
      [T("放行范围"), j.allow ? T(j.allow) : T("中国大陆 + 内网")],
      [T("IPv4 网段数"), j.v4 || 0],
      [T("IPv6 网段数"), j.v6 || 0],
      [T("IP 列表更新时间"), j.list_updated_at || "—"],
      [T("列表已存在小时数"), j.list_age_hours == null ? "—" : j.list_age_hours],
      [T("列表来源"), j.source || "—"],
      [T("已拦截流量（规则生效以来）"), j.blocked_packets == null ? "—" : T("{n} 个包 · {size}", { n: j.blocked_packets, size: fmtSize(j.blocked_bytes || 0) })],
      [T("自定义白名单"), (j.whitelist && j.whitelist.length) ? j.whitelist.join(", ") : T("无")],
      [T("上次操作"), j.updated_at || "—"],
    ];
    $("geoInfo").innerHTML = rows.map((r) => '<div class="kv"><span>' + esc(r[0]) + "</span><b" + (typeof r[1] === "number" ? "" : ' class="no-i18n"') + ">" + esc(r[1]) + "</b></div>").join("");
    const wl = $("geoWhitelist");
    if (wl) wl.value = (j.whitelist || []).join(", ");
  }
  bind("geoOn", "click", async () => {
    if (!(await uiConfirm(T("开启海外拦截：除中国大陆 IP 与内网外，所有入站新连接都会被丢弃（已建立连接不受影响）。确定开启？"), { okText: T("开启") }))) return;
    const btn = $("geoOn"); busy(btn, true, T("应用中…"));
    const r = await post("/api/geo/toggle", { enable: true });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已开启" : "开启失败"), r.ok);
    geoLoad();
  });
  bind("geoOff", "click", async () => {
    const btn = $("geoOff"); busy(btn, true, T("关闭中…"));
    const r = await post("/api/geo/toggle", { enable: false });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已关闭" : "关闭失败"), r.ok);
    geoLoad();
  });
  bind("geoRefreshList", "click", async () => {
    const btn = $("geoRefreshList"); busy(btn, true, T("更新中…"));
    const r = await post("/api/geo/refresh", {});
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "列表已更新" : "更新失败"), r.ok);
    geoLoad();
  });
  bind("geoWlSave", "click", async () => {
    const btn = $("geoWlSave"); busy(btn, true, T("保存中…"));
    const r = await post("/api/geo/whitelist", { whitelist: ($("geoWhitelist") && $("geoWhitelist").value) || "" });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "白名单已保存" : "保存失败"), r.ok);
    geoLoad();
  });
  bind("geoReload", "click", geoLoad);

  /* ---------------- systemd 服务 ---------------- */
  let svcCache = [];
  loaders.services = () => svcLoad();
  async function svcLoad() {
    const j = await api("/api/services");
    if (!j.ok) { toast(j.error || T("读取服务失败"), false); return; }
    svcCache = j.services || [];
    $("svc2Sub").textContent = T("共 {n} 个服务{fail}", { n: j.total, fail: (j.failed && j.failed.length) ? T(" · {n} 个失败", { n: j.failed.length }) : "" });
    svcRender();
  }
  function svcRender() {
    const q = ($("svcFilter").value || "").trim().toLowerCase();
    const list = q ? svcCache.filter((s) => s.name.toLowerCase().includes(q) || (s.description || "").toLowerCase().includes(q)) : svcCache;
    $("svcList").innerHTML = list.slice(0, 400).map((s) => {
      const cls = s.active === "active" ? "ok" : s.active === "failed" ? "bad" : "warn";
      const acts = [];
      if (s.active === "active") {
        acts.push('<button class="act" type="button" data-svc="restart" data-name="' + esc(s.name) + '">' + esc(T("重启")) + '</button>');
        acts.push('<button class="act danger" type="button" data-svc="stop" data-name="' + esc(s.name) + '">' + esc(T("停止")) + '</button>');
      } else {
        acts.push('<button class="act primary" type="button" data-svc="start" data-name="' + esc(s.name) + '">' + esc(T("启动")) + '</button>');
      }
      acts.push('<button class="act" type="button" data-svc="' + (s.enabled === "enabled" ? "disable" : "enable") + '" data-name="' + esc(s.name) + '">' + esc(T(s.enabled === "enabled" ? "禁用自启" : "启用自启")) + "</button>");
      acts.push('<button class="act" type="button" data-svc="logs" data-name="' + esc(s.name) + '">' + esc(T("日志")) + '</button>');
      return '<tr><td class="mono no-i18n">' + esc(s.name) + '</td><td><span class="badge ' + cls + '"><i></i>' + esc(s.active) + "/" + esc(s.sub) +
        "</span></td><td>" + esc(s.enabled || "—") + "</td><td>" + esc(s.description) + '</td><td class="num"><span class="fm-actions">' + acts.join("") + "</span></td></tr>";
    }).join("") || '<tr><td colspan="5"><div class="empty">' + esc(T("没有匹配的服务")) + '</div></td></tr>';
  }
  bind("svcFilter", "input", svcRender);
  bind("svcRefresh", "click", svcLoad);
  document.addEventListener("click", async (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-svc]") : null;
    if (!b) return;
    const name = b.dataset.name, act = b.dataset.svc;
    if (act === "logs") {
      $("svcLogPanel").hidden = false;
      $("svcLogTitle").textContent = name;
      $("svcLogs").textContent = T("加载中…");
      const j = await api("/api/service/logs?name=" + encodeURIComponent(name) + "&lines=150");
      $("svcLogs").textContent = j.ok ? (j.logs || T("（无日志）")) : (j.error || T("读取失败"));
      $("svcLogPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
      return;
    }
    if (act === "stop" && !(await uiConfirm(T("确定停止服务 {name}？", { name: name }), { okText: T("停止") }))) return;
    if (act === "restart" && !(await uiConfirm(T("确定重启服务 {name}？", { name: name }), { okText: T("重启") }))) return;
    busy(b, true, "…");
    const r = await post("/api/service/action", { name, action: act });
    busy(b, false);
    toast(r.message || r.error || T(r.ok ? "已执行" : "操作失败"), r.ok);
    svcLoad();
  });

  /* ---------------- 系统日志 ---------------- */
  loaders.logs = () => lgLoad();
  async function lgLoad() {
    const unit = $("lgUnit").value.trim(), q = $("lgQ").value.trim(), lines = $("lgLines").value;
    $("lgOut").textContent = T("加载中…");
    const j = await api("/api/logs?unit=" + encodeURIComponent(unit) + "&q=" + encodeURIComponent(q) + "&lines=" + encodeURIComponent(lines));
    $("lgOut").textContent = j.ok ? (j.logs || T("（无日志）")) : (j.error || T("读取失败"));
  }
  bind("lgGo", "click", lgLoad);
  bind("lgUnit", "keydown", (e) => { if (e.key === "Enter") lgLoad(); });
  bind("lgQ", "keydown", (e) => { if (e.key === "Enter") lgLoad(); });

  /* ---------------- 软件更新 ---------------- */
  let updTimer = null, updNotify = false;
  loaders.updates = () => { updLoad(); updCheckJob(); };
  async function updLoad() {
    $("updSub").textContent = T("检测中…");
    const j = await api("/api/updates");
    if (!j.ok) { $("updSub").textContent = T("检测失败"); toast(j.error || T("检测失败"), false); return; }
    $("updSub").textContent = T("{n} 个可升级 · {at}", { n: j.count, at: j.checked_at || "" });
    $("updList").innerHTML = (j.items || []).map((x) =>
      '<tr><td class="mono no-i18n">' + esc(x.name) + "</td><td class=\"mono no-i18n\">" + esc(x.current) + '</td><td class="mono no-i18n">' + esc(x.version) + "</td><td>" + esc(x.repo) + "</td></tr>"
    ).join("") || '<tr><td colspan="4"><div class="empty">' + esc(T("没有可升级的软件包")) + '</div></td></tr>';
  }
  function updSetButtons(dis) {
    ["updRefresh", "updUpgrade"].forEach((id) => { const b = $(id); if (b) b.disabled = dis; });
  }
  function updShowProgress(j) {
    const box = $("updProgress");
    if (!box) return;
    box.hidden = false;
    const wrap = $("updBarWrap"), bar = $("updBar"), txt = $("updProgText"), pct = $("updProgPct");
    const isUpg = j.kind === "upgrade";
    if (j.running) {
      if (isUpg && j.total > 0) {
        wrap.classList.remove("indeterminate");
        const p = Math.max(2, Math.min(100, j.percent || 0));
        bar.style.width = p + "%";
        pct.textContent = p + "%";
        txt.textContent = T("正在升级 {done} / {total}{cur}", { done: j.done, total: j.total, cur: j.current ? T(" · 当前：{c}", { c: j.current }) : "" });
      } else {
        wrap.classList.add("indeterminate");
        pct.textContent = "…";
        txt.textContent = (isUpg ? T("正在升级软件包…") : T("正在刷新软件源…")) + " " + T("已处理 {n} 项", { n: j.done || 0 }) + (j.current ? " · " + j.current : "");
      }
    } else {
      wrap.classList.remove("indeterminate");
      bar.style.width = "100%";
      pct.textContent = "100%";
      txt.textContent = (j.message || T("已完成")) + (j.finished_at ? " · " + j.finished_at : "") + (j.total ? T("（共 {n} 个包）", { n: j.total }) : "");
    }
    if (j.output) { $("updOut").hidden = false; $("updOut").textContent = j.output; }
  }
  async function updTick() {
    const j = await api("/api/updates/progress");
    if (!j.ok) return;
    updShowProgress(j);
    if (!j.running) {
      if (updTimer) { clearInterval(updTimer); updTimer = null; }
      updSetButtons(false);
      if (updNotify) {
        updNotify = false;
        toast(j.message || T(j.result_ok ? "完成" : "失败"), !!j.result_ok);
        updLoad();
      }
    }
  }
  function updStartPoll(notify) {
    updNotify = !!notify;
    updSetButtons(true);
    if (!updTimer) updTimer = setInterval(updTick, 700);
    updTick();
  }
  async function updCheckJob() {
    const j = await api("/api/updates/progress");
    if (!j.ok) return;
    if (j.running) { updShowProgress(j); updStartPoll(true); }
    else if (j.finished_at) { updShowProgress(j); updSetButtons(false); }
  }
  bind("updReload", "click", updLoad);
  bind("updRefresh", "click", async () => {
    const r = await post("/api/updates/refresh", {});
    if (!r.ok) { toast(r.error || T("刷新失败"), false); return; }
    toast(r.message || T("已开始刷新软件源"), true);
    updStartPoll(true);
  });
  bind("updUpgrade", "click", async () => {
    if (!(await uiConfirm(T("确定执行 apt-get upgrade 升级全部软件包？可能需要几分钟。"), { okText: T("开始升级") }))) return;
    const r = await post("/api/updates/upgrade", {});
    if (!r.ok) { toast(r.error || T("升级失败"), false); return; }
    toast(r.message || T("已开始升级"), true);
    updStartPoll(true);
  });

  /* ---------------- 磁盘 / 网络 ---------------- */
  let sysListenAll = [];
  loaders.system = () => sysLoad();
  function renderListen() {
    const el = $("sysListenQ");
    const q = (el && el.value ? el.value : "").trim().toLowerCase();
    const list = q
      ? sysListenAll.filter((l) => (l.proto + " " + l.local + " " + (l.proc || "")).toLowerCase().includes(q))
      : sysListenAll;
    $("sysListen").innerHTML = list.slice(0, q ? 300 : 200).map((l) =>
      '<tr><td class="mono">' + esc(l.proto) + '</td><td class="mono no-i18n">' + esc(l.local) + '</td><td class="no-i18n">' + esc(l.proc || "—") + "</td></tr>"
    ).join("") || '<tr><td colspan="3"><div class="empty">' + esc(T(q ? "没有匹配的监听端口" : "无监听端口")) + "</div></td></tr>";
    $("sysListenSub").textContent = q
      ? T("匹配 {m} / 共 {t} 个监听", { m: list.length, t: sysListenAll.length })
      : T("共 {t} 个监听", { t: sysListenAll.length });
  }
  async function sysLoad() {
    const j = await api("/api/system");
    if (!j.ok) { toast(j.error || T("读取失败"), false); return; }
    $("sysDisks").innerHTML = (j.disks || []).map((d) =>
      '<tr><td class="mono no-i18n">' + esc(d.fs) + '</td><td class="no-i18n">' + esc(d.mount) + '</td><td class="num">' + fmtSize(d.size) +
      '</td><td class="num">' + fmtSize(d.used) + '</td><td class="num">' + fmtSize(d.avail) + '</td><td class="num">' + esc(d.use) + "%</td></tr>"
    ).join("") || '<tr><td colspan="6"><div class="empty">' + esc(T("无数据")) + '</div></td></tr>';
    const blocks = [];
    (function walk(arr, depth) {
      (arr || []).forEach((b) => {
        blocks.push({ d: depth, name: b.name, size: b.size, type: b.type, model: b.model || "", mount: b.mountpoint || "", fs: b.fstype || "" });
        if (b.children) walk(b.children, depth + 1);
      });
    })(j.blocks, 0);
    $("sysBlocks").innerHTML = blocks.slice(0, 120).map((b) =>
      '<tr><td class="mono no-i18n" style="padding-left:' + (8 + b.d * 16) + 'px">' + esc(b.name) + '</td><td class="no-i18n">' + esc(b.type) +
      '</td><td class="num">' + fmtSize(b.size) + '</td><td class="no-i18n">' + esc(b.fs) + '</td><td class="no-i18n">' + esc(b.mount) + '</td><td class="no-i18n">' + esc(b.model) + "</td></tr>"
    ).join("") || '<tr><td colspan="6"><div class="empty">' + esc(T("无数据")) + '</div></td></tr>';
    $("sysNics").innerHTML = (j.nics || []).map((n) =>
      '<tr><td class="mono no-i18n">' + esc(n.name) + '</td><td><span class="badge ' + (n.state === "up" ? "ok" : "warn") + '"><i></i>' + esc(n.state || "?") + '</span></td><td class="mono no-i18n">' +
      esc((n.ipv4 || []).concat(n.ipv6 || []).join(", ") || "—") + '</td><td class="mono no-i18n">' + esc(n.mac) + '</td><td class="no-i18n">' + esc(n.speed || "—") +
      '</td><td class="num">↓' + fmtSize(n.rx) + " ↑" + fmtSize(n.tx) + "</td></tr>"
    ).join("") || '<tr><td colspan="6"><div class="empty">' + esc(T("无数据")) + '</div></td></tr>';
    sysListenAll = j.listening || [];
    renderListen();
  }
  bind("sysRefresh", "click", sysLoad);
  bind("sysListenQ", "input", renderListen);
  bind("sysListenClear", "click", () => {
    const el = $("sysListenQ");
    if (el) { el.value = ""; renderListen(); el.focus(); }
  });

  /* ---------------- 自动纠错 ---------------- */
  loaders.diagnose = () => dgLoad();
  async function dgLoad() {
    const j = await api("/api/diagnose");
    if (!j.ok) { toast(j.error || T("检测失败"), false); return; }
    $("dgSub").textContent = T("检测于 {at}{auto}", { at: j.checked_at || "", auto: j.last_auto_run ? T(" · 上次自动纠错 {t}", { t: j.last_auto_run }) : "" });
    $("dgAuto").checked = !!j.auto_fix;
    const stMap = { ok: "正常", warn: "警告", error: "异常" };
    $("dgList").innerHTML = (j.items || []).map((it) => {
      const cls = it.status === "ok" ? "ok" : it.status === "error" ? "bad" : "warn";
      const fixBtn = it.fixable ? '<button class="act primary" type="button" data-dg="' + esc(it.id) + '">' + esc(T(it.fix_label || "修复")) + "</button>" : "";
      return '<div class="dg-row"><span class="badge ' + cls + '"><i></i>' + esc(T(stMap[it.status] || it.status)) + '</span><div class="dg-main"><div class="dg-title">' +
        esc(T(it.title)) + '</div><div class="dg-detail">' + esc(T(it.detail || "")) + '</div></div><div class="act-group">' + fixBtn + "</div></div>";
    }).join("") || '<div class="empty">' + esc(T("没有检测项")) + '</div>';
    if (j.last_auto_actions && j.last_auto_actions.length) {
      $("dgLast").hidden = false;
      $("dgLast").textContent = T("上次自动纠错：") + j.last_auto_actions.map((a) => (a.id || "") + (a.ok ? " ✓" : " ✗ " + (a.message || ""))).join("；");
    } else {
      $("dgLast").hidden = true;
    }
  }
  bind("dgRun", "click", dgLoad);
  bind("dgFixAll", "click", async () => {
    const btn = $("dgFixAll"); busy(btn, true, T("修复中…"));
    const r = await post("/api/diagnose/fix", { id: "all" });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已完成" : "失败"), r.ok);
    dgLoad();
  });
  bind("dgAuto", "change", async (ev) => {
    const r = await post("/api/diagnose/autofix", { enabled: ev.target.checked });
    toast(r.message || r.error || T(r.ok ? "已设置" : "设置失败"), r.ok);
    if (!r.ok) ev.target.checked = !ev.target.checked;
  });
  document.addEventListener("click", async (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-dg]") : null;
    if (!b) return;
    busy(b, true, T("修复中…"));
    const r = await post("/api/diagnose/fix", { id: b.dataset.dg });
    busy(b, false);
    const detail = (r.actions || []).map((a) => a.action + (a.ok ? " ✓" : " ✗")).join(", ");
    toast((r.message || r.error || T(r.ok ? "已修复" : "修复失败")) + (detail ? T("：{detail}", { detail: detail }) : ""), r.ok);
    dgLoad();
  });

  bind("memRelease", "click", async () => {
    const btn = $("memRelease");
    busy(btn, true, T("释放中…"));
    try {
      const r = await post("/api/memory/release", {});
      toast(r.message || r.error || T(r.ok ? "已释放内存" : "释放失败"), r.ok);
    } catch (e) {
      toast(T("释放失败：{msg}", { msg: e.message }), false);
    } finally {
      busy(btn, false);
    }
  });

  /* ---------------- 数据库备份 ---------------- */
  let bkTimer = null;
  let bkWasRunning = false;
  const BK_TITLES = {
    mysql: "MySQL",
    redis_host: "Redis（主机）",
    postgres_smart: "PostgreSQL",
    redis_smart: "Redis（容器）",
    nats_smart: "NATS JetStream",
    sqlite_vulns: "SQLite：vulns.db",
    sqlite_portal: "SQLite：portal.db",
    sqlite_frp: "SQLite：frp_panel.db",
    sqlite_magpie_memory: "SQLite：memory.db",
    sqlite_magpie_fleet: "SQLite：fleet.db",
  };
  const BK_KIND = { mysql: "MySQL", redis: "Redis", postgres: "PostgreSQL", nats: "NATS", sqlite: "SQLite" };
  loaders.backup = () => { bkLoad(); };
  function bkRender(j) {
    const latest = j.latest || null;
    const running = !!j.running;
    const run = j.run || null;
    const sub = $("bkSub");
    if (running && run) {
      sub.textContent = T("正在备份 {done} / {total}", { done: run.done || 0, total: run.total || 0 });
    } else if (latest) {
      sub.textContent = T("上次备份：{ts}", { ts: String(latest.ts || "").replace("T", " ") }) + " · " + T("{ok}/{total} 成功", { ok: latest.succeeded || 0, total: latest.total || 0 }) + " · " +
        fmtSize(latest.total_size) + " · " + T("耗时 {dur}s", { dur: latest.duration || 0 }) + (latest.ok ? "" : T(" · 有失败项"));
    } else {
      sub.textContent = T("尚未备份");
    }
    const box = $("bkProgress");
    if (running && run) {
      box.hidden = false;
      const wrap = $("bkBarWrap"), bar = $("bkBar"), txt = $("bkProgText"), pct = $("bkProgPct");
      const total = Math.max(1, run.total || 1);
      const done = Math.min(total, run.done || 0);
      const p = Math.max(2, Math.min(100, Math.round(done * 100 / total)));
      wrap.classList.remove("indeterminate");
      bar.style.width = p + "%";
      pct.textContent = p + "%";
      txt.textContent = T("正在备份（{done} / {total}）", { done: done, total: total }) + (run.current ? T(" · 当前：{c}", { c: run.current }) : "");
    } else {
      box.hidden = true;
    }
    let rows = "";
    if (running && run) {
      const doneIds = {};
      (run.items || []).forEach((x) => { doneIds[x.id] = true; });
      rows = (run.items || []).map((x) =>
        '<tr><td>' + esc(T(BK_TITLES[x.id] || x.id)) + "</td><td>" + (x.ok ? '<span class="badge ok">' + esc(T("完成")) + '</span>' : '<span class="badge bad">' + esc(T("失败")) + '</span>') +
        '</td><td class="mono">—</td><td class="num">' + (x.ok ? fmtSize(x.size) : "—") + '</td><td class="num">—</td></tr>'
      ).join("");
      if (run.current && !doneIds[run.current_id]) {
        rows += '<tr><td class="no-i18n">' + esc(run.current) + '</td><td><span class="badge warn">' + esc(T("进行中…")) + '</span></td><td class="mono">—</td><td class="num">—</td><td class="num">—</td></tr>';
      }
    } else if (latest && latest.items) {
      rows = latest.items.map((x) =>
        '<tr><td>' + esc(T(x.title)) + (x.ok ? "" : '<div class="panel-hint no-i18n" style="color:var(--bad)">' + esc(x.error || "") + "</div>") + "</td><td>" +
        (x.ok ? '<span class="badge ok">' + esc(T("成功")) + '</span>' : '<span class="badge bad">' + esc(T("失败")) + '</span>') + '</td><td class="mono no-i18n">' + esc(x.file || "") +
        '</td><td class="num">' + (x.ok ? fmtSize(x.size) : "—") + '</td><td class="num">' + (x.duration != null ? esc(x.duration) + "s" : "—") + "</td></tr>"
      ).join("");
    }
    $("bkItems").innerHTML = rows || '<tr><td colspan="5"><div class="empty">' + esc(T("还没有备份记录")) + '</div></td></tr>';
    const files = j.files || [];
    $("bkFilesSub").textContent = T("共 {n} 个文件，显示最近 {m} 个", { n: j.file_count || 0, m: files.length });
    $("bkFiles").innerHTML = files.map((f) => {
      const sub2 = String(f.rel || "").split("/")[0];
      return "<tr><td>" + esc(BK_KIND[sub2] || sub2) + '</td><td class="mono no-i18n">' + esc(f.rel) + '</td><td class="no-i18n">' + esc(f.mtime_text) + '</td><td class="num">' + fmtSize(f.size) + "</td></tr>";
    }).join("") || '<tr><td colspan="4"><div class="empty">' + esc(T("暂无备份文件")) + '</div></td></tr>';
    if (j.disk && j.disk.total) {
      $("bkDisk").textContent = T("备份目录 {base} · 所在磁盘剩余 {free} / {total}", { base: j.base || "", free: fmtSize(j.disk.free), total: fmtSize(j.disk.total) });
    } else {
      $("bkDisk").textContent = T("备份目录 {base}", { base: j.base || "" });
    }
  }
  async function bkLoadLog() {
    const j = await api("/api/backup/log?lines=60");
    if (j && j.ok) $("bkLog").textContent = j.log || T("（暂无日志）");
  }
  async function bkLoad() {
    const j = await api("/api/backup/status");
    if (!j.ok) { toast(j.error || T("读取备份状态失败"), false); return; }
    bkRender(j);
    bkLoadLog();
    const btn = $("bkRun");
    if (btn) { btn.disabled = !!j.running; if (!btn.dataset.old) btn.textContent = j.running ? T("备份中…") : T("立即备份"); }
    if (j.running) {
      bkWasRunning = true;
      if (!bkTimer) bkTimer = setInterval(bkLoad, 2500);
    } else if (bkTimer) {
      clearInterval(bkTimer);
      bkTimer = null;
      if (bkWasRunning) { bkWasRunning = false; toast(T("数据库备份完成"), true); }
    }
  }
  bind("bkRun", "click", async () => {
    const btn = $("bkRun");
    busy(btn, true, T("启动中…"));
    const r = await post("/api/backup/run", {});
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已开始备份" : "启动失败"), r.ok);
    bkWasRunning = !!r.ok;
    bkLoad();
  });
  bind("bkRefresh", "click", () => bkLoad());

  /* ---------------- FRP 穿透（frpc）多节点 / 多格式 ---------------- */
  let frpTimer = null;
  let frpNodes = [];
  let frpSel = "";
  const FRP_PH = {
    toml: 'serverAddr = "frps.example.com"\nserverPort = 7000\nauth.token = "change-your-token"\n\n[[proxies]]\nname = "web"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 8099\nremotePort = 18099',
    ini: "[common]\nserver_addr = frps.example.com\nserver_port = 7000\ntoken = change-your-token\n\n[web]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 8099\nremote_port = 18099",
    json: '{\n  "serverAddr": "frps.example.com",\n  "serverPort": 7000,\n  "auth": { "token": "change-your-token" },\n  "proxies": [\n    { "name": "web", "type": "tcp", "localIP": "127.0.0.1", "localPort": 8099, "remotePort": 18099 }\n  ]\n}',
    yaml: "serverAddr: frps.example.com\nserverPort: 7000\nauth:\n  token: change-your-token\nproxies:\n  - name: web\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 8099\n    remotePort: 18099",
  };
  const FMT_LABEL = { toml: "TOML", ini: "INI", json: "JSON", yaml: "YAML" };
  function fmtUptime(sec) {
    const t = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(t / 86400), h = Math.floor((t % 86400) / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
    if (d > 0) return T("{d} 天 {h} 小时 {m} 分", { d: d, h: h, m: m });
    if (h > 0) return T("{h} 小时 {m} 分", { h: h, m: m });
    if (m > 0) return T("{m} 分 {s} 秒", { m: m, s: s });
    return T("{s} 秒", { s: s });
  }
  loaders.frp = () => { frpLoadNodes(false); };
  function frpSelected() { return frpNodes.find((n) => n.id === frpSel) || frpNodes[0] || null; }
  async function frpLoadNodes(keepCfg) {
    const j = await api("/api/frp/nodes");
    if (!j.ok) { toast(j.error || T("读取 FRP 状态失败"), false); return; }
    const prev = frpSel;
    frpNodes = j.nodes || [];
    if (!frpNodes.some((n) => n.id === frpSel)) frpSel = frpNodes.length ? frpNodes[0].id : "";
    frpRenderNodes();
    frpRenderSelected();
    if (!keepCfg || frpSel !== prev) { frpLoadCfg(true); frpLoadLog(); }
    const anyRun = frpNodes.some((n) => n.running);
    if (anyRun) {
      if (!frpTimer) frpTimer = setInterval(() => {
        if (activePane !== "frp") { clearInterval(frpTimer); frpTimer = null; return; }
        frpLoadNodes(true);
        const cur = frpSelected();
        if (cur && cur.running) frpLoadLog();
      }, 4000);
    } else if (frpTimer) {
      clearInterval(frpTimer);
      frpTimer = null;
    }
  }
  function frpRenderNodes() {
    const runCount = frpNodes.filter((n) => n.running).length;
    $("frpSub").textContent = T("共 {n} 个节点 · {r} 个运行中", { n: frpNodes.length, r: runCount });
    $("frpNodes").innerHTML = frpNodes.map((n) => {
      const cur = n.id === frpSel;
      const acts = [];
      acts.push('<button class="act" type="button" data-frpn="edit" data-id="' + esc(n.id) + '">' + esc(T("编辑")) + "</button>");
      if (n.running) {
        acts.push('<button class="act" type="button" data-frpn="restart" data-id="' + esc(n.id) + '">' + esc(T("重启")) + "</button>");
        acts.push('<button class="act danger" type="button" data-frpn="stop" data-id="' + esc(n.id) + '">' + esc(T("停止")) + "</button>");
      } else {
        acts.push('<button class="act primary" type="button" data-frpn="start" data-id="' + esc(n.id) + '">' + esc(T("启动")) + "</button>");
      }
      if (n.id !== "default") acts.push('<button class="act danger" type="button" data-frpn="delete" data-id="' + esc(n.id) + '" data-name="' + esc(n.name) + '">' + esc(T("删除")) + "</button>");
      return '<tr><td>' + (cur ? '<span class="badge warn">' + esc(T("当前")) + "</span> " : "") + "<b>" + esc(n.name) + '</b><div class="panel-hint no-i18n" style="margin-top:2px">' + esc((n.config && n.config.path) || "") +
        '</div></td><td><span class="badge no-i18n">' + esc(FMT_LABEL[n.format] || n.format) + '</span></td><td><span class="badge ' + (n.running ? "ok" : "") + '"><i></i>' + esc(n.running ? T("运行中") : T("已停止")) +
        (n.running ? " · PID " + esc(n.pid) : "") + '</span></td><td class="num"><span class="fm-actions">' + acts.join("") + "</span></td></tr>";
    }).join("") || '<tr><td colspan="4"><div class="empty">' + esc(T("还没有节点")) + "</div></td></tr>";
  }
  function frpRenderSelected() {
    const n = frpSelected();
    if (!n) { $("frpInfo").innerHTML = ""; $("frpSelSub").textContent = "--"; return; }
    const run = !!n.running;
    const b = n.binary || {}, c = n.config || {};
    $("frpSelH2").textContent = T("节点详情") + " · " + n.name;
    $("frpSelSub").innerHTML = run ? '<span class="badge ok"><i></i>' + esc(T("运行中")) + "</span>" : '<span class="badge"><i></i>' + esc(T("已停止")) + "</span>";
    const rows = [
      [T("节点名称"), n.name],
      [T("配置格式"), FMT_LABEL[n.format] || n.format],
      [T("运行状态"), run ? T("运行中（PID {pid}）", { pid: n.pid }) : T("已停止")],
      [T("启动时间"), run && n.started_at ? n.started_at : "—"],
      [T("已运行"), run ? fmtUptime(n.uptime_seconds) : "—"],
      [T("frpc 版本"), b.version || (b.exists ? "—" : T("未安装"))],
      [T("可执行文件"), (b.path || "—") + (b.executable ? "" : (b.exists ? T("（无执行权限）") : T("（不存在）")))],
      [T("配置文件"), (c.path || "—") + (c.exists ? " · " + fmtSize(c.size) : T("（不存在）"))],
      [T("日志文件"), n.log_path || "—"],
    ];
    $("frpInfo").innerHTML = rows.map((r) => '<div class="kv"><span>' + esc(r[0]) + '</span><b class="no-i18n">' + esc(r[1]) + "</b></div>").join("");
    const bs = $("frpStart"), bp = $("frpStop"), br = $("frpRestart");
    if (bs) bs.disabled = run;
    if (bp) bp.disabled = !run;
    if (br) br.disabled = !run;
  }
  async function frpLoadLog() {
    const n = frpSelected();
    if (!n) { $("frpLog").textContent = "--"; return; }
    const j = await api("/api/frp/log?id=" + encodeURIComponent(n.id) + "&lines=200");
    $("frpLog").textContent = j.ok ? (j.logs || T("（暂无日志）")) : (j.error || T("读取日志失败"));
    if (j.ok) $("frpLogSub").textContent = n.name + " · " + T("最近 {n} 行", { n: 200 });
  }
  async function frpLoadCfg(keepHint) {
    const n = frpSelected();
    if (!n) return;
    const j = await api("/api/frp/config?id=" + encodeURIComponent(n.id));
    if (!j.ok) { toast(j.error || T("读取配置失败"), false); return; }
    $("frpCfgH2").textContent = T("配置文件") + " · " + (j.name || n.name) + " · " + (FMT_LABEL[j.format || n.format] || j.format || n.format);
    $("frpConfig").placeholder = FRP_PH[j.format || n.format] || "";
    $("frpConfig").value = j.exists ? (j.content || "") : "";
    $("frpCfgSub").textContent = j.exists
      ? (j.path + " · " + j.mtime + " · " + fmtSize(j.size))
      : (j.path + " " + T("（尚未创建）"));
    if (!keepHint) {
      $("frpCfgHint").textContent = j.exists ? T("修改后点击「保存配置」") : T("填写配置后点击「保存配置」");
    }
  }
  async function frpAct(act, btn, id) {
    const nid = id || frpSel;
    if (!nid) { toast(T("请先选择节点"), false); return; }
    if (act === "stop" && !(await uiConfirm(T("确定停止 frpc 吗？正在通过 FRP 转发的连接会断开。"), { okText: T("停止") }))) return;
    if (act === "restart" && !(await uiConfirm(T("确定重启 frpc 吗？"), { okText: T("重启") }))) return;
    busy(btn, true, act === "start" ? T("启动中…") : act === "stop" ? T("停止中…") : T("重启中…"));
    const r = await post("/api/frp/action", { id: nid, action: act });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "操作成功" : "操作失败"), r.ok);
    frpSel = nid;
    await frpLoadNodes(true);
    frpLoadLog();
    setTimeout(frpLoadLog, 800);
  }
  document.addEventListener("click", async (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-frpn]") : null;
    if (!b) return;
    const id = b.dataset.id, act = b.dataset.frpn;
    if (act === "edit" || act === "select") {
      if (frpSel !== id) {
        frpSel = id;
        frpRenderNodes();
        frpRenderSelected();
        frpLoadCfg(false);
        frpLoadLog();
      }
      return;
    }
    if (act === "delete") {
      const name = b.dataset.name || id;
      if (!(await uiConfirm(T("确定删除节点「{name}」吗？会先停止该节点上的 frpc，并删除其配置文件与日志。", { name: name }), { okText: T("删除") }))) return;
      busy(b, true, T("删除中…"));
      const r = await post("/api/frp/nodes/delete", { id: id });
      busy(b, false);
      toast(r.message || r.error || T(r.ok ? "已删除" : "删除失败"), r.ok);
      if (r.ok) { if (frpSel === id) frpSel = ""; await frpLoadNodes(false); }
      return;
    }
    await frpAct(act, b, id);
  });
  bind("frpRefresh", "click", async () => { await frpLoadNodes(true); frpLoadCfg(true); frpLoadLog(); });
  bind("frpStart", "click", (e) => frpAct("start", e.currentTarget));
  bind("frpStop", "click", (e) => frpAct("stop", e.currentTarget));
  bind("frpRestart", "click", (e) => frpAct("restart", e.currentTarget));
  bind("frpNewBtn", "click", async () => {
    const nameEl = $("frpNewName"), fmtEl = $("frpNewFmt"), btn = $("frpNewBtn");
    const name = (nameEl.value || "").trim();
    if (!name) { toast(T("请输入节点名称"), false); return; }
    busy(btn, true, T("创建中…"));
    const r = await post("/api/frp/nodes/create", { name: name, format: fmtEl.value });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "节点已创建" : "创建失败"), r.ok);
    if (r.ok) { nameEl.value = ""; frpSel = r.id; await frpLoadNodes(false); }
  });
  bind("frpCfgReload", "click", () => frpLoadCfg(false));
  bind("frpCfgSave", "click", async () => {
    const n = frpSelected();
    if (!n) return;
    const btn = $("frpCfgSave");
    const content = $("frpConfig").value;
    if (!content.trim()) { toast(T("配置内容不能为空"), false); return; }
    busy(btn, true, T("保存中…"));
    const r = await post("/api/frp/config", { id: n.id, content: content });
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "配置已保存" : "保存失败"), r.ok);
    if (r.ok) {
      await frpLoadCfg(true);
      $("frpCfgHint").textContent = r.message || T("配置已保存");
      frpLoadNodes(true);
    } else {
      $("frpCfgHint").textContent = r.error || T("保存失败");
    }
  });
  bind("frpCfgPick", "change", (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!f) return;
    if (f.size > 256 * 1024) { toast(T("配置文件过大（上限 256 KB）"), false); return; }
    const rd = new FileReader();
    rd.onload = () => {
      $("frpConfig").value = String(rd.result || "");
      $("frpCfgHint").textContent = T("已读取「{name}」，点击「保存配置」生效", { name: f.name });
    };
    rd.onerror = () => toast(T("读取文件失败"), false);
    rd.readAsText(f, "utf-8");
  });

  /* ---------------- 恶意脚本守护 ---------------- */
  loaders.guard = () => gdLoad();
  async function gdLoad() {
    const j = await api("/api/guard/status");
    if (!j.ok) { toast(j.error || T("读取守护状态失败"), false); return; }
    const lc = j.last_cycle || {};
    const cnt = lc.counts || {};
    const svcOk = j.service === "active";
    $("gdSub").innerHTML = svcOk ? '<span class="badge ok"><i></i>' + esc(T("守护运行中")) + "</span>" : '<span class="badge bad"><i></i>' + esc(T("守护未运行")) + "</span>";
    const clamLast = String(j.clamav_last_scan || "").trim().split("\n").filter(Boolean).pop() || "—";
    const rows = [
      [T("守护服务"), (j.service || "unknown") + (j.service_enabled ? " / " + j.service_enabled : "")],
      [T("上次扫描"), j.ts || "—"],
      [T("扫描用时 / 间隔"), (j.duration_ms || 0) + " ms / " + (j.interval || 60) + "s"],
      [T("告警总数"), j.alerts_total || 0],
      [T("隔离文件数"), j.quarantine_total || 0],
      [T("上一轮结果"), T("新增告警 {a} · 隔离 {q}", { a: lc.new_alerts || 0, q: lc.quarantined || 0 })],
      [T("分类计数"), T("WebShell {w} · 临时脚本 {t} · 持久化 {p} · 进程 {c}", { w: cnt.webshell || 0, t: cnt.tmp || 0, p: cnt.persist || 0, c: cnt.process || 0 })],
      [T("自动隔离"), j.auto_quarantine ? T("已开启") : T("关闭（仅告警）")],
      [T("监控目录"), (j.watch_dirs || []).join(", ") || "—"],
      [T("临时目录"), (j.tmp_dirs || []).join(", ") || "—"],
      [T("ClamAV 病毒库服务"), (j.freshclam || "—") + (j.clamav_last_scan ? " · " + clamLast : "")],
      [T("守护脚本"), j.script || "—"],
    ];
    $("gdInfo").innerHTML = rows.map((r) => '<div class="kv"><span>' + esc(r[0]) + '</span><b class="no-i18n">' + esc(String(r[1])) + "</b></div>").join("");
    gdLoadAlerts();
    gdLoadQ();
  }
  async function gdLoadAlerts() {
    const j = await api("/api/guard/alerts?limit=100");
    if (!j.ok) return;
    const items = j.items || [];
    $("gdAlertsSub").textContent = T("最近 {n} 条", { n: items.length });
    const typeLabel = { webshell: T("WebShell"), tmp: T("临时脚本"), persist: T("持久化配置"), process: T("可疑进程") };
    const sevLabel = { high: T("高"), medium: T("中") };
    $("gdAlerts").innerHTML = items.map((a) => {
      const act = String(a.action || "");
      const actText = act === "quarantined" ? T("已隔离") : (act.indexOf("failed") === 0 ? T("隔离失败") : T("仅告警"));
      const sevCls = a.severity === "high" ? "bad" : "warn";
      return '<tr><td class="no-i18n">' + esc(String(a.ts || "").replace("T", " ").slice(0, 19)) + "</td><td>" + esc(typeLabel[a.type] || a.type) + '</td><td><span class="badge ' + sevCls + '">' + esc(sevLabel[a.severity] || a.severity) +
        '</span></td><td class="mono no-i18n" style="word-break:break-all">' + esc(a.path || "") + "</td><td>" + esc(a.detail || "") + "</td><td>" + esc(actText) + "</td></tr>";
    }).join("") || '<tr><td colspan="6"><div class="empty">' + esc(T("暂无告警，一切正常")) + "</div></td></tr>";
  }
  async function gdLoadQ() {
    const j = await api("/api/guard/quarantine?limit=100");
    if (!j.ok) return;
    const items = j.items || [];
    $("gdQSub").textContent = T("最近 {n} 条", { n: items.length });
    $("gdQ").innerHTML = items.map((q) => '<tr><td class="no-i18n">' + esc(String(q.ts || "").replace("T", " ").slice(0, 19)) + '</td><td class="mono no-i18n" style="word-break:break-all">' + esc(q.original_path || "") +
      '</td><td class="mono no-i18n" style="word-break:break-all">' + esc(q.quarantine_path || "") + "</td><td>" + esc(q.reason || "") + '</td><td class="mono no-i18n">' + esc(String(q.sha256 || "").slice(0, 16)) + "…</td></tr>").join("") ||
      '<tr><td colspan="5"><div class="empty">' + esc(T("隔离区为空")) + "</div></td></tr>";
  }
  bind("gdRefresh", "click", () => gdLoad());
  bind("gdScan", "click", async () => {
    const btn = $("gdScan");
    busy(btn, true, T("扫描中…"));
    const r = await post("/api/guard/scan", {});
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "扫描完成" : "扫描失败"), r.ok);
    gdLoad();
  });
  bind("gdClear", "click", async () => {
    if (!(await uiConfirm(T("确定清空告警记录吗？告警文件会归档保存，不会删除隔离区文件。"), { okText: T("清空") }))) return;
    const btn = $("gdClear");
    busy(btn, true, T("处理中…"));
    const r = await post("/api/guard/clear", {});
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "已清空" : "操作失败"), r.ok);
    gdLoad();
  });

  /* ---------------- 本地 AI 助手 ---------------- */
  const AI_KEY = "hm_ai_history_v1";
  let aiHistory = [];
  let aiBusy = false;
  let aiAbort = null;
  try { aiHistory = JSON.parse(localStorage.getItem(AI_KEY) || "[]"); if (!Array.isArray(aiHistory)) aiHistory = []; } catch (e) { aiHistory = []; }
  function aiSave() { try { localStorage.setItem(AI_KEY, JSON.stringify(aiHistory.slice(-30))); } catch (e) {} }
  loaders.ai = () => { aiLoad(); aiRender(); aiLoadSettings(); aiRagStatus(); };
  async function aiRagStatus() {
    const j = await api("/api/ai/rag/status");
    const el = $("aiRagInfo");
    if (!el) return;
    if (j && j.ok && j.indexed) el.textContent = T("知识库：{files} 个文件 / {chunks} 个片段（{ts}）", { files: j.files || 0, chunks: j.chunks || 0, ts: j.built_at || "" });
    else el.textContent = T("知识库：未建立（点击下方「AI 设置」里的「重建知识库」）");
  }
  bind("aiRagRebuild", "click", async () => {
    const btn = $("aiRagRebuild");
    busy(btn, true, T("建立索引中…"));
    const r = await post("/api/ai/rag/rebuild", {});
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "知识库索引已重建" : "重建知识库失败"), r.ok);
    aiRagStatus();
  });
  async function aiLoadSettings() {
    const j = await api("/api/ai/settings");
    if (!j.ok) { toast(j.error || T("读取 AI 设置失败"), false); return; }
    $("aiSetLocalBase").value = j.local_base_url || "";
    $("aiSetCloudBase").value = j.cloud_base_url || "";
    const keyEl = $("aiSetKey");
    keyEl.value = "";
    keyEl.placeholder = j.cloud_key_configured ? T("已配置（{mask}），留空保持不变", { mask: j.cloud_key_masked || "****" }) : T("未配置；填入 API Key 后保存");
    $("aiSetClearKey").checked = false;
    const lkeyEl = $("aiSetLocalKey");
    if (lkeyEl) {
      lkeyEl.value = "";
      lkeyEl.placeholder = j.local_key_configured ? T("已配置（{mask}），留空保持不变", { mask: j.local_key_masked || "****" }) : T("未配置（本地 llama-server 未启用 API Key 时无需填写）");
    }
    if ($("aiSetClearLocalKey")) $("aiSetClearLocalKey").checked = false;
    $("aiSetModel").value = j.model || "";
    $("aiSetPrompt").value = j.system_prompt || "";
    const setNum = (id, v) => { const el = $(id); if (el) el.value = (v === null || v === undefined) ? "" : v; };
    setNum("aiSetTemp", j.temperature);
    setNum("aiSetTopP", j.top_p);
    setNum("aiSetMaxTokens", j.max_tokens);
    setNum("aiSetRepeat", j.repeat_penalty);
    setNum("aiSetThreads", j.threads === null || j.threads === undefined ? 8 : j.threads);
    setNum("aiSetCtx", j.ctx_length === null || j.ctx_length === undefined ? 4096 : j.ctx_length);
    if ($("aiSetFlash")) $("aiSetFlash").value = j.flash_attn === true ? "on" : (j.flash_attn === false ? "off" : "");
    $("aiSetSub").textContent = j.cloud_key_configured ? T("云端 Key {mask}", { mask: j.cloud_key_masked || "" }) : T("未配置云端 Key");
    $("aiSetHint").textContent = T("设置保存在服务器 config.json，保存后立即生效");
  }
  bind("aiSetReload", "click", () => aiLoadSettings());
  bind("aiSetToggle", "click", () => {
    const body = $("aiSetBody");
    const btn = $("aiSetToggle");
    if (!body || !btn) return;
    const open = body.style.display === "none";
    body.style.display = open ? "" : "none";
    btn.textContent = open ? T("收起设置") : T("展开设置");
  });
  bind("aiSetSave", "click", async () => {
    const btn = $("aiSetSave");
    const numVal = (id) => { const el = $(id); if (!el) return ""; const v = String(el.value || "").trim(); return v === "" ? "" : Number(v); };
    const faSel = $("aiSetFlash") ? $("aiSetFlash").value : "";
    const payload = {
      local_base_url: $("aiSetLocalBase").value.trim(),
      cloud_base_url: $("aiSetCloudBase").value.trim(),
      model: $("aiSetModel").value.trim(),
      system_prompt: $("aiSetPrompt").value,
      temperature: numVal("aiSetTemp"),
      top_p: numVal("aiSetTopP"),
      max_tokens: numVal("aiSetMaxTokens"),
      repeat_penalty: numVal("aiSetRepeat"),
      threads: numVal("aiSetThreads"),
      ctx_length: numVal("aiSetCtx"),
      flash_attn: faSel === "on" ? true : (faSel === "off" ? false : null),
    };
    const key = $("aiSetKey").value.trim();
    if (key) payload.api_key = key;
    if ($("aiSetClearKey").checked) payload.clear_api_key = true;
    const lkey = ($("aiSetLocalKey") && $("aiSetLocalKey").value.trim()) || "";
    if (lkey) payload.local_api_key = lkey;
    if ($("aiSetClearLocalKey") && $("aiSetClearLocalKey").checked) payload.clear_local_api_key = true;
    busy(btn, true, T("保存中…"));
    const r = await post("/api/ai/settings", payload);
    busy(btn, false);
    toast(r.message || r.error || T(r.ok ? "AI 设置已保存" : "保存失败"), r.ok);
    if (r.ok) { await aiLoadSettings(); $("aiSetHint").textContent = r.message || T("AI 设置已保存"); await aiLoad(); } else { $("aiSetHint").textContent = r.error || T("保存失败"); }
  });
  async function aiLoad() {
    const j = await api("/api/ai/status");
    if (!j.ok) { toast(j.error || T("读取 AI 状态失败"), false); return; }
    const sel = $("aiModel");
    const cur = sel.value || "";
    const models = j.models || [];
    sel.innerHTML = models.map((m) => '<option value="' + esc(m) + '">' + esc((String(m).indexOf("cloud/") === 0 ? "☁ " : "") + String(m).split("/").pop()) + "</option>").join("") || '<option value="">（未发现模型）</option>';
    const want = cur || j.model || (models[0] || "");
    if (want && Array.from(sel.options).some((o) => o.value === want)) sel.value = want;
    const dl = $("aiSetModelList");
    if (dl) dl.innerHTML = models.map((m) => '<option value="' + esc(m) + '"></option>').join("");
    const cloudReady = !!(j.cloud && j.cloud.configured && j.cloud.reachable);
    $("aiSub").innerHTML = j.reachable
      ? '<span class="badge ok"><i></i>' + esc(T("AI 在线")) + '</span> <span class="badge">' + esc(String(j.model || "").split("/").pop() || "model") + "</span>" + (cloudReady ? ' <span class="badge ok no-i18n"><i></i>☁ DeepSeek V4.1</span>' : "")
      : '<span class="badge bad"><i></i>' + esc(T("AI 不可用")) + "</span>";
    if (!j.reachable) {
      $("aiHint").textContent = T("无法连接本地 AI 服务（{url}）{err}：请确认 ayane-llm 服务已启动。", { url: j.base_url || "", err: j.error ? "：" + j.error : "" });
    }
  }
  function aiRender() {
    const box = $("aiLog");
    if (!box) return;
    if (!aiHistory.length) { box.innerHTML = '<div class="ai-empty">' + esc(T("还没有对话，输入问题开始聊天吧。")) + "</div>"; return; }
    const lastIdx = aiHistory.length - 1;
    box.innerHTML = aiHistory.map((m, i) => {
      if (m.role === "user") return '<div class="ai-msg user">' + esc(m.content || "") + "</div>";
      let inner = "";
      if (m.live) {
        const st = m.status ? esc(m.status) : esc(T("正在思考…"));
        inner += '<div class="ai-status" style="font-size:11.5px;color:var(--muted);margin-bottom:4px">⏳ ' + st + (i === lastIdx ? ' <span id="aiElapsed"></span>' : "") + "</div>";
      }
      if (m.reasoning) inner += '<details class="ai-think" open><summary>💭 ' + esc(T("思考过程")) + "</summary><pre>" + esc(m.reasoning) + "</pre></details>";
      if (m.stopped) inner += '<div class="ai-status" style="font-size:11.5px;color:var(--muted);margin:2px 0 4px">⏹ ' + esc(T("已停止思考")) + "</div>";
      if (m.searches && m.searches.length) {
        const blocks = m.searches.map((s) => {
          const items = (s.results || []).map((r) => '<li><a href="' + esc(r.url || "#") + '" target="_blank" rel="noopener noreferrer">' + esc(r.title || r.url || "") + "</a><div style=\"opacity:.75\">" + esc(r.snippet || "") + "</div></li>").join("");
          return "<div><b>🔎 " + esc(s.query || "") + "</b><ol class=\"ai-src\">" + items + "</ol></div>";
        }).join("");
        inner += '<details class="ai-src-wrap" open><summary>' + esc(T("联网搜索（{n} 次）", { n: m.searches.length })) + "</summary>" + blocks + "</details>";
      }
      if (m.rags && m.rags.length) {
        const ritems = m.rags.map((r, i) => "<div style='margin:4px 0'><b>[" + (i + 1) + "] " + esc(r.title || "") + "</b> <span class='no-i18n' style='opacity:.65'>" + esc(r.src || "") + "</span><div style='opacity:.85'>" + esc((r.text || "").slice(0, 220)) + "…</div></div>").join("");
        inner += '<details class="ai-src-wrap" open><summary>' + esc(T("知识库引用（{n} 条）", { n: m.rags.length })) + "</summary>" + ritems + "</details>";
      }
      if (m.content) inner += '<div>' + esc(m.content || "") + "</div>";
      if (m.stats && m.stats.tokens) inner += '<div class="ai-stats" style="margin-top:6px;font-size:11px;color:var(--muted);opacity:.9">⚡ ' + esc(String((m.stats.tps || 0).toFixed ? m.stats.tps.toFixed(1) : m.stats.tps)) + ' Token/s · ' + esc(T("总计 {n} Token", { n: m.stats.tokens })) + (m.cloud ? ' · ☁ ' + esc(T("云增强")) + ' ' + esc(m.cloud_model || "") : "") + "</div>";
      if (m.error) inner += '<div style="margin-top:8px"><button class="ctrl" type="button" data-ai-retry="1">↻ ' + esc(T("重试")) + "</button></div>";
      return '<div class="ai-msg assistant' + (m.error ? " err" : "") + '">' + inner + "</div>";
    }).join("");
    if (aiHistory[lastIdx] && aiHistory[lastIdx].live) box.scrollTop = box.scrollHeight;
  }
  async function aiSend(isRetry) {
    const retry = (isRetry === true);
    if (aiBusy) return;
    const input = $("aiInput");
    if (!retry) {
      const text = (input.value || "").trim();
      if (!text) return;
      input.value = "";
      aiHistory.push({ role: "user", content: text });
      aiSave();
      aiRender();
    } else {
      while (aiHistory.length && aiHistory[aiHistory.length - 1].role === "assistant" && aiHistory[aiHistory.length - 1].error) aiHistory.pop();
      aiRender();
    }
    const payload = {
      messages: aiHistory.filter((m) => (m.role === "user" || m.role === "assistant") && !m.error && !m.live && (m.content || "").trim()).map((m) => ({ role: m.role, content: m.content || "" })),
      model: ($("aiModel") && $("aiModel").value) || "",
      think: !!($("aiThink") && $("aiThink").checked),
      search: !!($("aiSearch") && $("aiSearch").checked),
      rag: !!($("aiRag") && $("aiRag").checked),
      enhance: !!($("aiEnhance") && $("aiEnhance").checked),
    };
    if (!payload.messages.length) return;
    aiBusy = true;
    const sendBtn = $("aiSend");
    aiAbort = new AbortController();
    sendBtn.disabled = false;
    sendBtn.dataset.busy = "1";
    sendBtn.textContent = T("停止思考");
    const live = { role: "assistant", content: "", reasoning: "", searches: [], ts: Date.now(), live: true, status: "", stats: null, _tc: 0, _ft: 0 };
    aiHistory.push(live);
    aiRender();
    const t0 = Date.now();
    const timer = setInterval(() => {
      const el = $("aiElapsed");
      if (el) el.textContent = "· " + T("已等待 {s} 秒（本地模型 CPU 推理较慢，9B 深度思考可能需要数分钟）", { s: Math.floor((Date.now() - t0) / 1000) });
    }, 1000);
    let rafPending = false;
    const scheduleRender = () => {
      if (rafPending) return;
      rafPending = true;
      setTimeout(() => { rafPending = false; aiRender(); }, 80);
    };
    let finished = false;
    try {
      const res = await fetch("/api/ai/chat/stream", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
        body: JSON.stringify(payload),
        signal: aiAbort ? aiAbort.signal : undefined,
      });
      if (!res.ok || !res.body) {
        let msg = "HTTP " + res.status;
        try { const j = await res.json(); if (j && j.error) msg = j.error; } catch (e) {}
        throw new Error(msg);
      }
      const reader = res.body.getReader();
      const dec = new TextDecoder("utf-8");
      let buf = "";
      let doneEv = null;
      while (true) {
        const rd = await reader.read();
        if (rd.done) break;
        buf += dec.decode(rd.value, { stream: true });
        let idx;
        while ((idx = buf.indexOf("\n\n")) >= 0) {
          const block = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          const line = block.split("\n").find((l) => l.startsWith("data:"));
          if (!line) continue;
          let ev;
          try { ev = JSON.parse(line.slice(5).trim()); } catch (e) { continue; }
          if (ev.type === "reasoning") { live.reasoning += ev.delta || ""; if (!live._ft) live._ft = Date.now(); live._tc++; scheduleRender(); }
          else if (ev.type === "content") { live.content += ev.delta || ""; if (!live._ft) live._ft = Date.now(); live._tc++; scheduleRender(); }
          else if (ev.type === "status") { live.status = ev.message || ""; scheduleRender(); }
          else if (ev.type === "search") { live.searches.push({ query: ev.query || "", results: ev.results || [] }); scheduleRender(); }
          else if (ev.type === "rag") { live.rags = ev.sources || []; scheduleRender(); }
          else if (ev.type === "new_round") { live.content = ""; scheduleRender(); }
          else if (ev.type === "error") { live.error = true; live.content = (live.content ? live.content + "\n\n" : "") + (ev.error || T("AI 调用失败")); }
          else if (ev.type === "done") { doneEv = ev; }
        }
      }
      if (doneEv) {
        live.content = doneEv.reply || live.content || "";
        live.reasoning = doneEv.reasoning || live.reasoning || "";
        if (doneEv.searches && doneEv.searches.length) live.searches = doneEv.searches;
        if (doneEv.rag_sources) live.rags = doneEv.rag_sources;
        if (doneEv.stats) live.stats = doneEv.stats;
        if (doneEv.enhanced) { live.cloud = true; live.cloud_model = doneEv.effective_model || "deepseek-flash"; }
        finished = true;
      } else if (!live.content && !live.reasoning) {
        live.error = true;
        live.content = T("连接中断，未收到完整回答，请点击重试。");
      } else {
        live.partial = true;
      }
    } catch (e) {
      if (e && (e.name === "AbortError" || /abort/i.test(String(e.message || "")))) {
        live.stopped = true;
        if (!live.content && !live.reasoning) live.content = T("已停止思考");
        try { toast(T("已停止思考"), true); } catch (e2) {}
      } else {
        live.error = true;
        const em = String((e && e.message) || e);
        const netErr = em === "Failed to fetch" || /fetch|network|load failed|连接/i.test(em);
        const msg = netErr
          ? T("请求失败：连接中断（面板服务可能正在重启或网络波动），可点击下方「重试」。")
          : T("请求失败：{e}", { e: em });
        live.content = (live.content ? live.content + "\n\n" : "") + msg;
      }
    } finally {
      clearInterval(timer);
      if (!live.stats && live._tc) {
        const secs = Math.max(0.01, (Date.now() - (live._ft || t0)) / 1000);
        live.stats = { tokens: live._tc, seconds: Math.round(secs * 100) / 100, tps: Math.round((live._tc / secs) * 10) / 10 };
      }
      delete live._tc; delete live._ft;
      delete live.live; delete live.status;
      aiBusy = false;
      aiAbort = null;
      sendBtn.disabled = false;
      delete sendBtn.dataset.busy;
      sendBtn.textContent = T("发送");
      aiSave();
      aiRender();
      if (finished) { try { toast(T("回答完成"), true); } catch (e) {} }
    }
  }
  document.addEventListener("click", (ev) => {
    const b = ev.target && ev.target.closest ? ev.target.closest("button[data-ai-retry]") : null;
    if (b) { ev.preventDefault(); aiSend(true); }
  });
  bind("aiSend", "click", () => {
    if (aiBusy) {
      if (aiAbort) { try { aiAbort.abort(); } catch (e) {} }
      return;
    }
    aiSend(false);
  });
  bind("aiInput", "keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); aiSend(false); }
  });
  bind("aiClear", "click", async () => {
    if (!(await uiConfirm(T("确定清空当前对话记录吗？"), { okText: T("清空") }))) return;
    aiHistory = [];
    aiSave();
    aiRender();
  });
  bind("aiRefresh", "click", () => aiLoad());

  /* ---------------- 网页内确认弹窗（替代浏览器原生 confirm） ---------------- */
  let uiConfirmResolve = null;
  function uiConfirm(msg, opts) {
    opts = opts || {};
    return new Promise((resolve) => {
      uiConfirmResolve = resolve;
      $("uiConfirmMsg").textContent = msg;
      $("uiConfirmOk").textContent = T(opts.okText || "确定");
      $("uiConfirmCancel").textContent = T(opts.cancelText || "取消");
      const ov = $("uiConfirmOverlay");
      ov.classList.add("open");
      ov.setAttribute("aria-hidden", "false");
      setTimeout(() => { try { $("uiConfirmOk").focus(); } catch (e) {} }, 30);
    });
  }
  function uiConfirmClose(val) {
    const ov = $("uiConfirmOverlay");
    if (!ov) return;
    ov.classList.remove("open");
    ov.setAttribute("aria-hidden", "true");
    const r = uiConfirmResolve;
    uiConfirmResolve = null;
    if (r) r(val);
  }
  window.uiConfirm = uiConfirm;
  bind("uiConfirmOk", "click", () => uiConfirmClose(true));
  bind("uiConfirmCancel", "click", () => uiConfirmClose(false));
  if ($("uiConfirmOverlay")) {
    $("uiConfirmOverlay").addEventListener("click", (ev) => { if (ev.target === $("uiConfirmOverlay")) uiConfirmClose(false); });
  }
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && $("uiConfirmOverlay") && $("uiConfirmOverlay").classList.contains("open")) uiConfirmClose(false);
  });

  window.addEventListener("ayane:lang", () => {
    if (loaders[activePane]) { try { loaders[activePane](); } catch (e) {} }
    if ($("fmTaskOverlay") && $("fmTaskOverlay").classList.contains("open")) { try { fmTaskLoad(); } catch (e) {} }
  });
  window.addEventListener("DOMContentLoaded", () => { /* panes load lazily on tab click */ });
})();
