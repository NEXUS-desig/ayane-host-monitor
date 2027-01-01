/* AYANE 三语运行时（简体中文 / English / 日本語）
 *
 * 用法：先定义 window.AYANE_I18N，再加载本脚本。
 * window.AYANE_I18N = {
 *   dict: { "中文原文": ["English", "日本語"], ... },
 *   rules: [ { re: /^共 (\d+) 条$/, en: "Total $1", ja: "全 $1 件" } ],
 *   mount: "#header-actions",   // 可选：把切换器放进已有头部容器；省略则右上角悬浮
 *   skip: ".post-content,.markdown-body", // 可选：不翻译的用户内容容器（追加到默认跳过列表）
 *   noSwitcher: false,          // 可选：不自动注入切换器
 *   onChange: function(lang){}  // 可选：语言变化回调
 * };
 *
 * 说明：以页面中文原文为键，精确匹配文本节点与 placeholder/title/aria-label/alt；
 * 动态新增的 DOM 由 MutationObserver 自动翻译；用户输入内容不会被替换（除非正好等于键）。
 */
(function () {
  "use strict";
  var cfg = window.AYANE_I18N || {};
  var dict = cfg.dict || {};
  var rules = cfg.rules || [];
  var VALID = { zh: true, en: true, ja: true };
  var BASE_SKIP = "script,style,noscript,textarea,code,pre,svg,canvas,[data-no-i18n],.no-i18n,.ayane-lang,.notranslate";
  var skipSel = BASE_SKIP + (cfg.skip ? "," + cfg.skip : "");
  var ATTRS = ["placeholder", "title", "aria-label", "alt"];
  var STORE = "ayane-lang";
  var origText = new WeakMap();
  var writtenText = new WeakMap();
  var origAttr = new WeakMap();
  var writtenAttr = new WeakMap();
  var origTitle = null;
  var writtenTitle = null;
  var switcherEl = null;
  var observer = null;
  var scheduled = false;
  var queue = [];

  function norm(s) {
    return String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  }

  function detect() {
    try {
      var q = new URLSearchParams(window.location.search).get("lang");
      if (q && VALID[q]) return q;
    } catch (e) {}
    try {
      var saved = localStorage.getItem(STORE);
      if (saved && VALID[saved]) return saved;
    } catch (e) {}
    var nav = (navigator.language || "zh").toLowerCase();
    if (nav.indexOf("zh") === 0) return "zh";
    if (nav.indexOf("ja") === 0) return "ja";
    return "en";
  }

  var lang = detect();

  function lookup(core) {
    if (!core) return null;
    var entry = dict[core];
    if (entry) {
      if (Array.isArray(entry)) return lang === "en" ? entry[0] : entry[1];
      if (entry[lang]) return entry[lang];
    }
    for (var i = 0; i < rules.length; i++) {
      var r = rules[i];
      if (!r || !r.re) continue;
      try {
        var re = r.re;
        if (typeof re === "string") { re = new RegExp(re); r.re = re; }
        re.lastIndex = 0;
        if (re.test(core)) {
          var out = lang === "en" ? r.en : r.ja;
          if (out == null) return null;
          re.lastIndex = 0;
          return core.replace(re, out);
        }
      } catch (e) {}
    }
    return null;
  }

  function skipped(el) {
    if (!el || el.nodeType !== 1) return false;
    try { return el.matches(skipSel); } catch (e) { return false; }
  }

  function translateTextNode(node) {
    if (!node || node.nodeType !== 3) return;
    var parent = node.parentElement;
    if (parent && skipped(parent)) return;
    if (lang === "zh") {
      if (origText.has(node)) {
        var o = origText.get(node);
        if (node.nodeValue !== o) {
          writtenText.set(node, o);
          node.nodeValue = o;
        }
        origText.delete(node);
      }
      return;
    }
    var raw = node.nodeValue;
    if (!origText.has(node)) {
      if (!raw || !raw.trim()) return;
      origText.set(node, raw);
    }
    var base = origText.get(node);
    var m = base.match(/^(\s*)([\s\S]*?)(\s*)$/);
    if (!m) return;
    var core = norm(m[2]);
    if (!core) return;
    var out = lookup(core);
    if (out == null) return;
    var next = m[1] + out + m[3];
    if (node.nodeValue !== next) {
      writtenText.set(node, next);
      node.nodeValue = next;
    }
  }

  function translateAttrs(el) {
    if (!el || el.nodeType !== 1) return;
    if (skipped(el)) return;
    var store = origAttr.get(el);
    if (!store) { store = {}; origAttr.set(el, store); }
    var wstore = writtenAttr.get(el);
    if (!wstore) { wstore = {}; writtenAttr.set(el, wstore); }
    for (var i = 0; i < ATTRS.length; i++) {
      var attr = ATTRS[i];
      if (!el.hasAttribute(attr)) continue;
      var cur = el.getAttribute(attr);
      if (cur !== wstore[attr]) store[attr] = cur;
      if (!(attr in store)) continue;
      if (lang === "zh") {
        if (el.getAttribute(attr) !== store[attr]) {
          wstore[attr] = store[attr];
          el.setAttribute(attr, store[attr]);
        }
        continue;
      }
      var out = lookup(norm(store[attr]));
      var next = out != null ? out : store[attr];
      if (cur !== next) {
        wstore[attr] = next;
        el.setAttribute(attr, next);
      }
    }
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateTextNode(root); return; }
    if (root.nodeType === 1) {
      if (skipped(root)) return;
      translateAttrs(root);
      if (root.shadowRoot) walk(root.shadowRoot);
    } else if (root.nodeType !== 9 && root.nodeType !== 11) {
      return;
    }
    for (var c = root.firstChild; c; c = c.nextSibling) walk(c);
  }

  function translateTitle() {
    if (!document.title) return;
    if (origTitle === null || (document.title !== writtenTitle && writtenTitle !== null)) {
      origTitle = document.title;
    }
    if (lang === "zh") {
      if (document.title !== origTitle) {
        writtenTitle = origTitle;
        document.title = origTitle;
      }
      return;
    }
    var out = lookup(norm(origTitle));
    if (out != null) {
      writtenTitle = out;
      document.title = out;
    } else {
      writtenTitle = null;
    }
  }

  function flush() {
    scheduled = false;
    var items = queue;
    queue = [];
    for (var i = 0; i < items.length; i++) walk(items[i]);
  }

  function schedule(node) {
    if (!node) return;
    queue.push(node);
    if (scheduled) return;
    scheduled = true;
    if (window.requestAnimationFrame) window.requestAnimationFrame(flush);
    else setTimeout(flush, 16);
  }

  function onMutations(muts) {
    var hasAdded = false;
    for (var k = 0; k < muts.length; k++) {
      if (muts[k].type === "childList" && (muts[k].addedNodes.length || muts[k].removedNodes.length)) { hasAdded = true; break; }
    }
    if (hasAdded) placeSwitcher();
    if (lang === "zh") return;
    for (var i = 0; i < muts.length; i++) {
      var m = muts[i];
      if (m.type === "characterData") {
        var t = m.target;
        if (writtenText.get(t) === t.nodeValue) continue;
        origText.delete(t);
        writtenText.delete(t);
        schedule(t);
      } else if (m.type === "childList") {
        for (var j = 0; j < m.addedNodes.length; j++) {
          var n = m.addedNodes[j];
          if (n.nodeType === 3 || n.nodeType === 1) schedule(n);
        }
      } else if (m.type === "attributes") {
        var el = m.target;
        var w = writtenAttr.get(el);
        if (w && w[m.attributeName] === el.getAttribute(m.attributeName)) continue;
        translateAttrs(el);
      }
    }
  }

  function syncButtons() {
    var btns = document.querySelectorAll(".ayane-lang button[data-lang]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute("aria-pressed", String(btns[i].getAttribute("data-lang") === lang));
    }
  }

  function currentSlot() {
    var slot = null;
    if (cfg.mount) {
      try { slot = document.querySelector(cfg.mount); } catch (e) {}
    }
    if (!slot) slot = document.querySelector("[data-ayane-lang]:not(html)");
    return slot;
  }

  function placeSwitcher() {
    if (!switcherEl) return;
    var slot = currentSlot();
    if (slot) {
      if (switcherEl.parentElement !== slot) {
        switcherEl.classList.remove("ayane-lang--float");
        slot.appendChild(switcherEl);
      }
    } else if (document.body) {
      if (switcherEl.parentElement !== document.body) {
        switcherEl.classList.add("ayane-lang--float");
        document.body.appendChild(switcherEl);
      } else if (!switcherEl.classList.contains("ayane-lang--float")) {
        switcherEl.classList.add("ayane-lang--float");
      }
    }
  }

  function injectSwitcher() {
    if (cfg.noSwitcher) return;
    var box = document.createElement("div");
    box.className = "ayane-lang";
    box.setAttribute("role", "group");
    box.setAttribute("aria-label", "Language / 语言 / 言語");
    var opts = [["zh", "中", "简体中文"], ["en", "EN", "English"], ["ja", "日", "日本語"]];
    for (var i = 0; i < opts.length; i++) {
      (function (o) {
        var b = document.createElement("button");
        b.type = "button";
        b.setAttribute("data-lang", o[0]);
        b.setAttribute("aria-label", o[2]);
        b.setAttribute("title", o[2]);
        b.textContent = o[1];
        b.addEventListener("click", function () { setLang(o[0]); });
        box.appendChild(b);
      })(opts[i]);
    }
    switcherEl = box;
    placeSwitcher();
    if (!box.parentElement && document.body) {
      box.classList.add("ayane-lang--float");
      document.body.appendChild(box);
    }
    syncButtons();
  }

  function setLang(next, opts) {
    if (!VALID[next]) return;
    lang = next;
    try { localStorage.setItem(STORE, lang); } catch (e) {}
    document.documentElement.lang = lang === "zh" ? "zh-CN" : lang;
    document.documentElement.setAttribute("data-ayane-lang", lang);
    syncButtons();
    if (document.body) walk(document.body);
    translateTitle();
    if (typeof cfg.onChange === "function") {
      try { cfg.onChange(lang); } catch (e) {}
    }
    try {
      window.dispatchEvent(new CustomEvent("ayane:lang", { detail: { lang: lang } }));
    } catch (e) {}
  }

  function boot() {
    if (!window.AYANE_I18N) return;
    document.documentElement.lang = lang === "zh" ? "zh-CN" : lang;
    injectSwitcher();
    document.documentElement.setAttribute("data-ayane-lang", lang);
    walk(document.body);
    translateTitle();
    if (window.MutationObserver && document.body) {
      observer = new MutationObserver(onMutations);
      observer.observe(document.body, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ATTRS
      });
    }
    if (lang !== "zh") {
      setTimeout(function () { walk(document.body); translateTitle(); }, 300);
      setTimeout(function () { walk(document.body); translateTitle(); }, 1200);
    }
  }

  window.AyaneI18n = {
    get lang() { return lang; },
    setLang: setLang,
    t: function (zh, vars) {
      var out = zh;
      if (lang !== "zh") {
        var hit = lookup(norm(zh));
        if (hit != null) out = hit;
      }
      if (vars) {
        for (var k in vars) {
          if (Object.prototype.hasOwnProperty.call(vars, k)) out = out.split("{" + k + "}").join(vars[k]);
        }
      }
      return out;
    },
    refresh: function () {
      if (document.body) walk(document.body);
      translateTitle();
    }
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
