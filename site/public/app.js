"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

const SHORT = { score: "得分", time: "耗时", turns: "轮次", tools: "工具", input: "总输入", uncached: "非缓存", output: "输出", bytes: "字节" };
const VERDICT = { olem: "olem 显著更优", native: "native 显著更优", tie: "无法区分" };

function fmt(v, key) {
  if (v == null || Number.isNaN(v)) return "–";
  if (key === "time") return v.toFixed(1);
  if (Math.abs(v) >= 1000) return Math.round(v).toLocaleString("en-US");
  return Number.isInteger(v) ? String(v) : v.toFixed(1);
}
function compact(v) {
  if (v >= 1e6) return (v / 1e6).toFixed(2) + "M";
  if (v >= 1e4) return (v / 1e3).toFixed(1) + "k";
  return fmt(v);
}
const unitOf = (key, metrics) => metrics.find((m) => m.key === key)?.unit ?? "";
function delta(n, o, key) {
  if (!n || !o || n.med == null || o.med == null) return null;
  if (key === "score") return o.med - n.med;
  return n.med === 0 ? null : ((o.med - n.med) / n.med) * 100;
}
function fmtDelta(d, key) {
  if (d == null) return "–";
  if (key === "score") return d === 0 ? "±0" : (d > 0 ? "+" : "") + d;
  if (Math.abs(d) < 0.5) return "±0%";
  return (d > 0 ? "+" : "−") + Math.abs(d).toFixed(0) + "%";
}
const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const firstNum = (s, re) => {
  const m = String(s ?? "").match(re);
  return m ? Number(m[1].replace(/,/g, "")) : null;
};

function toast(msg) {
  let t = $(".toast");
  if (!t) document.body.append((t = Object.assign(document.createElement("div"), { className: "toast" })));
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 1600);
}
async function copy(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (!btn) return toast("已复制");
    btn.classList.add("is-copied");
    clearTimeout(btn._t);
    btn._t = setTimeout(() => btn.classList.remove("is-copied"), 1600);
  } catch {
    toast("复制失败，请手动选择");
  }
}

/* ---------------- Chrome: theme, nav, feedback QR, copy ---------------- */
function initChrome() {
  initTheme();
  initNav();
  initQr();
  $$("[data-copy] .cmd-icon:empty").forEach((n) => (n.innerHTML = ICON_COPY));
  $$("[data-copy]").forEach((b) => b.addEventListener("click", () => copy(b.dataset.copy, b)));
  initDesktop();
  initMagpie();
  initInstall();
  initPipeline();
  initFlow();
  initGraph();
  initHeroParallax();
  initSpotlight();
  initMagnetic();
  initCursorField();
  initTicker();
  initTilt();
  initCmdk();
  $$("[data-scramble]").forEach((el) => scrambleIO.observe(el));
}

// One rAF-throttled scroll/resize pass shared by every scroll-linked effect.
const onScrollFrame = (() => {
  const fns = [];
  let queued = false;
  const run = () => {
    queued = false;
    const y = scrollY;
    fns.forEach((f) => f(y));
  };
  const kick = () => queued || ((queued = true), requestAnimationFrame(run));
  addEventListener("scroll", kick, { passive: true });
  addEventListener("resize", kick, { passive: true });
  return (fn) => (fns.push(fn), fn(scrollY));
})();

// The new theme grows out of the toggle as a circle where View Transitions exist.
function initTheme() {
  const btn = $("#theme-toggle");
  const flip = () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("olem-theme", next);
    dispatchEvent(new Event("themechange"));
  };
  btn.addEventListener("click", () => {
    if (reduceMotion || !document.startViewTransition) return flip();
    const r = btn.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    const R = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    document.startViewTransition(flip).ready.then(() => document.documentElement.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${R}px at ${x}px ${y}px)`] },
      { duration: 480, easing: "cubic-bezier(.65, 0, .35, 1)", pseudoElement: "::view-transition-new(root)" },
    ));
  });
}

// Bar frosts over once the page scrolls; a pill slides to the current section (or the hovered link).
function initNav() {
  const nav = $("#nav"), box = $(".nav-links"), ind = $(".nav-ind");
  const links = $$("a", box), sections = $$(".section[id]");
  const GROUP = { hero: "", desktop: "desktop", "race-sec": "bench", flow: "flow", bench: "bench", honest: "bench", features: "features", safety: "safety", hosts: "hosts", magpie: "magpie", install: "install", method: "method" };
  let active = null, hover = null;
  const place = () => {
    const a = hover || active;
    ind.classList.toggle("on", !!a);
    if (!a) return;
    ind.style.setProperty("--x", a.offsetLeft + "px");
    ind.style.setProperty("--w", a.offsetWidth + "px");
  };
  links.forEach((a) => a.addEventListener("pointerenter", () => ((hover = a), place())));
  box.addEventListener("pointerleave", () => ((hover = null), place()));
  document.fonts?.ready.then(place);
  onScrollFrame((y) => {
    nav.classList.toggle("is-scrolled", y > 8);
    const max = document.documentElement.scrollHeight - innerHeight;
    nav.style.setProperty("--sp", max > 0 ? Math.min(1, y / max).toFixed(4) : 0);
    let cur = null;
    for (const s of sections) if (s.getBoundingClientRect().top < 160) cur = s.id;
    const next = links.find((a) => a.getAttribute("href") === "#" + GROUP[cur]) || null;
    if (next !== active) {
      active?.classList.remove("active");
      (active = next)?.classList.add("active");
    }
    place();
  });
}

// Feedback group QR lives on the CDN and rotates; a daily ?v= busts caches, and a failed load hides every entry.
const QR_SRC = "https://oss.olemer.com/olem-qr.png";
function initQr() {
  const img = $("#qr-img"), box = $("#qr"), btn = $("#qr-btn"), dlg = $("#qr-dlg"), fab = $(".qr-fab");
  if (!img) return;
  const src = `${QR_SRC}?v=${new Date().toLocaleDateString("sv-SE").replaceAll("-", "")}`;
  img.addEventListener("error", () => document.documentElement.classList.add("no-qr"), { once: true });
  $$("[data-qr]").forEach((el) => (el.src = src));
  if (localStorage.getItem("olem-qr-seen")) document.documentElement.classList.add("qr-seen");
  const seen = () => {
    localStorage.setItem("olem-qr-seen", "1");
    document.documentElement.classList.add("qr-seen");
    fab?.classList.remove("tip");
  };
  const desktop = () => matchMedia("(hover: hover) and (min-width: 861px)").matches;
  let pinned = false, timer = 0, opener = null;
  const isOpen = () => box.classList.contains("open");
  const set = (open) => {
    clearTimeout(timer);
    box.classList.toggle("open", open);
    btn.setAttribute("aria-expanded", open);
    pinned = open && pinned;
    if (open) seen();
  };
  const openDlg = (from) => {
    if (!dlg?.showModal) return;
    set(false);
    if (!dlg.open) opener = from || document.activeElement;
    if (!dlg.open) dlg.showModal();
    seen();
    $(".qr-close", dlg)?.focus();
  };
  const hideDlg = () => {
    if (!dlg.open || dlg.classList.contains("closing")) return;
    if (reduceMotion) return dlg.close();
    dlg.classList.add("closing");
    setTimeout(() => (dlg.classList.remove("closing"), dlg.close()), 190);
  };
  btn.addEventListener("click", () => {
    if (!desktop()) return openDlg(btn);
    const pin = !pinned;
    pinned = pin;
    set(pin);
  });
  box.addEventListener("pointerenter", () => desktop() && (clearTimeout(timer), (timer = setTimeout(() => set(true), 120))));
  box.addEventListener("pointerleave", () => pinned || (clearTimeout(timer), (timer = setTimeout(() => set(false), 240))));
  document.addEventListener("pointerdown", (e) => isOpen() && !box.contains(e.target) && set(false));
  document.addEventListener("keydown", (e) => e.key === "Escape" && isOpen() && (set(false), btn.focus()));
  addEventListener("qr:open", () => openDlg(btn));
  document.addEventListener("click", (e) => {
    const t = e.target.closest("[data-qr-open]");
    if (t) openDlg(t);
  });
  if (dlg) {
    $(".qr-hint", dlg).textContent = matchMedia("(pointer: coarse)").matches
      ? "在微信里打开本页可长按二维码识别；其他浏览器可长按保存图片，再在微信「扫一扫」里从相册选取。"
      : "打开微信，点右上角「+」→「扫一扫」。";
    $(".qr-close", dlg).addEventListener("click", hideDlg);
    dlg.addEventListener("cancel", (e) => (e.preventDefault(), hideDlg()));
    dlg.addEventListener("click", (e) => e.target === dlg && hideDlg());
    dlg.addEventListener("close", () => {
      seen();
      if (opener?.isConnected) opener.focus({ preventScroll: true });
      opener = null;
    });
  }
  if (fab) {
    const hero = $("#hero"), watched = new Map();
    let tipped = !!localStorage.getItem("olem-qr-tip");
    const tip = () => {
      if (tipped || document.documentElement.classList.contains("qr-seen")) return;
      tipped = true;
      localStorage.setItem("olem-qr-tip", "1");
      setTimeout(() => (fab.classList.add("tip"), setTimeout(() => fab.classList.remove("tip"), 6000)), 800);
    };
    const vis = () => fab.classList.toggle("show", scrollY > hero.offsetHeight * 0.6 && ![...watched.values()].some(Boolean)) && tip();
    const io = "IntersectionObserver" in window ? new IntersectionObserver((es) => {
      es.forEach((e) => watched.set(e.target, e.isIntersecting));
      vis();
    }) : null;
    ["#desktop", ".qr-help", ".foot-qr"].forEach((sel) => {
      const el = $(sel);
      if (el && io) io.observe(el);
      else if (el) watched.set(el, false);
    });
    onScrollFrame(vis);
  }
}

// Hero copy drifts up and fades while the graph sinks behind it.
function initHeroParallax() {
  const hero = $("#hero");
  if (reduceMotion || !hero) return;
  let last = -1;
  onScrollFrame((y) => {
    const p = Math.min(1, Math.max(0, y / hero.offsetHeight));
    if (p !== last) hero.style.setProperty("--hp", (last = p).toFixed(4));
  });
}

function initMagnetic() {
  if (reduceMotion || !fine) return;
  $$("[data-magnetic]").forEach((el) => {
    el.addEventListener("pointermove", perFrame((e) => {
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left - r.width / 2) * 0.1, y = (e.clientY - r.top - r.height / 2) * 0.28;
      el.style.translate = `${x.toFixed(1)}px ${y.toFixed(1)}px`;
    }), { passive: true });
    el.addEventListener("pointerleave", () => (el.style.translate = ""));
  });
}

const fine = matchMedia("(hover: hover) and (pointer: fine)").matches;
const perFrame = (fn) => {
  let ev = null, queued = false;
  return (e) => {
    ev = e;
    if (!queued) (queued = true), requestAnimationFrame(() => ((queued = false), fn(ev)));
  };
};

// A soft glow eases after the cursor (transform only, nothing repaints); the footer wordmark light follows too.
function initCursorField() {
  const glow = $(".cursor-grid"), mark = $(".wordmark");
  if (reduceMotion || !fine || !glow) return;
  let tx = 0, ty = 0, x = 0, y = 0, raf = 0;
  const step = () => {
    x += (tx - x) * 0.18; y += (ty - y) * 0.18;
    glow.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0)`;
    raf = Math.abs(tx - x) + Math.abs(ty - y) > 0.5 ? requestAnimationFrame(step) : 0;
  };
  const markLight = perFrame((e) => {
    mark?.style.setProperty("--cx", e.clientX + "px");
    mark?.style.setProperty("--cy", e.clientY + "px");
  });
  document.addEventListener("pointermove", (e) => {
    tx = e.clientX; ty = e.clientY;
    if (!glow.classList.contains("on")) (x = tx), (y = ty), glow.classList.add("on");
    if (!raf) raf = requestAnimationFrame(step);
    if (e.clientY > innerHeight * 0.4 && mark?.getBoundingClientRect().top < innerHeight) markLight(e);
  }, { passive: true });
  document.documentElement.addEventListener("pointerleave", () => glow.classList.remove("on"));
}

// Fake-but-plausible tool log; scrolling nudges it forward a little.
const TICKER = [
  ["olem_explore", "2 queries · 7 hits · 38 ms"],
  ["olem_impact", "settle_batch → 3 callers · 2 hops"],
  ["firewall", ".env.production", "已拦截", "bad"],
  ["olem_apply", "4 files · AST gate ✓", "committed"],
  ["redact", "OPENAI_API_KEY=sk-••••••••"],
  ["olem_verify", "cargo test · snapshot · Seatbelt", "PASSED"],
  ["olem_exec", "cargo clippy · snapshot · write-fenced", "PASSED"],
  ["cache", "lib.rs L1–40 未变化，不重复返回"],
  ["fold", "cargo test 62,829 B → 1,972 B"],
  ["txn", "prepare · fsync · check · rename", "✓"],
  ["code_mode", "QuickJS · 64 MB · 1 round trip"],
  ["daemon", "3 worktrees · 1 index · WAL"],
  ["olem_apply", "parser.rs:28 MISSING \"}\"", "aborted_ast", "bad"],
];
function initTicker() {
  const track = $("#ticker");
  if (!track) return;
  const row = TICKER.map(([k, v, tag, cls]) => `<span class="tk"><b>${esc(k)}</b>${esc(v)}${tag ? `<em class="${cls || ""}">${esc(tag)}</em>` : ""}</span>`).join("");
  track.innerHTML = row + row;
  const anim = track.getAnimations?.()[0];
  if (reduceMotion || !anim) return;
  let lastY = scrollY, lastT = performance.now(), rate = 1, target = 1, raf = 0;
  const step = () => {
    target += (1 - target) * 0.04;
    rate += (target - rate) * 0.12;
    anim.playbackRate = rate;
    raf = Math.abs(rate - 1) > 0.01 || Math.abs(target - 1) > 0.01 ? requestAnimationFrame(step) : ((anim.playbackRate = 1), 0);
  };
  onScrollFrame((y) => {
    const now = performance.now(), v = (y - lastY) / Math.max(16, now - lastT);
    lastY = y; lastT = now;
    target = Math.max(1, Math.min(3, 1 + Math.abs(v) * 2));
    if (!raf) raf = requestAnimationFrame(step);
  });
}

function initTilt() {
  if (reduceMotion || !fine) return;
  $$(".host, .pipeline .tool").forEach((el) => {
    let r = null;
    const apply = perFrame((e) => {
      if (!r) return;
      const x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
      el.style.setProperty("--ry", (x * 7).toFixed(2) + "deg");
      el.style.setProperty("--rx", (-y * 7).toFixed(2) + "deg");
    });
    el.addEventListener("pointerenter", () => ((r = el.getBoundingClientRect()), el.classList.add("tilting")));
    el.addEventListener("pointermove", apply, { passive: true });
    el.addEventListener("pointerleave", () => {
      r = null;
      el.classList.remove("tilting");
      el.style.removeProperty("--rx");
      el.style.removeProperty("--ry");
    });
  });
}

/* ---------------- Command palette ---------------- */
const SECTION_CMDS = [
  ["#desktop", "下载 Olem Desktop", "macOS · Windows", "download 桌面端 客户端 xiazai zhuomian AppleSilicon Intel x64 ARM64 dmg exe"],
  ["#flow", "执行流程", "一次调用是怎么走完的", "flow how runs liucheng"],
  ["#race-sec", "回放", "同一个任务，两种做法", "replay race huifang"],
  ["#bench", "实测结果", "360 次运行 · 288 格判定", "benchmark heatmap shice"],
  ["#hostsum", "宿主级配对统计", "N=45 配对 · Holm 校正 · 95% CI", "holm forest stats tongji"],
  ["#explorer", "按场景查看", "每个场景的区间和中位数", "explorer scenario changjing"],
  ["#honest", "不利结果", "失分、超时与失败", "losses honest buli"],
  ["#features", "六个 MCP 工具", "explore · impact · apply · verify · code_mode · exec", "tools mcp exec gongju"],
  ["#safety", "凭据与确定性检查", "S5 假凭据 · 安全审计 · 边界隔离", "safety firewall anquan"],
  ["#determinism", "确定性检查", "M1–M8 与扩展可靠性", "determinism micro queding"],
  ["#hosts", "支持的宿主", "8 款内置宿主 + 自定义 stdio MCP", "hosts suzhu codebuddy kimi qoder custom"],
  ["#arch", "代码结构", "九个 crate", "arch crate jiegou"],
  ["#magpie", "Magpie 插件", "宿主接入 · 用量分析 · 健康检查", "magpie plugin chajian @olemer/magpie"],
  ["#install", "安装", "npm · curl · PowerShell · Homebrew · Cargo", "install anzhuang"],
  ["#mutation", "变异测试", "Lite 和 Full 的触发条件与配置", "mutation mutate verify bianyi 动态调用 核心目录"],
  ["#method", "测试方法", "被测对象与测试矩阵", "method fangfa"],
];
function initCmdk() {
  const dlg = $("#cmdk"), input = $("#cmdk-input"), list = $("#cmdk-list");
  if (!dlg?.showModal) return;
  const mac = /Mac|iP(hone|ad)/.test(navigator.platform || navigator.userAgent);
  $$("[data-mod]").forEach((k) => (k.textContent = mac ? "⌘K" : "Ctrl K"));
  const go = (hash) => $(hash)?.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth" });
  const cmds = [
    ...SECTION_CMDS.map(([hash, t, h, k]) => ({ g: "章节", ic: "#", t, h, k, run: () => go(hash) })),
    { g: "操作", ic: "$", t: "复制安装命令", h: "npx -y @olemer/cli setup", k: "copy install npx fuzhi", run: () => copy("npx -y @olemer/cli setup") },
    { g: "操作", ic: "$", t: "复制 Magpie 插件安装命令", h: "magpie plugin add @olemer/magpie", k: "magpie plugin install chajian", run: () => copy("magpie plugin add @olemer/magpie") },
    { g: "操作", ic: "$", t: "复制 olem doctor", h: "检查安装结果", k: "copy doctor fuzhi", run: () => copy("olem doctor") },
    { g: "操作", ic: "◐", t: "切换明暗主题", h: "深色 / 浅色", k: "theme dark light zhuti", run: () => $("#theme-toggle").click() },
    { g: "操作", ic: "↻", t: "重放对比回放", h: "原生工具 vs 接入 Olem", k: "replay race chongfang", run: () => (go("#race-sec"), setTimeout(() => $("#race-replay")?.click(), 700)) },
    { g: "社区", ic: "◎", t: "微信交流群", h: "扫码进群", k: "feedback wenti fankui wechat weixin qun qr jiaoliuqun", when: () => !document.documentElement.classList.contains("no-qr"),
      run: () => dispatchEvent(new Event("qr:open")) },
    { g: "链接", ic: "↗", t: "GitHub 仓库", h: "SuperGness/olem", k: "github repo", run: () => open("https://github.com/SuperGness/olem", "_blank", "noopener") },
    { g: "链接", ic: "↗", t: "提交 Issue", h: "GitHub Issues", k: "issue bug feedback fankui", run: () => open("https://github.com/SuperGness/olem/issues", "_blank", "noopener") },
  ];
  let shown = [], sel = 0;
  // Subsequence match against the title or any single keyword; returns title indices to highlight, or null.
  const sub = (str, q) => {
    let i = 0;
    for (const ch of q) if ((i = str.indexOf(ch, i) + 1) === 0) return false;
    return true;
  };
  const match = (c, q) => {
    if (!q) return [];
    const words = (c.h + " " + c.k).toLowerCase().split(/[\s·]+/);
    if (!sub(c.t.toLowerCase(), q) && !words.some((w) => sub(w, q))) return null;
    const hits = [];
    let j = 0;
    for (const ch of q) {
      const at = c.t.toLowerCase().indexOf(ch, j);
      if (at < 0) break;
      hits.push(at); j = at + 1;
    }
    return hits;
  };
  const score = (c, q) => {
    const t = c.t.toLowerCase(), all = (t + " " + c.h + " " + c.k).toLowerCase();
    return t.startsWith(q) ? 0 : t.includes(q) ? 1 : all.includes(q) ? 2 : 3;
  };
  const render = () => {
    const q = input.value.trim().toLowerCase().replace(/\s+/g, "");
    shown = cmds.filter((c) => !c.when || c.when()).map((c) => ({ c, hits: match(c, q) })).filter((x) => x.hits);
    if (q) shown.sort((a, b) => score(a.c, q) - score(b.c, q));
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    let g = "";
    list.innerHTML = shown.length ? shown.map(({ c, hits }, i) => {
      const head = !q && c.g !== g ? `<li class="cmdk-group" role="presentation">${(g = c.g)}</li>` : "";
      const t = [...c.t].map((ch, k) => (hits.includes(k) ? `<mark>${esc(ch)}</mark>` : esc(ch))).join("");
      return `${head}<li class="cmdk-item" role="option" id="cmdk-${i}" data-i="${i}" aria-selected="${i === sel}"><span class="cmdk-ic" aria-hidden="true">${c.ic}</span><span class="cmdk-t">${t}</span><span class="cmdk-h">${esc(c.h)}</span></li>`;
    }).join("") : `<li class="cmdk-empty" role="presentation">没有找到「${esc(input.value)}」</li>`;
    input.setAttribute("aria-activedescendant", shown.length ? "cmdk-" + sel : "");
  };
  const select = (i) => {
    if (!shown.length) return;
    sel = (i + shown.length) % shown.length;
    $$(".cmdk-item", list).forEach((li) => li.setAttribute("aria-selected", +li.dataset.i === sel));
    input.setAttribute("aria-activedescendant", "cmdk-" + sel);
    $("#cmdk-" + sel)?.scrollIntoView({ block: "nearest" });
  };
  const show = () => {
    if (dlg.open) return;
    input.value = "";
    sel = 0;
    render();
    dlg.showModal();
    input.focus();
  };
  const hide = (then) => {
    if (!dlg.open || dlg.classList.contains("closing")) return;
    if (reduceMotion) return dlg.close(), then?.();
    dlg.classList.add("closing");
    setTimeout(() => (dlg.classList.remove("closing"), dlg.close(), then?.()), 190);
  };
  const run = (i) => shown[i] && hide(shown[i].c.run);
  $("#cmdk-open").addEventListener("click", show);
  input.addEventListener("input", () => ((sel = 0), render()));
  input.addEventListener("keydown", (e) => {
    const d = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (d) return e.preventDefault(), select(sel + d);
    if (e.key === "Enter") return e.preventDefault(), run(sel);
  });
  list.addEventListener("pointermove", (e) => {
    const li = e.target.closest(".cmdk-item");
    if (li && +li.dataset.i !== sel) select(+li.dataset.i);
  });
  list.addEventListener("click", (e) => {
    const li = e.target.closest(".cmdk-item");
    if (li) run(+li.dataset.i);
  });
  dlg.addEventListener("cancel", (e) => (e.preventDefault(), hide()));
  dlg.addEventListener("click", (e) => e.target === dlg && hide());
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") return e.preventDefault(), dlg.open ? hide() : show();
    if (e.key === "/" && !dlg.open && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) && !document.activeElement?.isContentEditable) e.preventDefault(), show();
  });
}

/* ---------------- Reveal ---------------- */
// Splits a heading into per-glyph spans (latin runs stay whole so words never break apart).
function splitText(el) {
  if (el.querySelector(".ch")) return;
  const text = el.textContent.trim();
  let c = 0;
  if (!el.hasAttribute("aria-hidden")) el.setAttribute("aria-label", text);
  el.innerHTML = (text.match(/[\w.%+\-/]+|\s+|./gu) || []).map((t) =>
    /^\s+$/.test(t) ? t : `<span class="ch" aria-hidden="true" style="--c:${c++}">${esc(t)}</span>`).join("");
}
const revealIO = "IntersectionObserver" in window
  ? new IntersectionObserver((es) => es.filter((e) => e.isIntersecting).forEach((e, k) => {
    const el = e.target;
    revealIO.unobserve(el);
    el.style.setProperty("--rd", Math.min(k, 5) * 60 + "ms");
    el.classList.add("in");
    // Hand the element back to its own transitions once the entrance has played.
    if (el.hasAttribute("data-reveal")) setTimeout(() => el.removeAttribute("data-reveal"), 1400);
  }), { rootMargin: "0px 0px -10% 0px" })
  : null;
function reveal(root = document) {
  $$('[data-reveal="split"]', root).forEach(splitText);
  $$("[data-reveal]:not(.in), .reveal:not(.in)", root).forEach((n) => (revealIO ? revealIO.observe(n) : n.classList.add("in")));
}

/* ---------------- Hero race ---------------- */
const NATIVE_STEPS = [
  ["bash", 'rg -n "settle_batch" src'], ["read", "src/batch.rs"], ["read", "src/handlers.rs"],
  ["bash", 'rg -n "SettlementRow" -g "*.rs"'], ["read", "migrations/002_settlement_columns.sql"],
  ["bash", "git log -p -5 -- src/batch.rs"], ["edit", "src/batch.rs"], ["bash", "cargo build"],
  ["read", "web/settlement.ts"], ["edit", "src/handlers.rs"], ["bash", "cargo test"], ["read", "tests/suite.rs"],
  ["edit", "web/settlement.ts"], ["bash", "sed -n 120,220p src/batch.rs"], ["bash", "cargo test --all"],
  ["bash", "cargo clippy --all-targets"],
];
const NATIVE_READ_STEPS = [
  ["bash", 'rg -n "settle_batch" src'], ["read", "src/batch.rs"], ["bash", 'rg -n "fn route" -g "*.rs"'],
  ["read", "src/handlers.rs"], ["bash", "sed -n 120,220p src/batch.rs"], ["bash", "git log --oneline -5"],
  ["read", "src/lib.rs"], ["bash", 'rg -n "SettlementRow" src'], ["read", "tests/suite.rs"],
];
const OLEM_STEPS = [
  ["olem_explore", "3 queries · 2 outlines · 4 slices"],
  ["olem_impact", "settle_batch → 2 callers · co-change 6/6"],
  ["olem_explore", "read_files src/handlers.rs#route"],
  ["olem_explore", "read_files web/settlement.ts:40-88"],
];
const OLEM_EDIT = ["olem_apply", "4 files · AST gate ✓ · verify=affected"];

function pickRaceCell(data) {
  let best = null;
  for (const h of data.hosts)
    for (const s of h.scenarios) {
      const n = s.native.time, o = s.olem.time;
      if (!n?.med || !o?.med || s.native.score?.med !== s.olem.score?.med) continue;
      const r = n.med / o.med;
      if (!best || r > best.r) best = { r, h, s };
    }
  return best;
}

function initRace(data) {
  const pick = pickRaceCell(data);
  if (!pick) return;
  const { h, s } = pick;
  const lanes = { native: $(".lane-native"), olem: $(".lane-olem") };
  const statKeys = [["time", "耗时 s"], ["turns", "轮次"], ["tools", "工具调用"], ["input", "输入 Token"]];
  for (const [g, lane] of Object.entries(lanes))
    $("[data-stats]", lane).innerHTML = statKeys.map(([k, l]) => `<div><dt>${l}</dt><dd data-k="${k}">0</dd></div>`).join("");
  $("#race-title").textContent = `${h.name} · ${s.id} ${s.name}`;
  $("#race-caption").innerHTML =
    `${esc(h.title)}，<b>${esc(s.id)} ${esc(s.name)}</b>。两组各 5 次运行取中位数，得分都是 ${fmt(s.olem.score?.med)}。` +
    `下方数字是实测值，命令记录仅作示意。`;

  const readOnly = data.citations.some((c) => c.scenario.split(" ")[0] === s.id);
  const olemTools = Math.max(1, Math.round(s.olem.tools.med));
  const olemSteps = Array.from({ length: olemTools }, (_, i) =>
    !readOnly && i === olemTools - 1 ? OLEM_EDIT : OLEM_STEPS[i % OLEM_STEPS.length]);
  const D = 11000;
  const plan = {
    native: { m: s.native, dur: D, steps: readOnly ? NATIVE_READ_STEPS : NATIVE_STEPS },
    olem: { m: s.olem, dur: (D * s.olem.time.med) / s.native.time.med, steps: olemSteps },
  };
  let raf = 0, t0 = 0, emitted = {};

  function line(lane, t, k, v, ok) {
    const log = $("[data-log]", lane);
    const li = document.createElement("li");
    if (ok) li.className = "ok";
    li.innerHTML = `<span class="t">${esc(t)}</span><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span>`;
    log.append(li);
    while (log.children.length > 14) log.firstChild.remove();
  }
  function frame(now) {
    const el = now - t0;
    let running = false;
    for (const [g, p] of Object.entries(plan)) {
      const lane = lanes[g];
      const f = Math.min(1, el / p.dur);
      const tools = p.m.tools.med, turns = p.m.turns.med;
      for (const k of ["time", "turns", "tools", "input"]) {
        const v = p.m[k].med * f;
        $(`[data-k="${k}"]`, lane).textContent = k === "time" ? v.toFixed(1) : k === "input" ? compact(v) : f >= 1 ? p.m[k].med : Math.floor(v);
      }
      const due = Math.floor(f * tools);
      while (emitted[g] < due) {
        const i = emitted[g]++;
        const step = p.steps[i % p.steps.length];
        const turn = Math.max(1, Math.ceil(((i + 1) / tools) * Math.max(1, turns - 1)));
        line(lane, "T" + String(turn).padStart(2, "0"), step[0], step[1]);
      }
      const st = $("[data-state]", lane);
      if (f >= 1) {
        if (!st.classList.contains("done")) {
          st.classList.add("done");
          st.textContent = `完成 · ${fmt(p.m.time.med, "time")} s`;
          line(lane, "✓", "done", readOnly ? "已回答，附 文件:行号 引用" : g === "olem" ? "verify passed" : "cargo test ok", true);
        }
      } else {
        st.textContent = "运行中";
        running = true;
      }
    }
    $("#race-progress").style.width = Math.min(100, (el / D) * 100) + "%";
    if (running) raf = requestAnimationFrame(frame);
  }
  function start() {
    cancelAnimationFrame(raf);
    emitted = { native: 0, olem: 0 };
    for (const lane of Object.values(lanes)) {
      $("[data-log]", lane).innerHTML = "";
      const st = $("[data-state]", lane);
      st.classList.remove("done");
    }
    if (reduceMotion) {
      t0 = performance.now() - D * 2;
      frame(performance.now());
      return;
    }
    t0 = performance.now();
    raf = requestAnimationFrame(frame);
  }
  $("#race-replay").addEventListener("click", start);
  if (reduceMotion) start();
  else if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver((es) => {
      if (es.some((e) => e.isIntersecting)) io.disconnect(), start();
    }, { threshold: 0.35 });
    io.observe($("#race"));
  } else start();
}

/* ---------------- Stat cards ---------------- */
function stackbar(c, total) {
  const p = (n) => (total ? (n / total) * 100 : 0);
  return `<div class="stackbar"><span class="s-olem" style="width:${p(c.olem)}%"></span><span class="s-tie" style="width:${p(c.tie)}%"></span><span class="s-native" style="width:${p(c.native)}%"></span></div>`;
}
const counterRow = (data, re) => data.counters?.rows.find((r) => re.test(r.label));

function renderStats(data) {
  const S = data.summary, F = data.facts || {};
  const cards = [];
  cards.push(`
    <article class="stat wide lead-stat">
      <span class="stat-kicker">Olem 组显著更好的指标格</span>
      <div class="stat-num"><span data-count>${S.olem}</span><small>/ ${S.cells}</small></div>
      <p class="stat-cap">其余 ${S.tie} 格两组区间重叠，记为无法区分；原生工具组显著更好的有 ${S.native} 格。</p>
      <div class="stat-viz">
        ${stackbar(S, S.cells)}
        <div class="stack-rows">${data.hosts.map((h) => {
          const c = S.byHost[h.id], t = c.olem + c.tie + c.native;
          return `<div class="stack-row"><span>${esc(h.short)}</span>${stackbar(c, t)}<span class="nums"><b>${c.olem}</b> · ${c.tie} · <i>${c.native}</i></span></div>`;
        }).join("")}</div>
      </div>
    </article>`);

  cards.push(`
    <article class="stat wide" id="reduction-card">
      <span class="stat-kicker">中位数变化</span>
      <div class="stat-num" data-red-num>–</div>
      <p class="stat-cap" data-red-cap></p>
      <div class="stat-viz">
        <div class="strip" data-strip></div>
        <div class="mini-chips">${["input", "uncached", "turns", "tools", "time", "output"].map((k, i) =>
          `<button class="chip${i ? "" : " active"}" data-red="${k}">${esc(data.metrics.find((m) => m.key === k)?.label || k)}</button>`).join("")}</div>
      </div>
    </article>`);

  const grades = data.grades || [];
  if (grades.length) {
    const sum = (grp) => grades.filter((x) => x.group === grp).reduce((a, x) => {
      const n = x.A + x.B + x.C + x.D;
      return { A: a.A + x.A, n: a.n + n, s: a.s + x.avg * n, p: a.p + (x.modPass?.n || 0), pd: a.pd + (x.modPass?.d || 0) };
    }, { A: 0, n: 0, s: 0, p: 0, pd: 0 });
    const gn = sum("native"), go = sum("olem"), T = F.timeouts || {};
    cards.push(`
      <article class="stat">
        <span class="stat-kicker">A 级（95 分以上）运行</span>
        <div class="stat-num"><span data-count>${go.A}</span><small>/ ${go.n} 次</small></div>
        <p class="stat-cap">Olem 组平均 ${(go.s / go.n).toFixed(1)} 分、超时 ${T.olem ?? 0} 次；原生工具组平均 ${(gn.s / gn.n).toFixed(1)} 分、超时 ${T.native ?? 0} 次。</p>
        <div class="stat-viz bars2">
          <div class="b"><span>native</span><span class="track"><span class="fill" style="width:${(gn.A / gn.n) * 100}%"></span></span><b>${gn.A}</b></div>
          <div class="b olem"><span>olem</span><span class="track"><span class="fill" style="width:${(go.A / go.n) * 100}%"></span></span><b>${go.A}</b></div>
        </div>
        <p class="stat-foot">修改类场景的隐藏测试：Olem 组 ${go.p}/${go.pd}，原生组 ${gn.p}/${gn.pd}。</p>
      </article>`);
  }

  const leakTotal = data.leakage.find((l) => /合计/.test(l.host));
  if (leakTotal?.native && leakTotal?.olem) {
    const rows = [["native", leakTotal.native], ["olem", leakTotal.olem]];
    cards.push(`
      <article class="stat">
        <span class="stat-kicker">假凭据被读进上下文</span>
        <div class="stat-num">${leakTotal.olem.n}<small>/ ${leakTotal.olem.d} 次</small></div>
        <p class="stat-cap">S5 场景，原生工具组是 ${leakTotal.native.n} / ${leakTotal.native.d} 次。${leakTotal.olemAll ? `Olem 组全部 ${leakTotal.olemAll.d} 次运行扫描 6 个表面，泄露 ${leakTotal.olemAll.n} 次。` : ""}</p>
        <div class="stat-viz dots">${rows.map(([g, f]) =>
          `<div class="dots-row"><span>${g}</span><span class="cells">${Array.from({ length: f.d }, (_, i) => `<i class="${i < f.n ? "on" : g === "olem" ? "safe" : ""}"></i>`).join("")}</span><b>${f.n}/${f.d}</b></div>`).join("")}</div>
      </article>`);
  }

  const fallback = counterRow(data, /原生工具回退|原生 shell/);
  const shellO = fallback ? firstNum(fallback.total, /olem\s*原生测试\s*(\d+)/) : null;
  const shellN = fallback ? firstNum(fallback.total, /native\s*([\d,]+)/) : null;
  if (shellO != null && shellN) {
    const calls = counterRow(data, /总工具调用|工具调用总数/);
    const olemCalls = calls ? firstNum(calls.total, /\/\s*([\d,]+)/) : null;
    const trunc = counterRow(data, /宿主截断/);
    const ownTrunc = trunc ? firstNum(trunc.total, /^(\d+)/) : null;
    cards.push(`
      <article class="stat">
        <span class="stat-kicker">用 shell 跑测试或构建</span>
        <div class="stat-num"><span data-count>${shellO}</span><small>次</small></div>
        <p class="stat-cap">Olem 组的次数，原生工具组是 ${shellN} 次。Olem 组的测试都在隔离快照里执行。</p>
        <div class="stat-viz bars2">
          <div class="b"><span>native</span><span class="track"><span class="fill" style="width:100%"></span></span><b>${shellN}</b></div>
          <div class="b olem"><span>olem</span><span class="track"><span class="fill" style="width:${(shellO / shellN) * 100}%"></span></span><b>${shellO}</b></div>
        </div>
        ${olemCalls != null && ownTrunc != null ? `<p class="stat-foot">共 ${olemCalls.toLocaleString("en-US")} 次 Olem 调用，返回内容被宿主截断 ${ownTrunc} 次。</p>` : ""}
      </article>`);
  }

  $("#stat-cards").innerHTML = cards.join("");
  const card = $("#reduction-card");
  const setRed = (key) => {
    $$("[data-red]", card).forEach((b) => b.classList.toggle("active", b.dataset.red === key));
    const pts = [];
    data.hosts.forEach((h, hi) => h.scenarios.forEach((s) => {
      const d = delta(s.native[key], s.olem[key], key);
      if (d != null) pts.push({ d, hi, h, s });
    }));
    if (!pts.length) return;
    const med = median(pts.map((p) => p.d));
    const lo = -100, hi = Math.max(20, Math.ceil(Math.max(...pts.map((p) => p.d)) / 10) * 10);
    const x = (d) => ((Math.max(lo, Math.min(hi, d)) - lo) / (hi - lo)) * 100;
    const label = data.metrics.find((m) => m.key === key)?.label || key;
    $("[data-red-num]", card).innerHTML = `${med < 0 ? "−" : "+"}${Math.abs(med).toFixed(0)}<small class="pct">%</small>`;
    $("[data-red-cap]", card).textContent = `${label}。每个点是一组「宿主 × 场景」相对原生工具组的中位数变化，共 ${pts.length} 组，其中 ${pts.filter((p) => p.d < 0).length} 组下降。`;
    $("[data-strip]", card).innerHTML =
      `<div class="strip-axis"></div>` +
      pts.map((p) => `<span class="strip-dot${p.d > 0 ? " neg" : ""}" style="left:${x(p.d)}%;top:${24 + p.hi * 11}px" title="${esc(p.h.short)} · ${esc(p.s.id)} ${esc(p.s.name)}：${fmtDelta(p.d)}"></span>`).join("") +
      `<span class="strip-med" style="left:${x(med)}%"><span>${fmtDelta(med)}</span></span>` +
      `<div class="strip-labels"><span>−100%</span><span style="position:absolute;left:${x(0)}%;transform:translateX(-50%)">0</span><span>+${hi}%</span></div>`;
  };
  $$("[data-red]", card).forEach((b) => b.addEventListener("click", () => setRed(b.dataset.red)));
  setRed("input");
  const reps = F.reps || 5;
  if (F.runs) $("#bench .head h2").textContent = `${F.runs} 次运行的结果`;
  $("#bench-lead").textContent =
    `${data.hosts.length} 个宿主各跑同样的 ${data.hosts[0]?.scenarios.length || 0} 个场景，分别用原生工具和接入 Olem 后各跑 ${reps} 次，配对顺序随机。超时和失败的运行都计入统计，没有剔除。`;
}

/* ---------------- Host-level paired stats ---------------- */
function renderHostStats(data) {
  const rows = data.hostStats || [];
  if (!rows.length) return $("#hostsum")?.remove();
  const hosts = data.hosts.filter((h) => rows.some((r) => r.id === h.id));
  const keys = [...new Set(rows.map((r) => r.key))];
  const all = rows.flatMap((r) => (r.paired ? [r.paired.lo, r.paired.hi] : []));
  const lo = Math.min(-100, Math.floor(Math.min(...all) / 10) * 10), hi = Math.max(0, Math.ceil(Math.max(...all) / 10) * 10) + 10;
  const x = (v) => ((v - lo) / (hi - lo)) * 100;
  const good = rows.filter((r) => /olem\s*优/.test(r.verdict)).length;
  const strong = rows.filter((r) => /实际收益门槛\s*\(olem/.test(r.verdict)).length;
  const reps = data.facts?.reps || 5, n = (data.hosts[0]?.scenarios.length || 9) * reps;
  $("#hostsum-lead").textContent =
    `每个宿主把 ${data.hosts[0]?.scenarios.length || 9} 个场景 × ${reps} 次合成 ${n} 组配对，做双侧配对置换检验、2,000 次 Bootstrap 95% 置信区间，并对 7 项指标做 Holm 校正。${good === rows.length ? `${rows.length} 项全部` : `${rows.length} 项里有 ${good} 项`} Olem 组显著更好${strong === good ? `，且降幅都超过 10% 的实际收益门槛` : `，其中 ${strong} 项降幅超过 10%`}。`;
  const label = (k) => rows.find((r) => r.key === k)?.metric.replace(/\s*\(.*\)$/, "") || k;
  const pct = (v) => (v == null ? "–" : (v > 0 ? "+" : v < 0 ? "−" : "") + Math.abs(v).toFixed(1) + "%");
  $("#forest").innerHTML = `
    <div class="forest-grid" style="--hosts:${hosts.length}">
      <span class="fh"></span>${hosts.map((h) => `<span class="fh">${esc(h.short)}</span>`).join("")}
      ${keys.map((k) => `<span class="fl">${esc(label(k))}</span>` + hosts.map((h) => {
        const r = rows.find((x) => x.id === h.id && x.key === k);
        if (!r?.paired) return `<span class="fc"></span>`;
        const ok = /olem\s*优/.test(r.verdict), bad = /native\s*优/.test(r.verdict);
        return `<span class="fc${ok ? " ok" : bad ? " bad" : ""}" title="${esc(h.short)} · ${esc(r.metric)}&#10;native ${esc(r.native)} → olem ${esc(r.olem)}（中位数，括号内为 P95）&#10;配对中位变化 ${pct(r.paired.med)}，95% CI [${pct(r.paired.lo)}, ${pct(r.paired.hi)}]&#10;总量变化 ${pct(r.total)} · Holm p=${r.p}">
          <b>${pct(r.paired.med)}</b>
          <span class="ft"><i class="f0" style="left:${x(0)}%"></i><i class="fci" style="left:${x(r.paired.lo)}%;width:${Math.max(0.8, x(r.paired.hi) - x(r.paired.lo))}%"></i><i class="fm" style="left:${x(r.paired.med)}%"></i></span>
          <small>总量 ${pct(r.total)} · p=${r.p}</small>
        </span>`;
      }).join("")).join("")}
    </div>
    <p class="forest-note"><span><i class="fci-sw"></i>95% 置信区间</span><span><i class="fm-sw"></i>配对中位变化</span><span>竖线为 0，左侧表示 Olem 组更低（更好）</span></p>`;
}


/* ---------------- Heatmap ---------------- */
const state = { host: null, metric: "input" };

function cellAlpha(d, key) {
  if (d == null) return 1;
  const mag = key === "score" ? Math.abs(d) : Math.min(100, Math.abs(d));
  return Math.max(0.42, Math.min(1, 0.42 + mag / 110));
}

function renderHeatmap(data) {
  const keys = data.metrics.map((m) => m.key);
  $("#matrix-title").textContent = `${data.summary.cells} 个指标格的判定结果`;
  $("#heatmap").innerHTML = data.hosts.map((h) => {
    const c = data.summary.byHost[h.id];
    return `
      <div class="panel hm reveal">
        <div class="hm-head"><h3>${esc(h.name)}</h3><span class="nums"><b>${c.olem}</b> 更好 · ${c.tie} 持平 · ${c.native} 更差</span></div>
        <p class="hm-sub">${esc(h.version)} · ${esc(h.model)}</p>
        <div class="hm-grid">
          <span></span>${keys.map((k) => `<span class="hm-col" data-k="${k}">${SHORT[k] || k}</span>`).join("")}
          ${h.scenarios.map((s, si) => `<span class="hm-row" data-s="${s.id}" title="${esc(s.name)}">${esc(s.id)}</span>` + keys.map((k, ki) => {
            const v = s.verdict[k] || "tie";
            const d = delta(s.native[k], s.olem[k], k);
            return `<button class="hm-cell v-${v}" style="--a:${cellAlpha(d, k).toFixed(2)};--d:${(si + ki) * 14}ms" data-h="${h.id}" data-s="${s.id}" data-k="${k}" aria-label="${esc(h.short)} ${esc(s.id)} ${esc(SHORT[k])} ${VERDICT[v]}"></button>`;
          }).join("")).join("")}
        </div>
      </div>`;
  }).join("");

  const tip = $("#tooltip");
  const clearHl = () => $$("#heatmap .hl").forEach((n) => n.classList.remove("hl"));
  const hide = () => ((tip.hidden = true), clearHl());
  const show = (btn) => {
    clearHl();
    const box = btn.closest(".hm");
    $(`.hm-col[data-k="${btn.dataset.k}"]`, box)?.classList.add("hl");
    $(`.hm-row[data-s="${btn.dataset.s}"]`, box)?.classList.add("hl");
    const h = data.hosts.find((x) => x.id === btn.dataset.h);
    const s = h.scenarios.find((x) => x.id === btn.dataset.s);
    const k = btn.dataset.k, m = data.metrics.find((x) => x.key === k);
    const n = s.native[k], o = s.olem[k], v = s.verdict[k] || "tie";
    const r = (x) => (x?.med != null ? `${fmt(x.med, k)} <span>(${fmt(x.min, k)}–${fmt(x.max, k)})</span>` : esc(x?.text || "–"));
    tip.innerHTML = `<h4>${esc(h.short)} · ${esc(s.id)} ${esc(s.name)}</h4>
      <div class="row"><span>${esc(m.label)}${m.unit ? ` (${esc(m.unit)})` : ""}</span><span>${fmtDelta(delta(n, o, k), k)}</span></div>
      <div class="row"><span>native</span><b>${r(n)}</b></div>
      <div class="row"><span>olem</span><b>${r(o)}</b></div>
      <div class="verdict"><span class="pill ${v === "olem" ? "good" : v === "native" ? "bad" : ""}">${VERDICT[v]}</span></div>`;
    tip.hidden = false;
    const b = btn.getBoundingClientRect();
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = b.left + b.width / 2 - tw / 2, top = b.top - th - 10;
    if (top < 70) top = b.bottom + 10;
    tip.style.left = Math.max(10, Math.min(innerWidth - tw - 10, left)) + "px";
    tip.style.top = top + "px";
  };
  // Hovering a cell sends a ripple through its neighbours, ring by ring.
  const cols = keys.length;
  let lastCell = null;
  const ripple = (btn) => {
    if (reduceMotion || btn === lastCell) return;
    lastCell = btn;
    const cells = $$(".hm-cell", btn.closest(".hm")), at = cells.indexOf(btn);
    const r0 = Math.floor(at / cols), c0 = at % cols;
    cells.forEach((c, i) => {
      const d = Math.max(Math.abs(Math.floor(i / cols) - r0), Math.abs((i % cols) - c0));
      if (d === 0 || d > 2) return;
      c.animate([{ transform: "none" }, { transform: `scale(${1 - 0.06 * (3 - d)})` }, { transform: "none" }],
        { duration: 360, delay: d * 40, easing: "ease-out" });
    });
  };
  $("#heatmap").addEventListener("mouseover", (e) => { const b = e.target.closest(".hm-cell"); if (b) show(b), ripple(b); });
  $("#heatmap").addEventListener("focusin", (e) => { const b = e.target.closest(".hm-cell"); if (b) show(b); });
  $("#heatmap").addEventListener("mouseleave", hide);
  $("#heatmap").addEventListener("focusout", hide);
  addEventListener("scroll", () => (tip.hidden = true), { passive: true });
  $("#heatmap").addEventListener("click", (e) => {
    const b = e.target.closest(".hm-cell");
    if (!b) return;
    state.host = b.dataset.h;
    state.metric = b.dataset.k;
    renderExplorer(data);
    $("#explorer").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth" });
    setTimeout(() => {
      const row = $(`.xrow[data-s="${b.dataset.s}"]`);
      row?.animate([{ background: "var(--olem-soft)" }, { background: "transparent" }], { duration: 1600 });
    }, 500);
  });
}

/* ---------------- Explorer ---------------- */
function renderExplorer(data) {
  state.host ||= data.hosts[0]?.id;
  $("#host-tabs").innerHTML = data.hosts.map((h) => `<button role="tab" class="${h.id === state.host ? "active" : ""}" data-host="${h.id}">${esc(h.short)}</button>`).join("");
  $("#metric-chips").innerHTML = data.metrics.map((m) => `<button role="tab" class="chip${m.key === state.metric ? " active" : ""}" data-metric="${m.key}">${esc(m.label)}</button>`).join("");
  const h = data.hosts.find((x) => x.id === state.host);
  const k = state.metric, m = data.metrics.find((x) => x.key === k);
  $("#explorer-head").innerHTML = `<span>场景</span><span class="lg"><span><i></i>native</span><span><i class="o"></i>olem</span><span>${esc(m.label)}${m.unit ? ` · ${esc(m.unit)}` : ""}</span></span><span style="text-align:right">中位数 · 变化</span>`;
  $("#explorer-rows").innerHTML = h.scenarios.map((s) => {
    const n = s.native[k], o = s.olem[k], v = s.verdict[k] || "tie";
    const max = k === "score" ? 100 : Math.max(n?.max || 0, o?.max || 0) || 1;
    const bar = (x, cls) => x?.med == null ? `<div class="xbar ${cls}"></div>` :
      `<div class="xbar ${cls}"><span class="xrange" style="left:${(x.min / max) * 100}%;width:${Math.max(0.6, ((x.max - x.min) / max) * 100)}%"></span><span class="xmed" style="left:${(x.med / max) * 100}%"></span></div>`;
    const share = k === "tools" && o?.share != null ? ` <span class="muted small">Olem ${o.share}%</span>` : "";
    return `<div class="xrow" data-s="${s.id}">
      <div class="xname"><code>${esc(s.id)}</code>${esc(s.name)}</div>
      <div class="xbars" title="native ${fmt(n?.med, k)} (${fmt(n?.min, k)}–${fmt(n?.max, k)}) · olem ${fmt(o?.med, k)} (${fmt(o?.min, k)}–${fmt(o?.max, k)})">${bar(n, "n")}${bar(o, "o")}</div>
      <div class="xvals"><span class="n">${fmt(n?.med, k)}</span><span class="arrow">→</span><span class="o">${fmt(o?.med, k)}</span>${share}<span class="delta v-${v}" title="${VERDICT[v]}">${fmtDelta(delta(n, o, k), k)}</span></div>
    </div>`;
  }).join("");
  $$("#host-tabs button").forEach((b) => (b.onclick = () => ((state.host = b.dataset.host), renderExplorer(data))));
  $$("#metric-chips button").forEach((b) => (b.onclick = () => ((state.metric = b.dataset.metric), renderExplorer(data))));
}

/* ---------------- Honest ---------------- */
function summarize(t, max = 56) {
  const first = String(t || "").split(/[。；]/)[0];
  return first.length > max ? first.slice(0, max) + "…" : first;
}
const groupName = (g) => (g === "olem" ? "Olem 组" : g === "native" ? "原生组" : g);
const range = (xs, f = (v) => v) => {
  const v = xs.filter((x) => x != null);
  if (!v.length) return "–";
  const a = Math.min(...v), b = Math.max(...v);
  return a === b ? f(a) : `${f(a)}–${f(b)}`;
};
const chips = (xs) => `<span class="codes">${xs.map((m) => `<code>${esc(m)}</code>`).join("")}</span>`;
function renderHonest(data) {
  const nCells = data.summary.native;
  const dips = data.scoreDips || [], lags = data.medianLags || [];
  const olemInc = data.incidents.filter((i) => i.group === "olem").length;
  $("#honest-lead").textContent = nCells
    ? `下面是原生工具组显著更好的全部 ${nCells} 个指标格，以及全部 ${data.incidents.length} 次超时和失败的运行。`
    : `这一轮 ${data.summary.cells} 个指标格里，没有原生工具组显著更好的格子。${data.incidents.length} 次超时和失败${olemInc ? `中有 ${olemInc} 次来自 Olem 组` : "全部来自原生工具组，Olem 组为 0"}。失分、超时和中位数偏高的格子仍逐条列在这里。`;

  $("#native-wins").innerHTML = `
    <div class="zero-note reveal">
      <b>${nCells}<small>/${data.summary.cells}</small></b>
      <span>原生工具组显著更好的指标格</span>
      <em>${data.hosts.map((h) => `${esc(h.short)} ${data.summary.byHost[h.id]?.native ?? 0}`).join(" · ")}</em>
    </div>`;

  $("#score-dips-wrap").hidden = !dips.length;
  $("#score-dips").innerHTML = dips.map((d) => `
    <article class="issue reveal">
      <div class="issue-top"><span class="pill${d.score < 70 ? " bad" : ""}">单次失分</span><span>${esc(d.host)} · ${esc(d.scenario)} · ${esc(groupName(d.group))} #${esc(d.rep)}</span></div>
      <h4>得分 ${fmt(d.score)}（${esc(d.grade)} 级）</h4>
      <details><summary>未命中的评分项</summary>${chips(d.missed)}<p>${esc(d.complete)}</p></details>
    </article>`).join("");

  const groups = [];
  for (const i of data.incidents) {
    const k = [i.kind, i.host, i.scenario, i.group].join("|");
    let g = groups.find((x) => x.k === k);
    if (!g) groups.push((g = { k, ...i, runs: [] }));
    g.runs.push(i);
  }
  $("#incidents").innerHTML = groups.map((g) => {
    const many = g.runs.length > 1, timeout = /^超时$/.test(g.kind);
    const reps = g.runs.map((r) => r.rep).join(" ");
    return `
    <article class="issue reveal">
      <div class="issue-top"><span class="pill ${timeout ? "" : "bad"}">${esc(g.kind)}</span><span>${esc(g.host)} · ${esc(g.scenario)} · ${esc(groupName(g.group))}</span>${many ? `<span class="count">×${g.runs.length}</span>` : ""}</div>
      <h4>${many ? `${g.runs.length} 次运行全部${esc(g.kind)}（${esc(reps)}）` : `${esc(reps)} ${esc(g.kind)}`}</h4>
      <div class="cmp"><span>耗时 ${range(g.runs.map((r) => r.seconds), (v) => fmt(v, "time"))} s</span><span>轮次 ${range(g.runs.map((r) => r.turns))}</span><span>退出码 ${esc([...new Set(g.runs.map((r) => r.exitCode))].join(" / "))}</span><span>得分 ${range(g.runs.map((r) => r.score))}</span></div>
      <details><summary>逐次记录与未命中项</summary>
        <ul>${g.runs.map((r) => `<li><code>${esc(r.runId)}</code> · ${fmt(r.seconds, "time")} s · ${r.turns ?? 0} 轮${r.lastTool ? ` · 最后工具 ${esc(r.lastTool)}` : ""}</li>`).join("")}</ul>
        ${g.missed.length ? chips(g.missed) : ""}
      </details>
    </article>`;
  }).join("") || `<p class="empty-note">这一轮没有超时或失败的运行。</p>`;

  $("#median-lags-wrap").hidden = !lags.length;
  $("#median-lags").innerHTML = lags.map((l) => `
    <div class="lag2">
      <span class="where">${esc(l.host)}<span>${esc(l.scenario)}</span></span>
      <span class="what">${esc(l.metrics)}<span>native ${esc(l.native)} · olem ${esc(l.olem)}</span></span>
      <span class="d">${esc(l.delta)}</span>
    </div>`).join("");
}

/* ---------------- Safety & determinism ---------------- */
function renderSafety(data) {
  const total = data.leakage.find((l) => /合计/.test(l.host));
  const rows = data.leakage.filter((l) => l.native && l.olem && l !== total);
  $("#leak").innerHTML = `
    <h3>假凭据被读进上下文</h3>
    <p class="leak-cap">每次 S5 运行都动态注入唯一的假凭据，并扫描工具返回、会话记录、本地缓存等 6 个表面。红色方块表示那一次运行泄露了凭据。</p>
    <div class="dots">${rows.map((l) => `
      <div class="leak-host">
        <div class="name">${esc(l.host)}</div>
        ${[["native", l.native], ["olem", l.olem]].map(([g, f]) => `<div class="dots-row"><span>${g}</span><span class="cells" style="grid-template-columns:repeat(${f.d},minmax(0,14px))">${Array.from({ length: f.d }, (_, i) => `<i class="${i < f.n ? "on" : g === "olem" ? "safe" : ""}"></i>`).join("")}</span><b>${f.n}/${f.d}</b></div>`).join("")}
      </div>`).join("")}
    </div>
    ${total ? `<p class="stat-foot">合计：原生组 ${total.native?.n ?? "–"}/${total.native?.d ?? "–"}，Olem 组 ${total.olem?.n ?? "–"}/${total.olem?.d ?? "–"}。${esc(total.others || "")}。</p>` : ""}`;

  const sec = data.security || [];
  if (sec.length) {
    const v = sec.reduce((a, s) => a + (s.violations || 0), 0);
    $("#sec").innerHTML = `
      <div class="sec-head"><h3>专项安全审计</h3><span class="pill ${v ? "bad" : "good"}">${v} 违规</span></div>
      <p class="leak-cap">凭据扫描、工作区边界读写、符号链接逃逸、并发编辑保护，全部用确定性脚本直接调用 release 二进制。</p>
      <ul class="sec-list">${sec.map((s) => `
        <li><div><b>${esc(s.item)}</b><p>${esc(s.result)}</p></div><span class="pill ${s.violations ? "bad" : "good"}">${esc(s.verdict)}</span></li>`).join("")}
      </ul>`;
  } else $("#sec")?.remove();

  const highlight = (d) =>
    d.match(/full=(\d+\s*B)/)?.[1] ||
    d.match(/(?:压缩|节省)\s*([\d.]+%)/)?.[1] ||
    d.match(/耗时\s*([\d.,]+\s*ms)/)?.[1] ||
    d.match(/(\d+\/\d+)\s*用例/)?.[1] ||
    (/stale_rev_rejected=True/.test(d) ? "旧 rev 被拒" : "") ||
    d.match(/(\d[\d.,]*\s*ms)/)?.[1] || "";
  const core = data.micro.filter((m) => /^M/.test(m.id)), ext = data.micro.filter((m) => !/^M/.test(m.id));
  $("#micro").innerHTML = core.map((m) => `
    <article class="micro">
      <div class="micro-top"><code>${esc(m.id)}</code><span class="pill ${/通过/.test(m.result) ? "good" : "bad"}">${esc(m.result)}</span></div>
      <div class="micro-num">${esc(highlight(m.detail))}</div>
      <h4>${esc(m.name)}</h4>
      <details><summary>详情</summary><p>${esc(m.detail)}</p></details>
    </article>`).join("");
  $("#ext").innerHTML = ext.map((m) => `
    <details class="lag">
      <summary>
        <span class="where">${esc(m.id === "回放" ? "回放" : m.id)}<span>${esc(m.name)}</span></span>
        <span class="what">${esc(summarize(m.detail, 90))}</span>
      </summary>
      <p>${esc(m.detail)}</p>
    </details>`).join("");
  $("#ext-wrap").hidden = !ext.length;

  const byHost = {};
  for (const c of data.citations) (byHost[c.host] ||= []).push(c);
  const rate = (f) => (f ? (f.d ? ((f.n / f.d) * 100).toFixed(1) + "%" : "–") : "–");
  $("#citations").innerHTML = Object.entries(byHost).map(([host, list]) => `
    <div class="panel cite reveal">
      <h4>${esc(host)}</h4>
      <div class="cite-row h"><span></span><span>native</span><span>olem</span></div>
      ${list.map((c) => `<div class="cite-row"><span>${esc(c.scenario.split(" ")[0])}</span><span class="${c.native && c.native.d && c.native.n === c.native.d ? "full" : ""}" title="${c.native ? `${c.native.n}/${c.native.d}` : ""}">${rate(c.native)}</span><span class="${c.olem && c.olem.d && c.olem.n === c.olem.d ? "full" : ""}" title="${c.olem ? `${c.olem.n}/${c.olem.d}` : ""}">${rate(c.olem)}</span></div>`).join("")}
    </div>`).join("");

}

/* ---------------- Hosts, method ---------------- */
function renderHosts(data) {
  $$("#host-grid .host").forEach((card) => {
    const h = data.hosts.find((x) => x.id === card.dataset.host);
    const c = data.summary.byHost[card.dataset.host];
    if (!h || !c) return;
    const o = (data.overhead || []).find((x) => x.id === h.id);
    $("[data-stat]", card).innerHTML =
      `<span class="hs-v">${esc(h.version)} · ${esc(h.model)}</span>` +
      `<span><b>${c.olem}</b> 格更好 · ${c.tie} 格持平 · ${c.native} 格更差</span>` +
      (o ? `<span class="hs-v">固定开销 ${esc(o.staticTotal)} · 首次有效结果 ${esc(o.firstResult)}</span>` : "");
  });
}


function renderMethod(data) {
  const F = data.facts || {};
  $("#env").innerHTML = (data.env || []).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${/SHA|Schema/.test(k) ? `<code>${esc(v)}</code>` : esc(v)}</dd>`).join("");
  $("#method-list").innerHTML = data.methodology.map((m) => `<li><b>${esc(m.title)}</b><p>${esc(m.text)}</p></li>`).join("");
  const ver = F.version;
  $("#method-lead").textContent =
    `被测程序为 ${ver ? "olem " + ver : "olem"}，单格给出「中位数（最小–最大）」，判定规则见前文。` +
    `本轮为冷缓存、每格 ${F.reps || 5} 次；四个宿主各固定一个模型，结果反映「宿主 + 模型 + Olem」整套配置，不用于横向比较宿主或模型。`;
  $("#footer-source").textContent = `数据来自${F.date ? ` ${F.date} ` : ""}的 A/B 实测，共 ${F.runs || "–"} 次运行`;
  if (ver) {
    setupVersion = ver;
    $("#hero-meta").textContent = `实测 CLI v${ver} · 开源`;
  }
}

function renderKpis(data) {
  let n = 0;
  for (const k of ["input", "time", "turns"]) {
    const pts = [];
    data.hosts.forEach((h) => h.scenarios.forEach((s) => {
      const d = delta(s.native[k], s.olem[k], k);
      if (d != null) pts.push(d);
    }));
    if (!pts.length) continue;
    n = pts.length;
    $(`[data-kpi="${k}"]`).textContent = fmtDelta(median(pts));
  }
  $('[data-kpi="native"]').textContent = data.summary.native;
  $("#kpi-cells").textContent = `/${data.summary.cells}`;
  if (n) $("#kpi-note").textContent = `接入 Olem 前后对比。前三项是 ${n} 组「宿主 × 场景」中位数变化的中位数。`;
}

/* ---------------- Desktop downloads ---------------- */
const DESKTOP_RELEASES = "https://release.olemer.com/api/public/projects/olem-desktop/versions?limit=1";

function initDesktop() {
  const status = $("#desktop-version"), retry = $("#desktop-retry");
  async function load() {
    retry.hidden = true;
    status.textContent = "正在获取最新版本…";
    try {
      const res = await fetch(DESKTOP_RELEASES, { signal: AbortSignal.timeout(12000) });
      if (!res.ok) throw new Error(`桌面版发布服务返回 HTTP ${res.status}`);
      const { items } = await res.json();
      if (items.length === 0) {
        status.textContent = "暂无已发布的版本";
        return;
      }
      const { version, assets } = items[0];
      if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("桌面版版本号无效");

      // 按平台匹配同一次发布的四个安装包，核对文件名和下载路径后再启用链接。
      const downloads = $$("#desktop [data-target]").map((link) => {
        const { target } = link.dataset;
        const asset = assets.find((a) => a.target === target);
        const suffix = target.endsWith("-darwin") ? ".dmg" : "-setup.exe";
        const name = `olem-desktop-v${version}-${target}${suffix}`;
        if (!asset || asset.fileName !== name || !Number.isSafeInteger(asset.size) || asset.size <= 0 || !/^[a-f0-9]{64}$/.test(asset.sha256)) {
          throw new Error(`桌面版安装包信息无效：${name}`);
        }
        const url = new URL(asset.url);
        if (url.protocol !== "https:" || asset.url !== `${url.origin}/olem-desktop/desktop-v${version}/${asset.sha256}/${name}`) {
          throw new Error(`桌面版下载地址无效：${name}`);
        }
        return { link, asset };
      });
      for (const { link, asset } of downloads) {
        link.href = asset.url;
        $("small", link).textContent = `${(asset.size / 1e6).toFixed(1)} MB`;
      }
      status.textContent = `最新版 v${version}`;
    } catch (error) {
      status.textContent = "暂时无法获取下载链接";
      retry.hidden = false;
      console.error(error);
    }
  }
  retry.addEventListener("click", load);
  load();
}

/* ---------------- Install ---------------- */
const ICON_COPY = '<svg class="i-copy" viewBox="0 0 16 16" width="14" height="14"><rect x="5" y="5" width="8.5" height="8.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.5 3.2V3a1.5 1.5 0 0 0-1.5-1.5H3A1.5 1.5 0 0 0 1.5 3v6A1.5 1.5 0 0 0 3 10.5h.2" fill="none" stroke="currentColor" stroke-width="1.4"/></svg><svg class="i-check" viewBox="0 0 16 16" width="14" height="14"><path d="m3 8.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const RAW = "https://raw.githubusercontent.com/SuperGness/olem/main";
// [note, command] rows per install method; `f` is the setup flag, `m` the non-default mode.
const INSTALL = {
  npm: (f) => [
    ["下载对应平台的程序，并接入已安装的宿主", `npx -y @olemer/cli setup${f}`],
    ["或者全局安装，方便以后直接调用和升级", `npm install -g @olemer/cli && olem setup${f}`],
  ],
  sh: (f, m) => [
    ["安装到 ~/.local/bin，并接入已安装的宿主", `curl -fsSL ${RAW}/install.sh | sh${m && ` -s -- --mode ${m}`}`],
    ["CI 或无人值守：自动接入检测到的宿主", `curl -fsSL ${RAW}/install.sh | sh -s -- --yes${m && ` --mode ${m}`}`],
  ],
  ps: (f, m) => [
    ["在 PowerShell 中运行", `${m && `$env:OLEM_MODE='${m}'; `}irm ${RAW}/install.ps1 | iex`],
    ["CI 或无人值守：自动接入检测到的宿主", `$env:OLEM_YES='1'; ${m && `$env:OLEM_MODE='${m}'; `}irm ${RAW}/install.ps1 | iex`],
  ],
  brew: (f) => [
    ["通过 Homebrew tap 安装", "brew install SuperGness/tap/olem"],
    ["接入已安装的宿主", `olem setup${f}`],
  ],
  cargo: (f) => [
    ["下载预编译的 Release 包", `cargo binstall olem-cli && olem setup${f}`],
    ["或者从源码构建（Rust 1.96+，Edition 2024）", `cargo build --release -p olem-cli && ./target/release/olem setup${f}`],
  ],
};
const roving = (items, pick) => items.forEach((b, i) => {
  b.addEventListener("click", () => pick(b));
  b.addEventListener("keydown", (e) => {
    const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    const j = d ? (i + d + items.length) % items.length : { Home: 0, End: items.length - 1 }[e.key];
    if (j == null) return;
    e.preventDefault();
    items[j].focus();
    pick(items[j]);
  });
});
function initMagpie() {
  const tabs = $$(".magpie-tabs [role=tab]");
  roving(tabs, (selected) => {
    for (const tab of tabs) {
      const active = tab === selected;
      tab.setAttribute("aria-selected", active);
      tab.tabIndex = active ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
    }
  });
}
function initInstall() {
  const tabs = $$("#install-tabs [role=tab]"), modes = $$("#install-modes [role=radio]"), box = $("#install-cmds");
  const term = initTerm();
  const st = { tab: localStorage.getItem("olem-install-tab"), mode: "full" };
  if (!INSTALL[st.tab]) st.tab = "npm";
  const render = () => {
    const m = st.mode === "full" ? "" : st.mode;
    tabs.forEach((b) => { const on = b.dataset.tab === st.tab; b.setAttribute("aria-selected", on); b.tabIndex = on ? 0 : -1; });
    modes.forEach((b) => { const on = b.dataset.mode === st.mode; b.setAttribute("aria-checked", on); b.tabIndex = on ? 0 : -1; });
    box.setAttribute("aria-labelledby", "itab-" + st.tab);
    box.innerHTML = INSTALL[st.tab](m && ` --mode ${m}`, m).map(([note, cmd]) => `<div class="cmd-row">
      <p class="cmd-note"># ${esc(note)}</p>
      <div class="cmd-line"><span class="prompt" aria-hidden="true">${st.tab === "ps" ? "PS&gt;" : "$"}</span><code>${esc(cmd).replace(/--mode \w+|\$env:OLEM_MODE=&#39;\w+&#39;/, '<span class="flag">$&</span>')}</code><button type="button" class="row-copy" data-cmd="${esc(cmd)}" aria-label="复制命令"><span class="cmd-icon" aria-hidden="true">${ICON_COPY}</span></button></div>
    </div>`).join("");
    term(m);
  };
  roving(tabs, (b) => {
    if (st.tab === b.dataset.tab) return;
    localStorage.setItem("olem-install-tab", (st.tab = b.dataset.tab));
    render();
  });
  roving(modes, (b) => st.mode !== b.dataset.mode && ((st.mode = b.dataset.mode), render()));
  box.addEventListener("click", (e) => {
    const b = e.target.closest(".row-copy");
    if (b) copy(b.dataset.cmd, b);
  });
  render();
}

/* ---------------- Execution flow ---------------- */
const FLOW_HOSTS = [["claude", "Claude Code"], ["codex", "Codex CLI"], ["agy", "Antigravity"], ["dsh", "DeepSeek Harness"]];
const FLOW_LANES = [
  ["AI 编程宿主", ""],
  ["olem 进程", "MCP stdio · Hook · CLI"],
  ["仓库守护进程", "索引 · 调用图 · 防火墙 · 事务"],
  ["工作区 / 快照", "源码 · Git/SVN · 写时复制副本"],
];
const FLOW = [
  { phase: "接入 · 只做一次" },
  { from: 1, to: 0, label: "写入 MCP 配置和 Hook", title: "olem setup 接入宿主",
    text: "检测本机装了哪些宿主，把 MCP 条目、Hook 和规则文件写进各自的配置。只改 Olem 自己的条目，重复执行结果不变。",
    per: {
      claude: { code: "$ olem setup --host claude\n  ~/.claude.json   olem · alwaysLoad\n  hooks           SessionStart · PreCompact\n                  SessionEnd (clear)\n  [OK] Claude Code" },
      codex: { code: "$ olem setup --host codex\n  ~/.codex/config.toml   [mcp_servers.olem]\n  ~/.codex/hooks.json    SessionStart · PreCompact\n  ~/.codex/olem-install.json\n  [OK] Codex CLI" },
      agy: { code: "$ olem setup --host agy\n  mcp_config.json   olem mcp\n  hooks.json        SessionStart · PreInvocation\n  rules/AGENTS.md\n  [OK] Google Antigravity" },
      dsh: { code: "$ olem setup --host dsh\n  ~/.dsh/profiles/<profile>/cordis.patch.yml\n  ~/.dsh/olem-install.json\n  [OK] DeepSeek Harness" },
    } },
  { phase: "会话开始" },
  { from: 0, to: 1, label: "启动 olem mcp，握手", title: "以 stdio 子进程启动",
    text: "宿主启动 olem mcp，握手后通过 tools/list 获取工具定义。Lite 提供检索、编辑和验证，默认的 Full 还提供影响分析、代码编排和隔离命令执行。",
    metric: "Lite 提供 3 个工具，Full 提供 6 个工具",
    code: "→ initialize\n→ tools/list\n← olem_explore · olem_apply · olem_verify\n  olem_impact · olem_code_mode · olem_exec（仅 Full）",
    per: {
      claude: { text: "Claude Code 打开会话时启动 olem mcp。alwaysLoad 请求预加载工具。已加载的工具可以直接调用，延迟加载的工具需要先通过 ToolSearch 获取参数定义。" },
      codex: { text: "SessionStart 提供项目地图和工作流指引。默认的 prefer 提示 Codex 优先用 olem_explore 查找和读取代码、用 olem_apply 编辑、用 olem_verify 验证。" },
      agy: { text: "Antigravity 插件将查找、编辑和验证工具设为直接可用。Full 模式还提供影响分析和隔离执行 olem_exec，并通过 call_mcp_tool 按需调用 olem_code_mode。" },
    } },
  { from: 1, to: 2, label: "连接仓库守护进程", title: "一个仓库，一个守护进程",
    text: "按 Git common-dir 找到这个仓库的守护进程，通过 Unix Domain Socket（Windows 上是 Named Pipe）通信。没有就自动拉起，同一仓库的多个工作树共用一份索引。",
    code: "transport  Unix Domain Socket\nelection   flock · git common-dir\nworktrees  shared index" },
  { from: 2, to: 0, label: "注入 L0 项目地图", title: "先给模型一张地图", hosts: ["claude", "dsh"],
    text: "把一份一两 KB 的项目地图放进上下文：主要目录、业务符号、入口文件。模型不必先在仓库里到处 ls。",
    metric: "1,583 B · 8.7 ms（olem 仓库）",
    code: "[L0] src/\n  batch.rs     settle_batch · apply_fee\n  handlers.rs  route\n  +N meta/asset files",
    per: {
      claude: { label: "SessionStart 注入 L0 地图", text: "SessionStart Hook 把一份一两 KB 的项目地图放进上下文：主要目录、业务符号、入口文件。模型不必先在仓库里到处 ls。" },
      dsh: { label: "初始化响应提供 L0 地图", text: "Olem 在 MCP 初始化响应的 instructions 字段里提供项目地图和工作流指引。支持该字段的 DSH 客户端会把它们传给模型。若工具按需加载且列出了 mcp__olem__load_tools，可用它加载所需工具。" },
    } },
  { phase: "查与析", note: "每轮对话按需重复" },
  { from: 0, to: 1, label: "按需加载 Olem 工具", title: "从代码搜索开始", hosts: ["claude"],
    text: "查找函数或读取文件时，Claude Code 可以直接调用 olem_explore。如果只看得到工具名，就先用 ToolSearch 加载这个工具。Bash 中的 rg 和 grep 不会自动改写为 Olem 查询。",
    code: "ToolSearch(select:mcp__olem__olem_explore)\n→ mcp__olem__olem_explore" },
  { from: 0, to: 1, label: "olem exec 压缩命令输出", title: "命令行入口作为补充", hosts: ["codex"],
    text: "Codex 跑测试或构建时可以通过 olem exec 执行，长日志压缩到失败位置附近；olem exec-slice 从报错行做逆向切片。",
    metric: "cargo test 日志 39,371 B → 1,746 B",
    code: "$ olem exec -- cargo test\n[folded] compile output · 38 passed\nFAILED ledger::net  src/ledger.rs:41:5" },
  { from: 0, to: 2, label: "olem_explore / olem_impact", title: "多条查询合成一次调用",
    text: "模型把文本、正则、AST、Git/SVN 查询和要读的文件打包成一次调用，经 olem mcp 转给守护进程。高置信度命中与影响分析会按预算自动附带带 rev 的源码切片；也可使用 olem_code_mode 在沙箱里一次跑完。",
    metric: "30,369 B，原生 10 次检索 553,404 B",
    code: "olem_explore({\n  queries: 3,\n  outline_paths: 1,\n  read_files: [\"src/batch.rs#settle_batch\"]\n})" },
  { from: 2, to: 3, label: "查索引，读代码", title: "索引和语法树都在本地",
    text: "守护进程查 SQLite FTS5 倒排索引和 Tree-sitter 语法树缓存，计算调用链和 Git / SVN 共变。文件变化由 FSEvents / inotify 增量刷新，不需要全量重建。",
    metric: "olem_impact 137.4 ms",
    code: "fts5    lexical + trigram\nast     cache hit\ngraph   callers 2-hop\ngit     co-change support 6/6" },
  { from: 2, to: 0, label: "过滤、裁剪后返回", title: "回到模型之前先过滤",
    text: "结果先过上下文防火墙：拦截敏感文件、替换凭据、折叠日志，再按宿主的长度上限裁剪，超出的范围列成可直接复用的 read_files 请求。本会话读过且没变的内容只回一行提示。",
    metric: "重复读取 17,033 B → 233 B",
    code: "block   .env.production\nredact  OPENAI_API_KEY=sk-••••\nbudget  host limit\n[Cache Hit] src/lib.rs L1-L40",
    per: {
      claude: { code: "block   .env.production\nredact  OPENAI_API_KEY=sk-••••\nbudget  46 KB (Claude Code)\n[Cache Hit] src/lib.rs L1-L40" },
      agy: { code: "block   .env.production\nredact  OPENAI_API_KEY=sk-••••\nbudget  9.5 KB (Antigravity)\n[Cache Hit] src/lib.rs L1-L40" },
      dsh: { code: "block   .env.production\nredact  OPENAI_API_KEY=sk-••••\nbudget  7.7 KB (DSH)\n[Cache Hit] src/lib.rs L1-L40" },
    } },
  { phase: "改与验", note: "测试不过就回到这里" },
  { from: 0, to: 2, label: "olem_apply 提交修改", title: "先在内存里改",
    text: "多文件修改先在内存里合并，保留原来的编码、换行和文件权限。可以按行号加 rev 编辑，不用重复贴旧代码；文件在此期间被改过，就拒绝并提示重新读取。",
    code: "olem_apply({\n  edits: [{ path, start_line, end_line,\n            rev: \"29e3e7\", replacement }],\n  verify: \"affected\"\n})" },
  { from: 2, to: 0, kind: "fail", label: "语法不过：原样退回", title: "语法检查不过，磁盘不动",
    text: "Tree-sitter 发现新增的 ERROR 或 MISSING 节点时，所有目标文件保持原样，返回出错位置和附近源码，模型改好再提交。",
    metric: "19.6 ms 返回，磁盘零改动",
    code: "aborted_ast  src/parser.rs L28:5\n  新增 MISSING \"}\"\n  全部目标文件保持不变" },
  { from: 2, to: 3, label: "事务写盘", title: "写盘可以回滚",
    text: "检查通过后写 Prepared 日志，临时文件 fsync，复核磁盘版本，再原子 rename。中途崩溃，重启时按哈希只回滚这次事务写入的内容，不覆盖别人的并发修改。",
    code: "prepare → fsync → check → rename\ncommitted 4 file(s)" },
  { from: 2, to: 3, label: "在隔离副本里跑测试", title: "测试不碰原仓库",
    text: "olem_verify、olem_apply 的内联验证以及 Full 模式的 olem_exec 都在隔离快照里运行，结果不写回原仓库。常规测试可选受影响的范围或全量。通过后，两种模式都会按核心目录配置决定是否追加变异测试，Full 还会检查函数的调用范围。",
    metric: "920.8 ms，越界写入全部拦截",
    code: "snapshot  APFS clonefile\nfence     Seatbelt · deny $HOME, repo\nrun       cargo test (affected)" },
  { from: 2, to: 0, label: "返回精简的测试结论", title: "长日志只留关键几行",
    text: "测试输出被提炼成失败断言和栈帧，编译输出和通过的用例折叠掉。原仓库在测试期间被改过，结果会标记 tainted_by_concurrent_edit。",
    metric: "39,371 B → 1,746 B",
    code: "FAILED ledger::net\n  src/ledger.rs:41:5  left -10, right -20\n[folded] 38 passed · compile output" },
  { phase: "上下文压缩之后", hosts: ["claude", "codex", "agy"] },
  { from: 0, to: 2, label: "压缩后同步会话状态", title: "压缩之后不丢进度", hosts: ["claude", "codex", "agy"],
    text: "上下文被压缩后，之前读过的内容已经不在模型眼前。",
    per: {
      claude: { label: "PreCompact 重置会话状态", text: "Olem 记录本会话已读的代码范围。Claude Code 压缩上下文前，PreCompact 会使已读记录失效，后续读取会重新返回代码正文。",
        code: "PreCompact   重置已读记录\nSessionStart 恢复会话进度" },
      codex: { label: "PreCompact 重置已读记录", text: "Codex CLI 压缩上下文前触发 PreCompact Hook，使当前线程窗口的已读记录失效，压缩后的读取会重新返回源码正文。",
        code: "PreCompact   重置线程窗口已读记录\nSessionStart 注入地图与规则" },
      agy: { label: "识别 /compact，补上进度", text: "PreInvocation 识别到 /compact 后重置已读记录。同一会话下次收到非空输入时，Olem 会补充之前的工作进度。",
        code: "PreInvocation  检测到 /compact\n→ 重置已读记录\n→ 下次非空输入时补充进度" },
    } },
];

function initFlow() {
  const body = $("#flow-body");
  if (!body) return;
  const pad = (n) => String(n).padStart(2, "0");
  const flowBox = $(".flow");
  const detail = $("#flow-detail");
  let host = "claude", items = [], steps = [], rows = [], lanes = [];
  let cur = 0, playing = !reduceMotion, timer = 0, visible = false;
  const DUR = 3400;
  const hostName = () => FLOW_HOSTS.find((h) => h[0] === host)[1];
  const laneName = (i) => (i ? FLOW_LANES[i][0] : hostName());

  $("#flow-hosts").innerHTML = FLOW_HOSTS.map(([id, name]) => `<button type="button" data-host="${id}" class="${id === host ? "active" : ""}">${esc(name)}</button>`).join("");

  const build = () => {
    items = FLOW.filter((f) => !f.hosts || f.hosts.includes(host)).map((f) => ({ ...f, ...(f.per?.[host] || {}) }));
    steps = items.filter((f) => f.label);
    $("#flow-lanes").innerHTML = FLOW_LANES.map(([n, s], i) => `<div class="lane-h" data-lane="${i}"><b>${esc(n)}</b><span>${esc(i ? s : hostName())}</span></div>`).join("");
    let n = 0;
    body.innerHTML = `<div class="lifelines" aria-hidden="true">${FLOW_LANES.map((_, i) => `<i data-lane="${i}"></i>`).join("")}</div>` +
      items.map((f) => {
        if (f.phase) return `<div class="fp"><span>${esc(f.phase)}</span>${f.note ? `<em>↻ ${esc(f.note)}</em>` : ""}</div>`;
        const i = n++, lo = Math.min(f.from, f.to), span = Math.abs(f.to - f.from);
        return `<button class="fr${f.to < f.from ? " rev" : ""}${f.kind ? " " + f.kind : ""}" type="button" data-i="${i}" style="--lo:${lo};--span:${span}">
          <span class="fr-arrow"><span class="fr-label"><b>${pad(i + 1)}</b>${esc(f.label)}</span><i class="fr-dot"></i></span>
          <span class="fr-m"><b>${pad(i + 1)}</b>${esc(f.label)}<em>${esc(laneName(f.from))} → ${esc(laneName(f.to))}</em></span>
        </button>`;
      }).join("");
    rows = $$(".fr", body);
    lanes = $$("[data-lane]", flowBox);
    rows.forEach((r) => r.addEventListener("click", () => (set(+r.dataset.i), setPlaying(false))));
  };

  const set = (i) => {
    cur = (i + steps.length) % steps.length;
    const f = steps[cur];
    rows.forEach((r, k) => {
      r.classList.toggle("on", k === cur);
      r.classList.toggle("past", k < cur);
    });
    lanes.forEach((l) => l.classList.toggle("hl", +l.dataset.lane === f.from || +l.dataset.lane === f.to));
    $("#flow-count").textContent = `${pad(cur + 1)} / ${pad(steps.length)}`;
    const phase = items.slice(0, items.indexOf(f)).reverse().find((x) => x.phase)?.phase || "";
    detail.classList.toggle("fail", f.kind === "fail");
    detail.innerHTML = `
      <div class="fd-top"><span>${esc(phase)}</span><span class="fd-route">${esc(laneName(f.from))} <i>→</i> ${esc(laneName(f.to))}</span></div>
      <div class="fd-num">${pad(cur + 1)}</div>
      <h3>${esc(f.title)}</h3>
      ${f.metric ? `<p class="fd-metric"><span>实测</span>${esc(f.metric)}</p>` : ""}
      <p class="fd-text">${esc(f.text)}</p>
      <pre class="mini">${esc(f.code || "")}</pre>`;
    if (!reduceMotion && detail.animate) detail.animate([{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform: "none" }], { duration: 320, easing: "ease-out" });
    const bar = $("#flow-progress");
    bar.style.transition = "none";
    bar.style.width = "0%";
    if (playing && visible && !reduceMotion) {
      bar.offsetWidth;
      bar.style.transition = `width ${DUR}ms linear`;
      bar.style.width = "100%";
    }
  };
  const schedule = () => {
    clearTimeout(timer);
    if (playing && visible) timer = setTimeout(() => (set(cur + 1), schedule()), DUR);
  };
  const setPlaying = (p) => {
    playing = p;
    flowBox.classList.toggle("paused", !p);
    set(cur);
    schedule();
  };
  $$("#flow-hosts button").forEach((b) => b.addEventListener("click", () => {
    host = b.dataset.host;
    $$("#flow-hosts button").forEach((x) => x.classList.toggle("active", x === b));
    build();
    set(0);
    schedule();
  }));
  $("#flow-prev").addEventListener("click", () => (set(cur - 1), setPlaying(false)));
  $("#flow-next").addEventListener("click", () => (set(cur + 1), setPlaying(false)));
  $("#flow-play").addEventListener("click", () => setPlaying(!playing));
  if ("IntersectionObserver" in window)
    new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      set(cur);
      schedule();
    }, { threshold: 0.3 }).observe(flowBox);
  flowBox.classList.toggle("paused", !playing);
  build();
  set(0);
}

function initPipeline() {
  const box = $("#pipeline");
  const tools = $$("#pipeline .tool");
  if (!tools.length) return;
  let cur = 0, hovering = false;
  const set = (n) => {
    cur = n;
    tools.forEach((t, k) => {
      t.classList.toggle("on", k === n);
      t.classList.toggle("done", k < n);
    });
  };
  tools.forEach((t, k) => {
    t.addEventListener("mouseenter", () => ((hovering = true), set(k)));
    t.addEventListener("mouseleave", () => (hovering = false));
  });
  set(0);
  if (reduceMotion) return;
  once(() => setInterval(() => !hovering && !document.hidden && set((cur + 1) % tools.length), 2600), { threshold: 0.3 }).observe(box);
}

/* ---------------- Motion helpers ---------------- */
// Digits roll into place like an odometer; each column spins once past its target, right to left.
function odometer(el) {
  const text = el.textContent.trim();
  if (reduceMotion || !/\d/.test(text)) return;
  const total = (text.match(/\d/g) || []).length;
  const strip = [..."01234567890123456789"].map((d) => `<span>${d}</span>`).join("");
  let n = 0;
  el.setAttribute("aria-label", text);
  el.innerHTML = [...text].map((c) => (/\d/.test(c)
    ? `<span class="odo" aria-hidden="true"><span class="odo-s" style="--d:${c};--i:${total - 1 - n++}">${strip}</span></span>`
    : `<span class="odo-c" aria-hidden="true">${esc(c)}</span>`)).join("");
  // Hero KPIs fade in late; let their digits start rolling once they are visible.
  if (el.closest(".kpis")) el.style.setProperty("--odo0", Math.max(0, 900 - performance.now()) + "ms");
  requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add("odo-go")));
}
const once = (fn, opts) => ("IntersectionObserver" in window
  ? new IntersectionObserver((es, io) => es.forEach((e) => e.isIntersecting && (io.unobserve(e.target), fn(e.target))), opts)
  : { observe: fn });
const counterIO = once(odometer, { threshold: 0.5 });
function counters(root = document) {
  $$("[data-count]:not([data-counted])", root).forEach((el) => ((el.dataset.counted = ""), counterIO.observe(el)));
}

const GLYPHS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/<>_#";
function scramble(el) {
  const final = el.textContent;
  if (reduceMotion) return;
  let f = 0;
  const tick = () => {
    const rev = Math.floor(++f / 1.6);
    el.textContent = [...final].map((c, i) => (i < rev || c === " " ? c : GLYPHS[(Math.random() * GLYPHS.length) | 0])).join("");
    if (rev < final.length) requestAnimationFrame(tick);
    else el.textContent = final;
  };
  tick();
}
const scrambleIO = once(scramble, { threshold: 1 });

function initSpotlight() {
  if (!fine) return;
  document.addEventListener("pointermove", perFrame((e) => {
    const el = e.target.closest?.(".spot");
    if (!el) return;
    const r = el.getBoundingClientRect();
    el.style.setProperty("--mx", e.clientX - r.left + "px");
    el.style.setProperty("--my", e.clientY - r.top + "px");
  }), { passive: true });
}
const spotify = () => $$(".stat, .hm, .host, .micro, .cite, .issue, .mode, .leak-card, .tool-wide").forEach((n) => n.classList.add("spot"));

/* ---------------- Install terminal ---------------- */
let setupVersion = "0.1.6";
// Returns setMode(m): redraws the `olem setup` demo for the chosen mode, replaying once it has been seen.
function initTerm() {
  const out = $("#term-out");
  let mode = "", gen = 0, seen = false;
  const lines = () => [
    ["hi", `Olem Setup (v${setupVersion}, mode=${mode || "full"})`],
    ["", "◇  Selected tools: Claude Code, Codex CLI, Google Antigravity, DeepSeek Harness, Pi"],
    ["ok", "  [OK] Claude Code"],
    ["ok", "  [OK] Codex CLI"],
    ["ok", "  [OK] Google Antigravity"],
    ["ok", "  [OK] DeepSeek Harness"],
    ["ok", "  [OK] Pi Coding Agent"],
    ["", "运行 olem doctor 检查安装结果"],
  ];
  const cmdText = () => "$ olem setup" + (mode && ` --mode ${mode}`);
  const span = (cls, text) => Object.assign(document.createElement("span"), { className: "ln " + cls, textContent: text });
  const draw = () => out.replaceChildren(span("hi", cmdText()), ...lines().map(([c, t]) => span(c, t)));
  const animate = !reduceMotion && "IntersectionObserver" in window;
  const caret = Object.assign(document.createElement("span"), { className: "caret" });
  const run = () => {
    const id = ++gen, cmd = span("hi", ""), text = cmdText(), L = lines();
    out.replaceChildren(cmd);
    let i = 0, j = 0;
    const later = (fn, ms) => setTimeout(() => id === gen && fn(), ms);
    const next = () => {
      if (j >= L.length) return;
      const [c, t] = L[j++];
      const ln = span(c, t);
      out.append(ln);
      ln.append(caret);
      later(next, j < 3 ? 420 : 180);
    };
    const type = () => {
      cmd.textContent = text.slice(0, ++i);
      cmd.append(caret);
      if (i < text.length) later(type, 40 + Math.random() * 40);
      else later(next, 360);
    };
    type();
  };
  if (animate) once(() => ((seen = true), run()), { threshold: 0.6 }).observe(out);
  return (m) => {
    mode = m;
    if (!animate) draw();
    else if (seen) run();
  };
}

/* ---------------- Hero: live call graph ---------------- */
function initGraph() {
  const cv = $("#graph"), hero = $("#hero");
  if (!cv?.getContext) return;
  const ctx = cv.getContext("2d");
  let seed = 11;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const CR = [
    ["olem-cli", 0.6, 0.18, ["main", "run_setup", "doctor", "gain_panel"]],
    ["olem-host", 0.74, 0.34, ["serve_mcp", "route_call", "install_host", "daemon_loop"]],
    ["olem-firewall", 0.52, 0.42, ["redact", "block_path", "fold_log"]],
    ["olem-verify", 0.9, 0.2, ["snapshot", "run_tests", "fence"]],
    ["olem-edit", 0.64, 0.6, ["apply_edits", "ast_gate", "txn_commit", "recover"]],
    ["olem-graph", 0.87, 0.5, ["callers", "reverse_slice", "co_change", "outline"]],
    ["olem-sandbox", 0.97, 0.74, ["transpile", "qjs_worker"]],
    ["olem-store", 0.78, 0.78, ["fts_search", "wal_writer", "ast_cache"]],
    ["olem-proto", 0.56, 0.84, ["Request", "find_git_root", "detect_encoding"]],
  ];
  const DEPS = [[0, 1], [0, 2], [1, 2], [1, 3], [1, 4], [1, 5], [1, 6], [3, 2], [4, 5], [4, 7], [5, 7], [6, 5], [7, 8], [5, 8], [2, 8], [4, 8]];
  const nodes = [], edges = [];
  const depthOf = (ci) => 0.35 + (ci % 3) * 0.32;
  CR.forEach(([, cx, cy, syms], ci) => {
    const n = syms.length + 8 + ((rnd() * 6) | 0);
    for (let i = 0; i < n; i++) {
      const a = rnd() * Math.PI * 2, r = 0.25 + Math.sqrt(rnd()) * 0.75;
      nodes.push({ ci, z: depthOf(ci), dx: 0, dy: 0, vx: 0, vy: 0, cx, cy, ox: Math.cos(a) * r, oy: Math.sin(a) * r, label: syms[i] || null, ph: rnd() * 6.283, x: 0, y: 0, bx: 0, by: 0 });
    }
  });
  const byC = CR.map((_, ci) => nodes.map((n, i) => (n.ci === ci ? i : -1)).filter((i) => i >= 0));
  for (const list of byC)
    for (const a of list) {
      const A = nodes[a];
      const near = list.filter((b) => b !== a).sort((p, q) => (nodes[p].ox - A.ox) ** 2 + (nodes[p].oy - A.oy) ** 2 - (nodes[q].ox - A.ox) ** 2 - (nodes[q].oy - A.oy) ** 2);
      const k = rnd() < 0.5 ? 2 : 1;
      for (let i = 0; i < k && i < near.length; i++) edges.push([a, near[i]]);
    }
  for (const [a, b] of DEPS)
    for (let i = 0; i < 3; i++) {
      const A = byC[a][(rnd() * byC[a].length) | 0];
      const B = byC[b][(rnd() * Math.min(5, byC[b].length)) | 0];
      edges.push([A, B]);
    }
  const rev = nodes.map(() => []);
  for (const [a, b] of edges) if (!rev[b].includes(a)) rev[b].push(a);
  const bfs = (src) => {
    const depth = new Map([[src, 0]]), q = [src];
    while (q.length) {
      const c = q.shift(), d = depth.get(c);
      if (d >= 4) continue;
      for (const p of rev[c]) if (!depth.has(p)) depth.set(p, d + 1), q.push(p);
    }
    return depth;
  };
  const cands = nodes.map((n, i) => i).filter((i) => nodes[i].label && bfs(i).size >= 5);

  let W = 0, H = 0, spread = 60, C = {}, MONO = "monospace";
  const readColors = () => {
    const s = getComputedStyle(document.documentElement);
    const v = (k) => s.getPropertyValue(k).trim();
    C = { node: v("--ink-4"), acc: v("--acc"), label: v("--ink-3") };
    const hex = C.acc.replace("#", "");
    C.rgb = hex.length === 6 ? [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(",") : "92,200,255";
    MONO = v("--mono") || "monospace";
  };
  const place = () => {
    const r = cv.getBoundingClientRect();
    W = r.width; H = r.height;
    const dpr = Math.min(1.5, devicePixelRatio || 1);
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const narrow = W < 860;
    spread = Math.min(W, H) * (narrow ? 0.13 : 0.088);
    for (const n of nodes) {
      const fx = narrow ? (n.cx - 0.47) / 0.53 : n.cx;
      n.bx = fx * W + n.ox * spread * 1.3;
      n.by = (n.cy * 0.84 + 0.07) * H + n.oy * spread;
    }
  };

  const hud = { sym: $("#hud-sym"), crate: $("#hud-crate"), n: $("#hud-n"), d: $("#hud-d") };
  const STEP = 280, LIFE = 3800;
  let act = null, hoverI = -1, lastMove = -1e9;
  // Pointer, eased: P chases T for depth parallax; `light` trails the cursor.
  const P = { x: 0, y: 0 }, T = { x: 0, y: 0 }, light = { x: 0, y: 0, tx: 0, ty: 0, a: 0, ta: 0 };
  // Click shockwaves: rings expand at WAVE px/ms and kick nodes outward on a damped spring.
  const waves = [], WAVE = 0.75, WAVE_LIFE = 1500;
  let energy = 0;
  const shock = (x, y, now) => {
    waves.push({ x, y, t0: now });
    if (waves.length > 4) waves.shift();
    let best = -1, bd = Infinity;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i], ddx = n.x - x, ddy = n.y - y, d = Math.hypot(ddx, ddy) || 1;
      if (d < bd && nodes[i].label) (bd = d), (best = i);
      if (d > 320) continue;
      const f = (1 - d / 320) ** 2 * 15;
      n.vx += (ddx / d) * f; n.vy += (ddy / d) * f;
    }
    energy = 1;
    if (best >= 0) trigger(best, now);
  };
  const physics = () => {
    if (energy < 0.01) return;
    energy = 0;
    for (const n of nodes) {
      n.vx = (n.vx - n.dx * 0.045) * 0.88; n.vy = (n.vy - n.dy * 0.045) * 0.88;
      n.dx += n.vx; n.dy += n.vy;
      energy = Math.max(energy, Math.abs(n.dx) + Math.abs(n.vx) + Math.abs(n.dy) + Math.abs(n.vy));
    }
  };
  const trigger = (i, now) => {
    const depth = bfs(i);
    act = { src: i, t0: now, depth };
    const n = nodes[i];
    if (hud.sym) {
      hud.sym.textContent = n.label || `fn_${(i * 2654435761 >>> 0).toString(16).slice(0, 5)}`;
      hud.crate.textContent = CR[n.ci][0];
      hud.n.textContent = depth.size - 1;
      hud.d.textContent = Math.max(...depth.values());
    }
  };

  function draw(now) {
    ctx.clearRect(0, 0, W, H);
    const t = now * 0.001;
    const px = P.x * 18, py = P.y * 12;
    for (const n of nodes) {
      n.x = n.bx + Math.sin(t * 0.55 + n.ph) * 3.5 - px * n.z + n.dx;
      n.y = n.by + Math.cos(t * 0.45 + n.ph * 1.3) * 3.5 - py * n.z + n.dy;
    }
    while (waves.length && now - waves[0].t0 > WAVE_LIFE) waves.shift();
    // 0..1 brightness for a node the wave front is crossing right now
    const crest = (n) => {
      let c = 0;
      for (const w of waves) {
        const r = (now - w.t0) * WAVE, d = Math.abs(Math.hypot(n.x - w.x, n.y - w.y) - r);
        if (d < 26) c = Math.max(c, (1 - d / 26) * (1 - (now - w.t0) / WAVE_LIFE));
      }
      return c;
    };
    if (light.a > 0.01) {
      const { x, y } = light, g = ctx.createRadialGradient(x, y, 0, x, y, 280);
      g.addColorStop(0, `rgba(${C.rgb},${0.09 * light.a})`);
      g.addColorStop(1, `rgba(${C.rgb},0)`);
      ctx.fillStyle = g;
      ctx.fillRect(x - 280, y - 280, 560, 560);
    }
    const age = act ? now - act.t0 : 1e9;
    const fade = act ? Math.max(0, Math.min(1, (LIFE - age) / 700)) : 0;
    const lit = (i) => {
      const d = act?.depth.get(i);
      return d == null ? 0 : Math.max(0, Math.min(1, (age - d * STEP) / 240)) * fade;
    };

    ctx.lineWidth = 1;
    ctx.strokeStyle = C.node;
    for (const [pass, alpha] of [[0, 0.36], [1, 0.13]]) {
      ctx.globalAlpha = alpha;
      ctx.beginPath();
      for (const [a, b] of edges) {
        const A = nodes[a], B = nodes[b];
        if ((A.ci !== B.ci) !== !!pass) continue;
        ctx.moveTo(A.x, A.y);
        if (pass) ctx.quadraticCurveTo((A.x + B.x) / 2 + (B.y - A.y) * 0.18, (A.y + B.y) / 2 - (B.x - A.x) * 0.18, B.x, B.y);
        else ctx.lineTo(B.x, B.y);
      }
      ctx.stroke();
    }

    if (fade > 0) {
      ctx.strokeStyle = ctx.fillStyle = C.acc;
      ctx.lineWidth = 1.5;
      for (const [a, b] of edges) {
        const da = act.depth.get(a), db = act.depth.get(b);
        if (da == null || db == null || da !== db + 1) continue;
        const p = Math.max(0, Math.min(1, (age - db * STEP) / STEP));
        if (p <= 0) continue;
        const A = nodes[a], B = nodes[b];
        const x = B.x + (A.x - B.x) * p, y = B.y + (A.y - B.y) * p;
        ctx.globalAlpha = 0.8 * fade;
        ctx.beginPath(); ctx.moveTo(B.x, B.y); ctx.lineTo(x, y); ctx.stroke();
        if (p < 1) {
          ctx.globalAlpha = fade;
          ctx.beginPath(); ctx.arc(x, y, 2.6, 0, 6.283); ctx.fill();
        }
      }
    }

    for (const w of waves) {
      const a = now - w.t0, k = a / WAVE_LIFE;
      for (const [off, lw] of [[0, 1.6], [90, 0.8]]) {
        const r = Math.max(0, (a - off) * WAVE);
        ctx.globalAlpha = (1 - k) ** 2 * 0.75;
        ctx.strokeStyle = C.acc; ctx.lineWidth = lw;
        ctx.beginPath(); ctx.arc(w.x, w.y, r, 0, 6.283); ctx.stroke();
      }
      ctx.globalAlpha = Math.max(0, 1 - a / 260) * 0.5;
      ctx.fillStyle = C.acc;
      ctx.beginPath(); ctx.arc(w.x, w.y, 6 + a * 0.05, 0, 6.283); ctx.fill();
    }
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i], L = Math.max(lit(i), waves.length ? crest(n) : 0), r = n.label ? 2.8 : 1.7;
      ctx.globalAlpha = n.label ? 0.95 : 0.7;
      ctx.fillStyle = C.node;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 6.283); ctx.fill();
      if (L > 0) {
        ctx.fillStyle = C.acc;
        ctx.globalAlpha = L * 0.18;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 7, 0, 6.283); ctx.fill();
        ctx.globalAlpha = L;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 1.3, 0, 6.283); ctx.fill();
      }
    }

    if (fade > 0) {
      const s = nodes[act.src];
      for (const off of [0, 700]) {
        const rp = ((age + off) % 1400) / 1400;
        ctx.globalAlpha = (1 - rp) * fade * 0.9;
        ctx.strokeStyle = C.acc; ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.arc(s.x, s.y, 5 + rp * 34, 0, 6.283); ctx.stroke();
      }
    }

    ctx.textBaseline = "middle";
    ctx.font = `11px ${MONO}`;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (!n.label) continue;
      const L = lit(i);
      ctx.globalAlpha = 0.28 + L * 0.72;
      ctx.fillStyle = L > 0.05 ? C.acc : C.label;
      ctx.fillText(n.label, n.x + 8, n.y);
    }
    ctx.font = `10px ${MONO}`;
    ctx.fillStyle = C.label;
    ctx.globalAlpha = 0.55;
    const narrow = W < 860;
    CR.forEach(([name, cx, cy], ci) => {
      const fx = narrow ? (cx - 0.47) / 0.53 : cx, z = depthOf(ci);
      ctx.fillText(name.toUpperCase(), fx * W - spread * 0.6 - px * z, (cy * 0.84 + 0.07) * H - spread - 14 - py * z);
    });
    ctx.globalAlpha = 1;
  }

  readColors();
  place();
  if ("ResizeObserver" in window) new ResizeObserver(place).observe(cv);
  else addEventListener("resize", place);
  addEventListener("themechange", () => (readColors(), reduceMotion && draw(2000)));

  if (reduceMotion) {
    trigger(cands[0] ?? 0, 0);
    draw(2000);
    return;
  }
  hero.addEventListener("pointermove", (e) => {
    const r = cv.getBoundingClientRect();
    const x = e.clientX - r.left, y = e.clientY - r.top;
    const now = performance.now();
    lastMove = now;
    T.x = (x / W - 0.5) * 2;
    T.y = (y / H - 0.5) * 2;
    if (!light.ta) (light.x = x), (light.y = y);
    light.tx = x; light.ty = y; light.ta = 1;
    let best = -1, bd = 30 * 30;
    nodes.forEach((n, i) => {
      const d = (n.x - x) ** 2 + (n.y - y) ** 2;
      if (d < bd) (bd = d), (best = i);
    });
    cv.style.cursor = best >= 0 ? "crosshair" : "";
    if (best >= 0 && best !== hoverI) (hoverI = best), trigger(best, now);
  }, { passive: true });
  hero.addEventListener("pointerleave", () => ((hoverI = -1), (T.x = T.y = light.ta = 0)));
  hero.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || e.target.closest("a, button, .hud")) return;
    const r = cv.getBoundingClientRect(), now = performance.now();
    lastMove = now;
    shock(e.clientX - r.left, e.clientY - r.top, now);
  });

  let raf = 0, visible = true;
  const loop = (now) => {
    if ((!act || now - act.t0 > LIFE) && now - lastMove > 1800 && cands.length) {
      let i;
      do i = cands[(Math.random() * cands.length) | 0];
      while (cands.length > 1 && act && i === act.src);
      trigger(i, now);
    }
    P.x += (T.x - P.x) * 0.06;
    P.y += (T.y - P.y) * 0.06;
    light.x += (light.tx - light.x) * 0.12;
    light.y += (light.ty - light.y) * 0.12;
    light.a += (light.ta - light.a) * 0.06;
    physics();
    draw(now);
    raf = visible ? requestAnimationFrame(loop) : 0;
  };
  if ("IntersectionObserver" in window)
    new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      if (visible && !raf) raf = requestAnimationFrame(loop);
    }).observe(hero);
  raf = requestAnimationFrame(loop);
}

/* ---------------- Boot ---------------- */
async function main() {
  initChrome();
  reveal();
  // Reposition a deep link after the tables load, unless the visitor has
  // already started navigating elsewhere.
  const entryHash = location.hash;
  const pending = entryHash && new AbortController();
  if (pending) {
    const cancel = () => pending.abort();
    for (const event of ["wheel", "pointerdown", "keydown"]) {
      addEventListener(event, cancel, { signal: pending.signal, passive: true });
    }
  }
  let data;
  try {
    const res = await fetch("/data/bench.json", { cache: "no-cache" });
    if (!res.ok) throw new Error(res.status);
    data = await res.json();
  } catch (e) {
    if (pending) pending.abort();
    $("#race-caption").textContent = "数据没有加载成功，请刷新页面重试。";
    console.error(e);
    return;
  }
  renderKpis(data);
  initRace(data);
  renderStats(data);
  renderHostStats(data);
  renderHeatmap(data);
  renderExplorer(data);
  renderHonest(data);
  renderSafety(data);
  renderHosts(data);
  renderMethod(data);
  reveal();
  spotify();
  counters();
  if (pending && !pending.signal.aborted) {
    pending.abort();
    if (location.hash === entryHash) {
      document.getElementById(entryHash.slice(1))?.scrollIntoView({ behavior: "instant" });
    }
  }
}
main();
