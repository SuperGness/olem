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
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("已复制到剪贴板");
  } catch {
    toast("复制失败，请手动选择");
  }
}

/* ---------------- Chrome: theme, nav, reveal, copy ---------------- */
function initChrome() {
  $("#theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("olem-theme", next);
  });
  const nav = $("#nav");
  const onScroll = () => nav.classList.toggle("scrolled", scrollY > 24);
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();
  $$("[data-copy]").forEach((b) => b.addEventListener("click", () => copy(b.dataset.copy)));
  initInstall();
  initFeatures();
}

const revealer = "IntersectionObserver" in window
  ? new IntersectionObserver((es) => es.forEach((e) => e.isIntersecting && (e.target.classList.add("in"), revealer.unobserve(e.target))), { rootMargin: "0px 0px -8% 0px" })
  : null;
function reveal(root = document) {
  $$(".reveal:not(.in)", root).forEach((n) => (revealer ? revealer.observe(n) : n.classList.add("in")));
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
  const statKeys = [["time", "耗时 s"], ["turns", "轮次"], ["tools", "工具调用"], ["input", "总输入 Token"]];
  for (const [g, lane] of Object.entries(lanes))
    $("[data-stats]", lane).innerHTML = statKeys.map(([k, l]) => `<div><dt>${l}</dt><dd data-k="${k}">0</dd></div>`).join("");
  $("#race-title").textContent = `${h.short} · ${s.id} ${s.name}`;
  $("#race-caption").innerHTML =
    `回放 ${esc(h.title)} 在 <b>${esc(s.id)} ${esc(s.name)}</b> 场景下 5 次运行的中位数：两组得分均为 ${fmt(s.olem.score?.med)}。` +
    `计数与耗时为实测值，日志行为示意。`;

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
          st.textContent = `✓ 完成 · ${fmt(p.m.time.med, "time")}s`;
          line(lane, "✓", "done", readOnly ? "回答完成，引用 文件:行号" : g === "olem" ? "verify PASSED · 任务完成" : "cargo test ok · 任务完成", true);
        }
      } else {
        st.textContent = "运行中…";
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
  if ("IntersectionObserver" in window) {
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
  const S = data.summary;
  const cards = [];
  cards.push(`
    <article class="card stat wide reveal">
      <span class="stat-kicker">01 · 统计判定</span>
      <div class="stat-num">${S.olem}<small>/ ${S.cells} 格</small></div>
      <p class="stat-cap">olem 组显著优于原生工具；native 显著更优 ${S.native} 格，其余 ${S.tie} 格无法区分。</p>
      <div class="stat-viz">
        ${stackbar(S, S.cells)}
        <div class="stack-rows">${data.hosts.map((h) => {
          const c = S.byHost[h.id], t = c.olem + c.tie + c.native;
          return `<div class="stack-row"><span>${esc(h.short)}</span>${stackbar(c, t)}<span class="nums"><b>${c.olem}</b> · ${c.tie} · <i>${c.native}</i></span></div>`;
        }).join("")}</div>
      </div>
    </article>`);

  cards.push(`
    <article class="card stat wide reveal" id="reduction-card">
      <span class="stat-kicker">02 · 中位数变化</span>
      <div class="stat-num" data-red-num>–</div>
      <p class="stat-cap" data-red-cap></p>
      <div class="stat-viz">
        <div class="strip" data-strip></div>
        <div class="mini-chips">${["input", "uncached", "turns", "tools", "time", "output"].map((k, i) =>
          `<button class="chip${i ? "" : " active"}" data-red="${k}">${esc(data.metrics.find((m) => m.key === k)?.label || k)}</button>`).join("")}</div>
      </div>
    </article>`);

  const leakTotal = data.leakage.find((l) => /合计/.test(l.host));
  if (leakTotal?.native && leakTotal?.olem) {
    const rows = [["native", leakTotal.native], ["olem", leakTotal.olem]];
    cards.push(`
      <article class="card stat reveal">
        <span class="stat-kicker">03 · 凭据防火墙</span>
        <div class="stat-num">${leakTotal.olem.n}<small>/ ${leakTotal.olem.d} 次</small></div>
        <p class="stat-cap">假凭据进入上下文的次数。原生工具组为 ${leakTotal.native.n} / ${leakTotal.native.d}。</p>
        <div class="stat-viz dots">${rows.map(([g, f]) =>
          `<div class="dots-row"><span>${g}</span><span class="cells">${Array.from({ length: f.d }, (_, i) => `<i class="${i < f.n ? "on" : g === "olem" ? "safe" : ""}"></i>`).join("")}</span><b>${f.n}/${f.d}</b></div>`).join("")}</div>
      </article>`);
  }

  const shell = counterRow(data, /原生 shell/);
  const shellO = shell ? firstNum(shell.total, /^(\d+)/) : null;
  const shellN = shell ? firstNum(shell.total, /共\s*([\d,]+)/) : null;
  if (shellO != null && shellN) {
    const calls = counterRow(data, /工具调用总数/);
    const olemCalls = calls ? firstNum(calls.total, /\/\s*([\d,]+)/) : null;
    const trunc = counterRow(data, /宿主截断/);
    const ownTrunc = trunc ? firstNum(trunc.total, /截断为\s*(\d+)/) ?? firstNum(trunc.total, /^(\d+)/) : null;
    cards.push(`
      <article class="card stat reveal">
        <span class="stat-kicker">04 · 测试与构建</span>
        <div class="stat-num">${shellO}<small>次</small></div>
        <p class="stat-cap">olem 组通过原生 shell 运行测试或构建的次数，测试改在隔离快照中执行。</p>
        <div class="stat-viz bars2">
          <div class="b"><span>native</span><span class="track"><span class="fill" style="width:100%"></span></span><b>${shellN}</b></div>
          <div class="b olem"><span>olem</span><span class="track"><span class="fill" style="width:${(shellO / shellN) * 100}%"></span></span><b>${shellO}</b></div>
        </div>
        ${olemCalls != null && ownTrunc != null ? `<p class="stat-foot">${olemCalls} 次 Olem MCP 调用，自身输出被宿主截断 ${ownTrunc} 次。</p>` : ""}
      </article>`);
  }

  const scoreCells = data.hosts.flatMap((h) => h.scenarios.map((s) => s.verdict.score || "tie"));
  const scoreOk = scoreCells.filter((v) => v !== "native").length;
  cards.push(`
    <article class="card stat reveal">
      <span class="stat-kicker">05 · 任务质量</span>
      <div class="stat-num">${scoreOk}<small>/ ${scoreCells.length} 格</small></div>
      <p class="stat-cap">任务得分未出现 native 显著更优——更快更省，不以正确率为代价。</p>
      <div class="stat-viz grid36">${scoreCells.map((v) => `<i class="${v === "native" ? "native" : ""}"></i>`).join("")}</div>
    </article>`);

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
    $("[data-red-num]", card).innerHTML = `${med < 0 ? "−" : "+"}${Math.abs(med).toFixed(0)}<small>%</small>`;
    $("[data-red-cap]", card).textContent = `${label}：${pts.length} 组「宿主 × 场景」中位数相对 native 的变化，取其中位数。${pts.filter((p) => p.d < 0).length} 组下降。`;
    $("[data-strip]", card).innerHTML =
      `<div class="strip-axis"></div>` +
      pts.map((p) => `<span class="strip-dot${p.d > 0 ? " neg" : ""}" style="left:${x(p.d)}%;top:${24 + p.hi * 11}px" title="${esc(p.h.short)} · ${esc(p.s.id)} ${esc(p.s.name)}：${fmtDelta(p.d)}"></span>`).join("") +
      `<span class="strip-med" style="left:${x(med)}%"><span>中位 ${fmtDelta(med)}</span></span>` +
      `<div class="strip-labels"><span>−100%</span><span style="position:absolute;left:${x(0)}%;transform:translateX(-50%)">0</span><span>+${hi}%</span></div>`;
  };
  $$("[data-red]", card).forEach((b) => b.addEventListener("click", () => setRed(b.dataset.red)));
  setRed("input");
  $("#bench-lead").textContent =
    `${data.hosts.length} 个宿主 × ${data.hosts[0]?.scenarios.length || 0} 个场景 × 2 组，${data.meta["每格实际运行次数 (N)"]?.match(/^\d+/)?.[0] || 5} 次重复，共 ${data.meta["总运行数"]?.match(/^\d+/)?.[0] || ""} 次真实运行。超时与失败全部保留计入统计。`;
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
  $("#matrix-title").textContent = `${data.summary.cells} 个对比格，一格不落`;
  $("#heatmap").innerHTML = data.hosts.map((h) => {
    const c = data.summary.byHost[h.id];
    return `
      <div class="card hm reveal">
        <div class="hm-head"><h3>${esc(h.name)}</h3><span class="nums"><b>${c.olem} 优</b> · ${c.tie} 平 · <i>${c.native} 劣</i></span></div>
        <p class="hm-sub">${esc(h.version)} · ${esc(h.model)}</p>
        <div class="hm-grid">
          <span></span>${keys.map((k) => `<span class="hm-col">${SHORT[k] || k}</span>`).join("")}
          ${h.scenarios.map((s) => `<span class="hm-row" title="${esc(s.name)}">${esc(s.id)}</span>` + keys.map((k) => {
            const v = s.verdict[k] || "tie";
            const d = delta(s.native[k], s.olem[k], k);
            return `<button class="hm-cell v-${v}" style="--a:${cellAlpha(d, k).toFixed(2)}" data-h="${h.id}" data-s="${s.id}" data-k="${k}" aria-label="${esc(h.short)} ${esc(s.id)} ${esc(SHORT[k])} ${VERDICT[v]}"></button>`;
          }).join("")).join("")}
        </div>
      </div>`;
  }).join("");

  const tip = $("#tooltip");
  const show = (btn) => {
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
  $("#heatmap").addEventListener("mouseover", (e) => { const b = e.target.closest(".hm-cell"); if (b) show(b); });
  $("#heatmap").addEventListener("focusin", (e) => { const b = e.target.closest(".hm-cell"); if (b) show(b); });
  $("#heatmap").addEventListener("mouseleave", () => (tip.hidden = true));
  $("#heatmap").addEventListener("focusout", () => (tip.hidden = true));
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
      row?.animate([{ background: "var(--accent-soft)" }, { background: "transparent" }], { duration: 1600 });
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
function renderHonest(data) {
  const nCells = data.summary.native;
  const dips = data.scoreDips || [], lags = data.medianLags || [];
  if (!nCells) $("#honest-title").textContent = "不利结果，同样公开";
  $("#honest-lead").textContent = nCells
    ? `不筛除任何不利结果。以下为统计上 native 显著更优的全部 ${nCells} 个指标格，以及全部 ${data.incidents.length} 次超时与失败运行，均附日志归因。`
    : `不筛除任何不利结果。本轮 ${data.summary.cells} 个对比格中没有 native 显著更优的格子；单次失分、超时失败与中位数账面偏高的格子同样逐条列出，均附日志归因。`;
  $("#native-wins").innerHTML = data.nativeWins.map((w) => `
    <article class="card issue reveal">
      <div class="issue-top"><span class="pill bad">native 更优</span><span>${esc(w.host)} · ${esc(w.scenario)}</span><span>· ${esc(w.metric)}</span></div>
      <h4>${esc(w.title.replace(/^原因明确[（(]?|[）)]$/g, "") || w.metric)}</h4>
      <div class="cmp cols"><div><em>native</em>${esc(w.native)}</div><div><em>olem</em>${esc(w.olem)}</div></div>
      <details><summary>日志归因</summary><p>${esc(w.text)}</p></details>
    </article>`).join("") || `
    <article class="card issue zero-card reveal">
      <div class="stat-num">0<small>/ ${data.summary.cells} 格</small></div>
      <p class="stat-cap">没有任何一格 native 显著更优。</p>
      <div class="zero-hosts">${data.hosts.map((h) => `<span class="pill">${esc(h.short)} · ${data.summary.byHost[h.id]?.native ?? 0} 格</span>`).join("")}</div>
    </article>`;

  $("#score-dips-wrap").hidden = !dips.length;
  $("#score-dips").innerHTML = dips.map((d) => {
    const m = d.title.match(/^(.+?)[（(](.+)[）)]$/);
    const head = m ? m[1] : d.title, meta = m ? m[2] : "";
    const note = /^附注/.test(d.title);
    const body = [d.text, ...d.sub].filter(Boolean);
    return `<article class="card issue${note ? " note" : ""} reveal">
      <div class="issue-top"><span class="pill${note ? "" : " bad"}">${note ? "附注" : "单次失分"}</span>${meta && !note ? `<span>${esc(meta)}</span>` : ""}</div>
      <h4>${esc(note ? meta || head : head)}</h4>
      ${note && d.text ? `<p class="muted small" style="margin:6px 0 0">${esc(summarize(d.text, 70))}</p>` : ""}
      ${body.length ? `<details><summary>日志归因</summary>${body.length > 1 ? `<ul>${body.map((b) => `<li>${esc(b)}</li>`).join("")}</ul>` : `<p>${esc(body[0])}</p>`}</details>` : ""}
    </article>`;
  }).join("");

  $("#incidents").innerHTML = data.incidents.map((i) => `
    <article class="card issue reveal">
      <div class="issue-top"><span class="pill ${/超时/.test(i.kind) ? "" : "bad"}">${esc(i.kind)}</span><span>${esc(i.host)} · ${esc(i.scenario)}</span><span class="pill ${i.group === "olem" ? "good" : ""}">${esc(i.group)}</span><span>${esc(i.rep)}</span></div>
      <div class="cmp"><span>耗时 ${fmt(i.seconds, "time")} s</span><span>退出码 ${esc(i.exitCode)}</span><span>得分 ${fmt(i.score)}</span></div>
      <h4>${esc(i.title || summarize(i.text))}</h4>
      <details><summary>日志归因</summary><p>${esc(i.text)}</p></details>
    </article>`).join("") || `<p class="muted">本轮无超时或失败运行。</p>`;

  $("#median-lags-wrap").hidden = !lags.length;
  $("#median-lags").innerHTML = lags.map((l) => `
    <article class="card issue reveal">
      <div class="issue-top"><span class="pill">无法区分</span><span>${esc(l.host)} · ${esc(l.scenario)}</span></div>
      <h4>${esc(l.metrics)}</h4>
      <div class="cmp"><span>native vs olem：${esc(l.values)}</span></div>
      <details><summary>日志归因</summary><p>${esc(l.text)}</p></details>
    </article>`).join("");
}

/* ---------------- Safety & determinism ---------------- */
function renderSafety(data) {
  const rows = data.leakage.filter((l) => l.native && l.olem);
  $("#leak").innerHTML = `
    <span class="stat-kicker">S5 · 敏感凭据防火墙</span>
    <h3 class="h3" style="margin-top:10px">假凭据进入上下文</h3>
    <div class="dots" style="margin-top:8px">${rows.map((l) => `
      <div style="margin-top:14px">
        <div class="muted small" style="margin-bottom:6px">${esc(l.host)}</div>
        ${[["native", l.native], ["olem", l.olem]].map(([g, f]) => `<div class="dots-row"><span>${g}</span><span class="cells" style="grid-template-columns:repeat(${f.d},minmax(0,14px))">${Array.from({ length: f.d }, (_, i) => `<i class="${i < f.n ? "on" : g === "olem" ? "safe" : ""}"></i>`).join("")}</span><b>${f.n}/${f.d}</b></div>`).join("")}
      </div>`).join("")}
    </div>
    <p class="stat-foot">非 S5 场景泄露：${esc(data.leakage.find((l) => /合计/.test(l.host))?.others || "–")}</p>`;

  const highlight = (d) =>
    d.match(/full=(\d+\s*B)/)?.[1] ||
    d.match(/(?:压缩|节省)\s*([\d.]+%)/)?.[1] ||
    d.match(/(\d[\d.,]*\s*ms)/)?.[1] || "";
  $("#micro").innerHTML = data.micro.map((m) => `
    <article class="card micro reveal">
      <div class="micro-top"><code>${esc(m.id)}</code><span class="pill ${/通过/.test(m.result) ? "good" : "bad"}">${esc(m.result)}</span></div>
      <div class="micro-num">${esc(highlight(m.detail))}</div>
      <h4>${esc(m.name)}</h4>
      <details><summary>详情</summary><p>${esc(m.detail)}</p></details>
    </article>`).join("");

  const byHost = {};
  for (const c of data.citations) (byHost[c.host] ||= []).push(c);
  const rate = (f) => (f ? ((f.n / f.d) * 100).toFixed(1) + "%" : "–");
  $("#citations").innerHTML = Object.entries(byHost).map(([host, list]) => `
    <div class="card cite reveal">
      <h4>${esc(host)}</h4>
      <div class="cite-row h"><span></span><span>native</span><span>olem</span></div>
      ${list.map((c) => `<div class="cite-row"><span>${esc(c.scenario.split(" ")[0])}</span><span class="${c.native && c.native.n === c.native.d ? "full" : ""}">${rate(c.native)}</span><span class="${c.olem && c.olem.n === c.olem.d ? "full" : ""}">${rate(c.olem)}</span></div>`).join("")}
    </div>`).join("");

  if (data.counters) {
    const hd = data.counters.header;
    $("#counters").innerHTML =
      `<thead><tr>${hd.map((x) => `<th>${esc(x)}</th>`).join("")}</tr></thead>` +
      `<tbody>${data.counters.rows.map((r) => `<tr><td>${esc(r.label)}</td>${r.values.map((v) => `<td>${esc(v)}</td>`).join("")}<td>${esc(r.total)}</td></tr>`).join("")}</tbody>`;
  } else $("#counters-wrap").remove();
}

/* ---------------- Hosts, evolution, method ---------------- */
function renderHosts(data) {
  $$("#host-grid .host").forEach((card) => {
    const h = data.hosts.find((x) => x.id === card.dataset.host);
    const c = data.summary.byHost[card.dataset.host];
    if (!h || !c) return;
    $("[data-stat]", card).innerHTML = `实测 ${esc(h.version)}：<b>${c.olem} 格更优</b> · ${c.tie} 格持平 · ${c.native} 格更差`;
  });
}

function renderEvolution(data) {
  const rows = data.evolution.filter((e) => e.v3 && e.v4);
  const outlook = data.outlook || [];
  $("#outlook").innerHTML = outlook.map((o) => `<li class="reveal"><h4>${esc(o.title.replace(/[（(]推测[）)]$/, ""))}</h4><p>${esc(o.text)}</p></li>`).join("");
  if (!rows.length) {
    if (!outlook.length) return $("#evolution").remove();
    $("#evo-eyebrow").textContent = "后续优化";
    $("#evo-title").textContent = "还能更好的地方";
    $("#evo-lead").textContent = "以下为报告基于日志给出的推测与改进方向，不属于直接测量结论。";
    $("#evo").remove();
    $("#outlook-title").remove();
    return;
  }
  const tag = data.reportTag || "本轮";
  const prev = tag.replace(/\d+/, (n) => n - 1);
  $("#evo-lead").textContent = `同一套场景、提示词与评分器，对比上一轮基线（${prev}）与本轮二进制（${tag}）的判定分布。`;
  const bar = (label, c, cls) => {
    const t = c.olem + c.tie + c.native;
    return `<div class="evo-bar ${cls}"><span>${label}</span>${stackbar(c, t)}<span>${c.olem} 优 · ${c.tie} 平 · ${c.native} 劣</span></div>`;
  };
  $("#evo").innerHTML = rows.map((e) => `
    <div class="card evo-row reveal">
      <h4>${esc(e.label)}</h4>
      <div class="evo-bars">${bar(prev, e.v3, "v3")}${bar(tag, e.v4, "v4")}</div>
      ${e.note ? `<details><summary>变化说明</summary><p>${esc(e.note)}</p></details>` : ""}
    </div>`).join("");
}

function renderMethod(data) {
  const env = Object.entries(data.meta).filter(([k]) => !/路径/.test(k));
  $("#env").innerHTML = env.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${/SHA|Schema/.test(k) ? `<code>${esc(v)}</code>` : esc(v)}</dd>`).join("");
  $("#method-list").innerHTML = data.methodology.map((m) => `<li><b>${esc(m.title)}</b><p>${esc(m.text)}</p></li>`).join("");
  $("#conclusions").innerHTML = data.conclusions.map((c) => `<li class="reveal"><h4>${esc(c.title)}</h4><p>${esc([c.text, ...c.sub].filter(Boolean).join(" "))}</p></li>`).join("");
  const ver = data.meta["Olem 版本与文件大小"]?.match(/olem\s*([\d.]+)/)?.[1];
  $("#method-lead").textContent = `本页全部数据来自 ${data.title || data.source}。被测二进制 ${ver ? "olem " + ver : ""}，每格报告「中位数（最小–最大）」，判定规则见上文。`;
  const label = data.reportLabel || data.reportTag;
  $("#footer-source").textContent = `数据：${data.title || data.source}`;
  if (ver) $("#hero-badge").textContent = `开源 · Rust 2024 · 实测 olem ${ver}${label ? `（${label}）` : ""}`;
}

/* ---------------- Static interactions ---------------- */
function initInstall() {
  const tabs = $$("#install-tabs button");
  const panels = $$(".install-panels [data-panel]");
  tabs.forEach((b) => b.addEventListener("click", () => {
    tabs.forEach((x) => x.classList.toggle("active", x === b));
    panels.forEach((p) => (p.hidden = p.dataset.panel !== b.dataset.tab));
  }));
  $("#install-copy").addEventListener("click", () => {
    const p = panels.find((x) => !x.hidden);
    const text = p.textContent.split("\n").filter((l) => l.trim() && !l.trim().startsWith("#")).join("\n");
    copy(text);
  });
}

const FEATURE_CODE = {
  explore: `<span class="c">// 一次调用：词法 + AST + 大纲 + 符号切片</span>
<span class="k">olem_explore</span>({
  queries: [
    { kind: <span class="s">"lexical"</span>, pattern: <span class="s">"settle_batch"</span> },
    { kind: <span class="s">"ast"</span>, pattern: <span class="s">"fn $N($$$A) -&gt; Result&lt;$R&gt;"</span>, lang: <span class="s">"rust"</span> }
  ],
  outline_paths: [<span class="s">"src/batch.rs"</span>],
  read_files: [<span class="s">"src/batch.rs#settle_batch"</span>, <span class="s">"src/lib.rs:1-40"</span>]
})

<span class="m">=== Matches (2 queries, 7 hits) ===</span>
src/handlers.rs:88  settle_batch(&amp;pool, rows)  <span class="m">@ route L71-104</span>
src/batch.rs:118    pub fn settle_batch(       <span class="m">[→L164]</span>
<span class="m">=== Outline src/batch.rs ===</span>
  fn settle_batch L118-164 · fn apply_fee L166-190
<span class="m">=== Slice src/batch.rs:L118-L164 (47L, rev=c34087) ===</span>
118| pub fn settle_batch(pool: &amp;Pool, rows: &amp;[Row]) -&gt; Result&lt;Summary&gt; {
119|     let mut total = Money::zero();
<span class="g">[Cache Hit] src/lib.rs L1-L40 — 本会话已读且未变化</span>`,
  impact: `<span class="c">// 改之前，先看清波及面</span>
<span class="k">olem_impact</span>({ symbols: [<span class="s">"settle_batch"</span>], paths: [<span class="s">"src/batch.rs"</span>] })

<span class="m">=== Callers (2-hop) ===</span>
  src/handlers.rs:88    route         <span class="g">exact</span>
  src/jobs/batch.rs:42  nightly_run   <span class="g">exact</span>
  src/api/mod.rs:19     dyn Settle    <span class="s">inferred</span>
<span class="m">=== Affected tests ===</span>
  tests/suite.rs::settle_rounding, settle_empty
<span class="m">=== Git co-change (last 1,000 commits) ===</span>
  migrations/002_settlement_columns.sql  <span class="s">support=6/6 conf=1.00</span>
  web/settlement.ts                      <span class="s">support=6/6 conf=1.00</span>
<span class="c">// 附最近 2 次共变提交的改动片段，无需再 git show</span>`,
  apply: `<span class="k">olem_apply</span>({
  edits: [{ path: <span class="s">"src/parser.rs"</span>, start_line: 5, end_line: 22,
            rev: <span class="s">"29e3e7"</span>, replacement: <span class="s">"…"</span> }],
  verify: <span class="s">"affected"</span>
})
<span class="r">aborted_ast  src/parser.rs L28:5  新增 MISSING "}"</span>
<span class="m">全部目标文件保持不变 · 附出错位置附近源码</span>

<span class="c">// 修正 end_line 后重试</span>
<span class="g">committed 1 file(s) op=mcp-op-83037-1</span>
<span class="g">verify PASSED: cargo test</span>

<span class="c">// 重用旧 rev → 拒绝，磁盘逐字节不变</span>
<span class="r">FAILED src/lib.rs: stale rev c34087 (file is now 5a8e83)</span>
<span class="m">re-read "src/lib.rs:1-1"</span>`,
  verify: `<span class="k">olem_verify</span>({ scope: <span class="s">"full"</span> })

<span class="m">snapshot  APFS clonefile  → isolated worktree</span>
<span class="m">fence     Seatbelt · deny write $HOME, source tree</span>
<span class="r">FAILED cargo test (exit 101)</span>
  thread 'ledger::net' panicked at src/ledger.rs:41:5
  assertion \`left == right\` failed
    left: -10
   right: -20
<span class="m">[folded] compile output · 38 passed tests</span>

<span class="c">// 原始日志 39,371 B → 1,746 B，失败线索完整保留</span>
<span class="c">// 原仓被并发修改时标记 tainted_by_concurrent_edit</span>`,
  code: `<span class="k">olem_code_mode</span>({ code: \`
  <span class="k">const</span> fns = olem.astSearch(<span class="s">"pub fn $N($$$A) -&gt; Result&lt;$R&gt;"</span>, <span class="s">"rust"</span>, <span class="s">"src"</span>);
  <span class="k">const</span> hot = fns.slice(0, 5).map(f =&gt; ({
    fn: f.name,
    callers: olem.callers({ symbol: f.name }).length,
  }));
  <span class="k">return</span> hot.sort((a, b) =&gt; b.callers - a.callers);
\` })

<span class="m">QuickJS worker · heap 64 MB · managed 128 MB</span>
<span class="m">interrupt 500 ms · hard kill 650 ms · read-only SDK</span>
<span class="g">[{ fn: "settle_batch", callers: 3 }, { fn: "parse_row", callers: 2 }, …]</span>`,
};
function initFeatures() {
  const items = $$("#feature-list li");
  const set = (li) => {
    items.forEach((x) => x.classList.toggle("active", x === li));
    $("#feature-title").textContent = $("h3", li).textContent;
    $("#feature-code").innerHTML = FEATURE_CODE[li.dataset.feature];
  };
  let auto = reduceMotion ? 0 : setInterval(() => {
    const i = items.findIndex((x) => x.classList.contains("active"));
    set(items[(i + 1) % items.length]);
  }, 6000);
  const stop = () => (clearInterval(auto), (auto = 0));
  items.forEach((li) => {
    li.tabIndex = 0;
    li.addEventListener("click", () => (stop(), set(li)));
    li.addEventListener("focus", stop);
    li.addEventListener("keydown", (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), set(li)));
  });
  set(items[0]);
}

/* ---------------- Boot ---------------- */
async function main() {
  initChrome();
  reveal();
  let data;
  try {
    const res = await fetch("/data/bench.json", { cache: "no-cache" });
    if (!res.ok) throw new Error(res.status);
    data = await res.json();
  } catch (e) {
    $("#race-caption").textContent = "实测数据加载失败，请稍后刷新。";
    console.error(e);
    return;
  }
  initRace(data);
  renderStats(data);
  renderHeatmap(data);
  renderExplorer(data);
  renderHonest(data);
  renderSafety(data);
  renderHosts(data);
  renderEvolution(data);
  renderMethod(data);
  reveal();
}
main();
