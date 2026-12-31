// Matrix boards. Reads docs/data/*.json and re-reads it every 30 seconds.
// Everything a submitter wrote is put on the page as text, never as markup.
(function () {
  "use strict";
  const RUNGS = ["file", "function", "line", "weakness", "input", "fix"];
  const $ = (s) => document.querySelector(s);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
  let state = { named: [], anon: [], meta: {} };

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("on", x === b));
    document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("on", p.id === b.dataset.tab));
  }));

  async function get(name) {
    const r = await fetch("data/" + name + "?t=" + Date.now(), { cache: "no-store" });
    if (!r.ok) throw new Error(name);
    return r.json();
  }

  function ago(iso) {
    if (!iso) return "never";
    const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 90) return Math.round(s) + "s ago";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    if (s < 172800) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " days ago";
  }

  function ladder(r) {
    const d = el("div", "ladder");
    RUNGS.forEach((k) => {
      const s = el("span"); s.title = k + ": " + Math.round(100 * ((r.rungs || {})[k] || 0)) + "%";
      const i = el("i"); i.style.height = (100 * ((r.rungs || {})[k] || 0)) + "%"; s.appendChild(i); d.appendChild(s);
    });
    return d;
  }

  function spark(points) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg"); svg.setAttribute("class", "spark"); svg.setAttribute("viewBox", "0 0 90 26");
    if (points.length < 2) return svg;
    const xs = points.map((_, i) => 4 + (82 * i) / (points.length - 1));
    const ys = points.map((p) => 22 - (18 * p) / 100);
    const path = document.createElementNS(ns, "polyline");
    path.setAttribute("points", xs.map((x, i) => x.toFixed(1) + "," + ys[i].toFixed(1)).join(" "));
    path.setAttribute("fill", "none"); path.setAttribute("stroke", "#45e0a0"); path.setAttribute("stroke-width", "2");
    svg.appendChild(path);
    return svg;
  }

  function bestPerScanner(entries) {
    const groups = {};
    entries.forEach((e) => { const k = e.login + "|" + e.scanner + "|" + (e.round || "open"); (groups[k] = groups[k] || []).push(e); });
    return Object.values(groups).map((g) => {
      g.sort((a, b) => Date.parse(a.first_scored || 0) - Date.parse(b.first_scored || 0));
      const best = g.reduce((a, b) => (b.score > a.score ? b : a));
      return Object.assign({}, best, { history: g.map((x) => x.score), versions: g.length });
    }).sort((a, b) => b.score - a.score);
  }

  function table(rows, named) {
    if (!rows.length) {
      const e = el("div", "empty", "No submissions yet. Open a pull request with your scanner's SARIF; SUBMITTING.md in the repository says how.");
      return e;
    }
    const t = el("table");
    const head = el("tr");
    ["#", "Scanner", named ? "Who" : null, "Score", "Precision", "Ladder", "False alarms", "Round", named ? "Versions" : null].filter(Boolean)
      .forEach((h, i) => { const th = el("th", i >= 6 ? "hide-sm" : "", h); head.appendChild(th); });
    t.appendChild(head);
    rows.forEach((r, i) => {
      const tr = el("tr", "row");
      tr.appendChild(el("td", "rank", String(i + 1)));
      const sc = el("td", "scanner", r.scanner || "unnamed"); sc.appendChild(el("small", "", r.version ? "v" + r.version : "")); tr.appendChild(sc);
      if (named) { const w = el("td", "who", r.display_name || r.login); w.appendChild(el("small", "", "@" + r.login)); tr.appendChild(w); }
      tr.appendChild(el("td", "score", (r.score || 0).toFixed(2)));
      tr.appendChild(el("td", "", ((r.precision || 0) * 100).toFixed(1) + "%"));
      const l = el("td"); l.appendChild(ladder(r)); tr.appendChild(l);
      tr.appendChild(el("td", "hide-sm", String(r.false_alarms || 0)));
      tr.appendChild(el("td", "hide-sm", r.round || "open"));
      if (named) { const s = el("td", "hide-sm"); s.appendChild(spark(r.history || [])); s.title = (r.versions || 1) + " versions"; tr.appendChild(s); }
      tr.addEventListener("click", () => detail(r, named));
      t.appendChild(tr);
    });
    return t;
  }

  function bars(title, obj, fmt) {
    const box = el("div", "bars"); box.appendChild(el("h3", "", title));
    Object.keys(obj || {}).forEach((k) => {
      const row = el("div"); row.appendChild(el("span", "", fmt ? fmt(k) : k));
      const v = obj[k]; const frac = Array.isArray(v) ? (v[1] ? v[0] / v[1] : 0) : v;
      const b = el("span", "bar"); const i = el("i"); i.style.width = (100 * frac) + "%"; b.appendChild(i); row.appendChild(b);
      row.appendChild(el("span", "", Array.isArray(v) ? v[0] + "/" + v[1] : Math.round(100 * v) + "%"));
      box.appendChild(row);
    });
    return box;
  }

  function detail(r, named) {
    const d = $("#detail"); d.replaceChildren();
    const c = el("button", "close", "Close"); c.addEventListener("click", () => d.classList.add("hidden")); d.appendChild(c);
    d.appendChild(el("h2", "", (r.scanner || "unnamed") + (r.version ? " v" + r.version : "")));
    if (named) d.appendChild(el("div", "note", (r.display_name || r.login) + " · @" + r.login));
    d.appendChild(el("div", "score", "Score " + (r.score || 0).toFixed(2) + " · " + (r.points || 0) + "/" + (r.max_points || 0) + " points"));
    d.appendChild(bars("The ladder", r.rungs));
    const g = el("div"); g.appendChild(el("h3", "", "By weakness")); const grid = el("div", "grid");
    Object.keys(r.by_cwe || {}).forEach((k) => {
      const v = r.by_cwe[k]; const cell = el("div", "cell"); cell.style.background = "rgba(69,224,160," + (0.08 + 0.6 * v).toFixed(2) + ")";
      cell.appendChild(el("b", "", Math.round(100 * v) + "%")); cell.appendChild(document.createTextNode(k)); grid.appendChild(cell);
    });
    g.appendChild(grid); d.appendChild(g);
    d.appendChild(bars("By bug depth (level)", r.by_level, (k) => "level " + k));
    d.appendChild(bars("Twin pairs told apart (decoy level)", r.pairs_told_apart, (k) => "level " + k));
    d.appendChild(bars("By track", r.by_track));
    if (r.calibration) d.appendChild(el("div", "note", "Calibration (Brier score, lower is better): " + r.calibration.brier));
    d.classList.remove("hidden");
  }

  async function refresh() {
    try {
      const [named, anon, meta] = await Promise.all([get("named.json"), get("anonymous.json"), get("meta.json")]);
      state = { named, anon, meta };
      $("#named-table").replaceChildren(table(bestPerScanner(named), true));
      $("#anon-table").replaceChildren(table(anon, false));
      $("#updated").textContent = "updated " + ago(meta.updated) + " · " + (meta.runs || 0) + " board runs";
      $("#dot").classList.add("on");
      $("#suite").textContent = "suite " + String(meta.suite || "").slice(0, 12) + ((meta.rounds || []).length ? " · " + meta.rounds.length + " mutation rounds" : "");
    } catch (e) {
      $("#updated").textContent = "board data not reachable";
      $("#dot").classList.remove("on");
    }
  }
  refresh();
  setInterval(refresh, 30000);
})();
