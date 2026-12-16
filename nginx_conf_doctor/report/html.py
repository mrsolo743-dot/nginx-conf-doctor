"""Автономный интерактивный HTML-отчёт (без внешних зависимостей и сети)."""
from __future__ import annotations

import datetime as _dt
import json
from typing import Dict

from .. import __version__
from ..engine import Report
from ..findings import CATEGORIES, REGISTRY
from ..graph import build


def _payload(report: Report) -> Dict[str, object]:
    used = sorted({f.rule for f in report.findings})
    return {
        "version": __version__,
        "generated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "config": report.tree.main_file,
        "summary": report.summary(),
        "categories": CATEGORIES,
        "findings": [dict(f.to_dict(), id=i) for i, f in enumerate(report.findings)],
        "files": report.tree.files,
        "rules": {r: REGISTRY[r].to_dict() for r in used},
        "map": build(report.tree),
    }


def render_html(report: Report, title: str = "", **_: object) -> str:
    data = json.dumps(_payload(report), ensure_ascii=False)
    data = data.replace("</", "<\\/").replace("<!--", "<\\!--")
    page_title = title or f"nginx-conf-doctor — {report.tree.main_file}"
    page_title = (page_title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    return _TEMPLATE.replace("__TITLE__", page_title).replace("__DATA__", data)


_TEMPLATE = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--text:#1d2330;--muted:#667085;--line:#e4e7ec;--accent:#0b7a53;
--err:#d92d20;--err-bg:#fef3f2;--warn:#b54708;--warn-bg:#fffaeb;--info:#175cd3;--info-bg:#eff8ff;
--code:#f2f4f7;--mark:#fff3c4;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08)}
[data-theme=dark]{--bg:#0f1218;--panel:#171b24;--text:#e6e9ef;--muted:#98a2b3;--line:#283040;--accent:#3ccf91;
--err:#f97066;--err-bg:#2a1614;--warn:#fdb022;--warn-bg:#2a2112;--info:#84caff;--info-bg:#132133;
--code:#11151d;--mark:#3a3416;--shadow:none}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text)}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
header{background:var(--panel);border-bottom:1px solid var(--line);padding:18px 28px;display:flex;gap:24px;align-items:center;flex-wrap:wrap}
header h1{margin:0;font-size:20px}
header .meta{color:var(--muted);font-size:13px}
.grow{flex:1}
.score{display:flex;align-items:center;gap:12px}
.score svg{width:64px;height:64px}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{border:1px solid var(--line);border-radius:999px;padding:6px 12px;background:var(--panel);cursor:pointer;font-weight:600;color:var(--text)}
.chip[aria-pressed=false]{opacity:.45}
.chip.error{color:var(--err);border-color:var(--err)}
.chip.warning{color:var(--warn);border-color:var(--warn)}
.chip.info{color:var(--info);border-color:var(--info)}
button.ghost{background:none;border:1px solid var(--line);border-radius:8px;padding:6px 10px;color:var(--text);cursor:pointer}
nav{display:flex;gap:4px;padding:0 28px;background:var(--panel);border-bottom:1px solid var(--line)}
nav button{background:none;border:0;border-bottom:2px solid transparent;padding:12px 14px;font-size:14px;color:var(--muted);cursor:pointer}
nav button[aria-selected=true]{color:var(--text);border-bottom-color:var(--accent);font-weight:600}
main{padding:20px 28px;max-width:1280px;margin:0 auto}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px;align-items:center}
.toolbar input,.toolbar select{padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text);font-size:14px}
.toolbar input{min-width:260px}
.count{color:var(--muted)}
.cats{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-bottom:16px}
.cat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 12px;cursor:pointer;box-shadow:var(--shadow)}
.cat b{display:block;font-size:20px}
.cat.active{outline:2px solid var(--accent)}
.card{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:10px;box-shadow:var(--shadow)}
.card.error{border-left-color:var(--err)}.card.warning{border-left-color:var(--warn)}.card.info{border-left-color:var(--info)}
.card .top{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.pill{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;border-radius:6px;padding:2px 7px}
.pill.error{background:var(--err-bg);color:var(--err)}.pill.warning{background:var(--warn-bg);color:var(--warn)}.pill.info{background:var(--info-bg);color:var(--info)}
.rule{color:var(--muted)}
a.loc{color:var(--accent);text-decoration:none}
a.loc:hover{text-decoration:underline}
.msg{margin:6px 0 4px;font-weight:500}
.hint{color:var(--muted)}
pre.snip{background:var(--code);border-radius:8px;padding:8px 0;margin:8px 0 0;overflow:auto}
pre.snip span{display:block;padding:0 12px;white-space:pre}
pre.snip span.hl{background:var(--mark)}
pre.snip i{display:inline-block;width:42px;color:var(--muted);font-style:normal;user-select:none}
details.more{margin-top:8px}
details.more summary{cursor:pointer;color:var(--muted)}
.ex{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px}
.ex pre{background:var(--code);padding:8px 10px;border-radius:8px;margin:4px 0 0;white-space:pre-wrap}
.ex .bad h4{color:var(--err)}.ex .good h4{color:var(--accent)}
.ex h4{margin:0;font-size:12px}
.group-title{margin:18px 0 8px;font-size:15px}
.empty{padding:40px;text-align:center;color:var(--muted);background:var(--panel);border:1px dashed var(--line);border-radius:10px}
.files{display:grid;grid-template-columns:260px 1fr;gap:16px}
.flist{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:6px;align-self:start}
.flist button{display:flex;width:100%;justify-content:space-between;background:none;border:0;padding:8px 10px;border-radius:6px;color:var(--text);cursor:pointer;text-align:left;font-size:13px}
.flist button[aria-current=true]{background:var(--code);font-weight:600}
.src{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:auto}
.src .ln{display:flex;white-space:pre;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.src .ln .n{width:52px;text-align:right;padding-right:10px;color:var(--muted);user-select:none;flex:none;border-right:3px solid transparent}
.src .ln .t{padding-left:10px}
.src .ln.error .n{border-right-color:var(--err)}.src .ln.warning .n{border-right-color:var(--warn)}.src .ln.info .n{border-right-color:var(--info)}
.src .ln.target{background:var(--mark)}
.src .note{margin:2px 0 6px 62px;font-size:12.5px;padding:4px 10px;border-radius:6px}
.src .note.error{background:var(--err-bg);color:var(--err)}.src .note.warning{background:var(--warn-bg);color:var(--warn)}.src .note.info{background:var(--info-bg);color:var(--info)}
.servers{display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:14px}
.srv{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;box-shadow:var(--shadow)}
.srv h3{margin:0 0 4px;font-size:15px}
.badge{font-size:11px;border-radius:6px;padding:1px 6px;margin-left:6px;background:var(--code);color:var(--muted)}
.badge.https{background:var(--info-bg);color:var(--accent)}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{color:var(--muted);font-weight:600}
.ups{margin-top:18px}
footer{color:var(--muted);text-align:center;padding:24px;font-size:12px}
@media (max-width:800px){.files{grid-template-columns:1fr}.ex{grid-template-columns:1fr}.servers{grid-template-columns:1fr}header,main,nav{padding-left:14px;padding-right:14px}}
</style>
</head>
<body>
<header>
  <div class="score" id="score"></div>
  <div class="grow">
    <h1>nginx-conf-doctor</h1>
    <div class="meta" id="meta"></div>
  </div>
  <div class="chips" id="sevchips"></div>
  <button class="ghost" id="theme" title="Светлая/тёмная тема">Тема</button>
</header>
<nav role="tablist" id="tabs">
  <button role="tab" data-tab="findings" aria-selected="true">Находки</button>
  <button role="tab" data-tab="files" aria-selected="false">Файлы</button>
  <button role="tab" data-tab="map" aria-selected="false">Карта сайтов</button>
  <button role="tab" data-tab="rules" aria-selected="false">Правила</button>
</nav>
<main>
  <section id="tab-findings">
    <div class="cats" id="cats"></div>
    <div class="toolbar">
      <input id="q" type="search" placeholder="Поиск по сообщению, правилу, файлу…" aria-label="Поиск">
      <select id="file" aria-label="Файл"></select>
      <select id="group" aria-label="Группировка">
        <option value="none">Без группировки</option>
        <option value="file">По файлам</option>
        <option value="rule">По правилам</option>
      </select>
      <span class="count" id="count"></span>
    </div>
    <div id="list"></div>
  </section>
  <section id="tab-files" hidden>
    <div class="files"><div class="flist" id="flist"></div><div class="src" id="src"></div></div>
  </section>
  <section id="tab-map" hidden>
    <div class="servers" id="servers"></div>
    <div class="ups" id="ups"></div>
  </section>
  <section id="tab-rules" hidden><div id="rules"></div></section>
</main>
<footer id="foot"></footer>
<script id="data" type="application/json">__DATA__</script>
<script>
"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const SEV = {error: "ошибка", warning: "предупреждение", info: "замечание"};
const SEV_ORDER = {error: 0, warning: 1, info: 2};
const SEV_FORMS = {error: ["ошибка", "ошибки", "ошибок"], warning: ["предупреждение", "предупреждения", "предупреждений"], info: ["замечание", "замечания", "замечаний"]};
function plural(n, forms) {
  const m10 = n % 10, m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return forms[0];
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return forms[1];
  return forms[2];
}
const state = {sev: {error: true, warning: true, info: true}, cat: null, q: "", file: "", group: "none", curFile: null};
const $ = (id) => document.getElementById(id);
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
}
function lines(file) { return (D.files[file] || "").split("\n"); }

function renderHeader() {
  const s = D.summary, sc = s.score;
  const color = sc >= 90 ? "var(--accent)" : sc >= 60 ? "var(--warn)" : "var(--err)";
  const r = 26, c = 2 * Math.PI * r, off = c * (1 - sc / 100);
  $("score").innerHTML = '<svg viewBox="0 0 64 64" role="img" aria-label="Оценка ' + sc + ' из 100">' +
    '<circle cx="32" cy="32" r="' + r + '" fill="none" stroke="var(--line)" stroke-width="6"/>' +
    '<circle cx="32" cy="32" r="' + r + '" fill="none" stroke="' + color + '" stroke-width="6" stroke-linecap="round" ' +
    'stroke-dasharray="' + c.toFixed(2) + '" stroke-dashoffset="' + off.toFixed(2) + '" transform="rotate(-90 32 32)"/>' +
    '<text x="32" y="37" text-anchor="middle" font-size="16" font-weight="700" fill="var(--text)">' + sc + '</text></svg>' +
    '<div><b>Оценка</b><div class="meta">из 100</div></div>';
  $("meta").innerHTML = esc(D.config) + " · файлов: " + s.files + " · server: " + s.servers +
    " · контекст: " + esc(s.context) + (s.suppressed ? " · подавлено: " + s.suppressed : "") + " · " + esc(D.generated);
  $("sevchips").innerHTML = ["error", "warning", "info"].map((k) =>
    '<button class="chip ' + k + '" data-sev="' + k + '" aria-pressed="' + state.sev[k] + '">' +
    s.counts[k] + " " + plural(s.counts[k], SEV_FORMS[k]) + "</button>").join("");
  $("foot").textContent = "Сформировано nginx-conf-doctor " + D.version + " — без запуска nginx и без сети.";
}

function filtered() {
  const q = state.q.trim().toLowerCase();
  return D.findings.filter((f) => state.sev[f.severity] && (!state.cat || f.category === state.cat) &&
    (!state.file || f.file === state.file) &&
    (!q || (f.message + " " + f.rule + " " + f.file + " " + f.context).toLowerCase().includes(q)));
}

function snippet(f) {
  if (!f.line) return "";
  const ls = lines(f.file), from = Math.max(1, f.line - 2), to = Math.min(ls.length, f.line + 2);
  let out = '<pre class="snip">';
  for (let i = from; i <= to; i++) {
    out += '<span' + (i === f.line ? ' class="hl"' : "") + "><i>" + i + "</i>" + esc(ls[i - 1]) + "</span>";
  }
  return out + "</pre>";
}

function ruleDetails(id) {
  const r = D.rules[id];
  if (!r) return "";
  let ex = "";
  if (r.example_bad || r.example_good) {
    ex = '<div class="ex">' +
      (r.example_bad ? '<div class="bad"><h4>Плохо</h4><pre>' + esc(r.example_bad) + "</pre></div>" : "<div></div>") +
      (r.example_good ? '<div class="good"><h4>Хорошо</h4><pre>' + esc(r.example_good) + "</pre></div>" : "") + "</div>";
  }
  return '<details class="more"><summary>Почему это важно</summary><p>' + esc(r.description) + "</p>" + ex + "</details>";
}

function card(f) {
  return '<article class="card ' + f.severity + '" data-id="' + f.id + '">' +
    '<div class="top"><span class="pill ' + f.severity + '">' + SEV[f.severity] + "</span>" +
    '<a class="loc mono" href="#" data-file="' + esc(f.file) + '" data-line="' + f.line + '">' + esc(f.file) + ":" + f.line + "</a>" +
    '<span class="rule mono">' + esc(f.rule) + "</span></div>" +
    '<div class="msg">' + esc(f.message) + "</div>" +
    (f.hint ? '<div class="hint">→ ' + esc(f.hint) + "</div>" : "") + snippet(f) + ruleDetails(f.rule) + "</article>";
}

function renderCats() {
  const counts = {};
  D.findings.filter((f) => state.sev[f.severity]).forEach((f) => { counts[f.category] = (counts[f.category] || 0) + 1; });
  $("cats").innerHTML = Object.keys(D.categories).map((k) =>
    '<div class="cat' + (state.cat === k ? " active" : "") + '" data-cat="' + k + '" role="button" tabindex="0">' +
    "<b>" + (counts[k] || 0) + "</b>" + esc(D.categories[k]) + "</div>").join("");
}

function renderList() {
  const items = filtered().slice().sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  $("count").textContent = "Показано: " + items.length + " из " + D.findings.length;
  if (!items.length) {
    $("list").innerHTML = '<div class="empty">' + (D.findings.length ? "Нет находок под выбранные фильтры" : "Проблем не найдено ✓") + "</div>";
    return;
  }
  if (state.group === "none") { $("list").innerHTML = items.map(card).join(""); return; }
  const groups = new Map();
  items.forEach((f) => { const k = state.group === "file" ? f.file : f.rule; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(f); });
  let html = "";
  for (const [k, fs] of groups) {
    const title = state.group === "rule" && D.rules[k] ? k + " — " + D.rules[k].title : k;
    html += '<h2 class="group-title mono">' + esc(title) + " (" + fs.length + ")</h2>" + fs.map(card).join("");
  }
  $("list").innerHTML = html;
}

function renderFileSelect() {
  const files = Object.keys(D.files).sort();
  $("file").innerHTML = '<option value="">Все файлы</option>' + files.map((f) => '<option value="' + esc(f) + '">' + esc(f) + "</option>").join("");
}

function renderFiles(target) {
  const files = Object.keys(D.files).sort();
  if (!state.curFile) state.curFile = D.config in D.files ? D.config : files[0];
  const per = {};
  D.findings.forEach((f) => { per[f.file] = (per[f.file] || 0) + 1; });
  $("flist").innerHTML = files.map((f) => '<button data-f="' + esc(f) + '" aria-current="' + (f === state.curFile) + '"><span class="mono">' +
    esc(f) + "</span><span>" + (per[f] || "") + "</span></button>").join("");
  const byLine = {};
  D.findings.filter((f) => f.file === state.curFile).forEach((f) => { (byLine[f.line] = byLine[f.line] || []).push(f); });
  const ls = lines(state.curFile);
  let html = "";
  ls.forEach((t, i) => {
    const n = i + 1, fs = (byLine[n] || []).sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
    const cls = fs.length ? " " + fs[0].severity : "";
    html += '<div class="ln' + cls + (n === target ? " target" : "") + '" id="L' + n + '"><span class="n">' + n + '</span><span class="t">' + esc(t) + "</span></div>";
    fs.forEach((f) => { html += '<div class="note ' + f.severity + '"><b>' + esc(f.rule) + "</b>: " + esc(f.message) + "</div>"; });
  });
  $("src").innerHTML = html;
  if (target) { const el = $("L" + target); if (el) el.scrollIntoView({block: "center"}); }
}

function renderMap() {
  const m = D.map;
  if (!m.servers.length) { $("servers").innerHTML = '<div class="empty">Блоков server не найдено</div>'; }
  else $("servers").innerHTML = m.servers.map((s) => '<div class="srv"><h3 class="mono">' + esc(s.names.join(", ")) +
    (s.https ? '<span class="badge https">HTTPS</span>' : '<span class="badge">HTTP</span>') + "</h3>" +
    '<div class="meta mono">' + esc(s.listen.join(" · ")) + " · " + '<a class="loc" href="#" data-file="' + esc(s.file) + '" data-line="' + s.line + '">' + esc(s.file) + ":" + s.line + "</a>" +
    (s.root ? " · root " + esc(s.root) : "") + (s.server_handler ? " · весь server: " + esc(s.server_handler) : "") + "</div>" +
    (s.locations.length ? "<table><thead><tr><th>location</th><th>обработчик</th><th>цель</th></tr></thead><tbody>" +
      s.locations.map((l) => "<tr><td class=\"mono\">" + "&nbsp;&nbsp;".repeat(l.depth) + esc(l.match) + '</td><td>' + esc(l.handler) +
        "</td><td class=\"mono\">" + esc(l.target || "") + (l.upstream ? ' <span class="badge">upstream</span>' : "") + "</td></tr>").join("") +
      "</tbody></table>" : '<div class="meta">location нет</div>') + "</div>").join("");
  $("ups").innerHTML = m.upstreams.length ? "<h2 class=\"group-title\">Upstream</h2><table><thead><tr><th>имя</th><th>серверы</th><th>keepalive</th><th>где</th></tr></thead><tbody>" +
    m.upstreams.map((u) => '<tr><td class="mono">' + esc(u.name) + '</td><td class="mono">' + esc(u.servers.join(", ")) + "</td><td>" +
      (u.keepalive ? "да" : "нет") + '</td><td><a class="loc mono" href="#" data-file="' + esc(u.file) + '" data-line="' + u.line + '">' + esc(u.file) + ":" + u.line + "</a></td></tr>").join("") +
    "</tbody></table>" : "";
}

function renderRules() {
  const counts = {};
  D.findings.forEach((f) => { counts[f.rule] = (counts[f.rule] || 0) + 1; });
  const ids = Object.keys(D.rules).sort((a, b) => counts[b] - counts[a]);
  $("rules").innerHTML = ids.length ? "<table><thead><tr><th>Правило</th><th>Уровень</th><th>Категория</th><th>Находок</th><th>Как исправить</th></tr></thead><tbody>" +
    ids.map((id) => { const r = D.rules[id]; return '<tr><td><b class="mono">' + esc(id) + "</b><br>" + esc(r.title) + '</td><td><span class="pill ' + r.severity + '">' +
      SEV[r.severity] + "</span></td><td>" + esc(D.categories[r.category]) + "</td><td>" + counts[id] + "</td><td>" + esc(r.fix) + "</td></tr>"; }).join("") +
    "</tbody></table>" : '<div class="empty">Ни одно правило не сработало</div>';
}

function showTab(name) {
  document.querySelectorAll("#tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
  ["findings", "files", "map", "rules"].forEach((t) => { $("tab-" + t).hidden = t !== name; });
}

function openFile(file, line) {
  state.curFile = file; showTab("files"); renderFiles(line);
}

function refresh() { renderCats(); renderList(); }

document.addEventListener("click", (e) => {
  const chip = e.target.closest(".chip");
  if (chip) { const k = chip.dataset.sev; state.sev[k] = !state.sev[k]; chip.setAttribute("aria-pressed", String(state.sev[k])); refresh(); return; }
  const cat = e.target.closest(".cat");
  if (cat) { state.cat = state.cat === cat.dataset.cat ? null : cat.dataset.cat; refresh(); return; }
  const loc = e.target.closest("a.loc");
  if (loc) { e.preventDefault(); openFile(loc.dataset.file, Number(loc.dataset.line)); return; }
  const tab = e.target.closest("#tabs button");
  if (tab) { showTab(tab.dataset.tab); if (tab.dataset.tab === "files") renderFiles(); return; }
  const fb = e.target.closest("#flist button");
  if (fb) { state.curFile = fb.dataset.f; renderFiles(); }
});
document.addEventListener("keydown", (e) => {
  const cat = e.target.closest && e.target.closest(".cat");
  if (cat && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); cat.click(); }
});
$("q").addEventListener("input", (e) => { state.q = e.target.value; renderList(); });
$("file").addEventListener("change", (e) => { state.file = e.target.value; renderList(); });
$("group").addEventListener("change", (e) => { state.group = e.target.value; renderList(); });
$("theme").addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme !== "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  try { localStorage.setItem("ncd-theme", dark ? "dark" : "light"); } catch (err) { /* нет доступа к хранилищу */ }
});
(function initTheme() {
  let t = null;
  try { t = localStorage.getItem("ncd-theme"); } catch (err) { t = null; }
  if (!t && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) t = "dark";
  if (t) document.documentElement.dataset.theme = t;
})();
renderHeader(); renderFileSelect(); refresh(); renderMap(); renderRules();
</script>
</body>
</html>
"""
