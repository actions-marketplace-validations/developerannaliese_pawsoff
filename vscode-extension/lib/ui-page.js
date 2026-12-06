'use strict';

// PawsOff dashboard — session viewer.
// Served at pawsoff ui (browser) and inside VS Code as a webview panel.
// No external requests. No web fonts. No scripts from the internet.

function paw() {
  return '<svg class="paw" viewBox="0 0 24 24" fill="none"><ellipse cx="8.5" cy="6" rx="2.2" ry="2.7" fill="currentColor"/><ellipse cx="15.5" cy="6" rx="2.2" ry="2.7" fill="currentColor"/><ellipse cx="5" cy="11.5" rx="1.9" ry="2.4" fill="currentColor"/><ellipse cx="19" cy="11.5" rx="1.9" ry="2.4" fill="currentColor"/><path d="M12 11c-3.5 0-6 2.5-6 5.2 0 2.8 2.2 5.3 6 5.3s6-2.5 6-5.3C18 13.5 15.5 11 12 11Z" fill="currentColor"/></svg>';
}

function page({ token = '', webview = false, cspSource = '', nonce = '', root = '' } = {}) {
  const csp = webview
    ? `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${cspSource} 'unsafe-inline'; script-src 'nonce-${nonce}';">`
    : `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self';">`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${csp}
<title>PawsOff</title>
<style>
:root {
  --bg: #fff; --fg: #111; --muted: #666; --light: #999; --line: #e8e8e8; --soft: #f8f8f8;
  --accent: #6366F1; --accent2: #4F46E5; --accent-bg: #EEF2FF;
  --red: #DC2626; --red-bg: #FEF2F2; --amber: #D97706; --amber-bg: #FFFBEB; --green: #059669; --green-bg: #ECFDF5;
  --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f0f0f; --fg: #eee; --muted: #999; --light: #555; --line: #1e1e1e; --soft: #161616;
    --accent: #818CF8; --accent2: #A5B4FC; --accent-bg: #1e1b4b;
    --red: #F87171; --red-bg: #1f1010; --amber: #FBBF24; --amber-bg: #1a1708; --green: #34D399; --green-bg: #0a1f15;
    color-scheme: dark; }
}
* { box-sizing: border-box; margin: 0; }
html, body { height: 100%; }
body { background: var(--bg); color: var(--fg); font: 14px/1.6 var(--font); -webkit-font-smoothing: antialiased; }

/* Layout */
.app { display: grid; grid-template-columns: 240px 1fr; min-height: 100vh; }

/* Sidebar */
aside { background: var(--soft); border-right: 1px solid var(--line); display: flex; flex-direction: column; padding: 16px 12px; overflow: hidden; }
.logo { display: flex; align-items: center; gap: 8px; padding: 4px 8px 16px; border-bottom: 1px solid var(--line); margin-bottom: 12px; }
.logo .paw { width: 20px; height: 20px; }
.logo span { font-size: 15px; font-weight: 700; letter-spacing: -0.02em; }
.logo .repo { margin-left: auto; font-size: 11px; color: var(--light); font-weight: 400; }
.side-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .06em; color: var(--light); padding: 8px 8px 6px; }
.slist { list-style: none; padding: 0; flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 2px; }
.slist button { all: unset; width: 100%; padding: 8px 10px; border-radius: 6px; cursor: pointer; display: block; }
.slist button:hover { background: var(--line); }
.slist button[aria-current="true"] { background: var(--fg); color: var(--bg); }
.slist button[aria-current="true"] .s-meta { color: inherit; opacity: .6; }
.slist .s-title { font-size: 13px; font-weight: 600; }
.s-meta { font-size: 11px; color: var(--muted); }
.side-foot { padding: 12px 8px 0; border-top: 1px solid var(--line); margin-top: 12px; font-size: 11px; color: var(--light); display: flex; flex-direction: column; gap: 2px; }

/* Main */
main { padding: 28px 32px; overflow-y: auto; max-width: 780px; }

/* Header */
.header { margin-bottom: 24px; }
.header h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
.header .sub { font-size: 14px; color: var(--muted); margin-top: 4px; }
.header .sub b { color: var(--fg); font-weight: 600; }

/* Stats row */
.stats { display: flex; gap: 10px; margin-bottom: 24px; flex-wrap: wrap; }
.stat { padding: 6px 14px; border-radius: 6px; font-size: 13px; font-weight: 500; display: flex; align-items: center; gap: 6px; }
.stat b { font-weight: 700; font-variant-numeric: tabular-nums; }
.stat-accent { background: var(--accent-bg); color: var(--accent); }
.stat-red { background: var(--red-bg); color: var(--red); }
.stat-amber { background: var(--amber-bg); color: var(--amber); }
.stat-green { background: var(--green-bg); color: var(--green); }

/* Tabs */
.tabs { display: flex; gap: 0; border-bottom: 1px solid var(--line); margin-bottom: 20px; }
.tabs button { all: unset; cursor: pointer; padding: 10px 16px; font-size: 13px; font-weight: 600; color: var(--muted); border-bottom: 2px solid transparent; margin-bottom: -1px; }
.tabs button:hover { color: var(--fg); }
.tabs button[aria-selected="true"] { color: var(--fg); border-color: var(--fg); }

/* Tab description */
.tab-hint { font-size: 12px; color: var(--light); margin-bottom: 16px; }

/* Activity feed */
.feed { list-style: none; padding: 0; }
.feed li { display: grid; grid-template-columns: 3px 1fr auto; gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--line); align-items: start; }
.feed li:last-child { border-bottom: none; }
.bar { width: 3px; border-radius: 2px; margin-top: 4px; min-height: 16px; }
.bar-accent { background: var(--accent); } .bar-red { background: var(--red); } .bar-amber { background: var(--amber); } .bar-green { background: var(--green); }
.ev-text { font-size: 13px; line-height: 1.5; }
.ev-text code { font: 12px var(--mono); background: var(--soft); padding: 1px 5px; border-radius: 3px; }
.ev-time { font-size: 11px; color: var(--light); white-space: nowrap; font-variant-numeric: tabular-nums; }

/* Replacements table */
.map { list-style: none; padding: 0; }
.map li { display: grid; grid-template-columns: 80px 1fr auto; gap: 8px 12px; padding: 10px 0; border-bottom: 1px solid var(--line); align-items: baseline; font-size: 13px; }
.map li:last-child { border-bottom: none; }
.map-type { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .05em; color: var(--light); }
.map-pair { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; min-width: 0; }
.map-real { font-family: var(--mono); font-size: 12px; }
.map-real.shown { color: var(--amber); font-weight: 600; }
.map-arrow { color: var(--light); }
.map-fake { font-family: var(--mono); font-size: 12px; color: var(--accent); font-weight: 600; }
.map-files { grid-column: 2 / -1; font-size: 11px; color: var(--light); }
.map-reveal { all: unset; cursor: pointer; font-size: 12px; color: var(--accent); font-weight: 600; }
.map-reveal:hover { text-decoration: underline; }

/* Rules */
.rules { list-style: none; padding: 0; }
.rules li { display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--line); font-size: 13px; }
.rules li:last-child { border-bottom: none; }
.rules code { font: 12px var(--mono); background: var(--soft); padding: 2px 6px; border-radius: 3px; }
.rule-tag { font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 4px; text-transform: uppercase; letter-spacing: .03em; }
.rule-tag.hidden, .rule-tag.block { background: var(--red-bg); color: var(--red); }
.rule-tag.review, .rule-tag.warn { background: var(--amber-bg); color: var(--amber); }
.rule-tag.redact { background: var(--accent-bg); color: var(--accent); }
.rule-tag.allow { background: var(--soft); color: var(--light); }

.empty { color: var(--light); padding: 32px 0; text-align: center; font-size: 13px; }
.note { font-size: 12px; color: var(--light); margin-top: 16px; line-height: 1.5; }
[hidden] { display: none !important; }

/* Mobile: select instead of sidebar */
.mobile-pick { display: none; }
@media (max-width: 720px) {
  .app { grid-template-columns: 1fr; }
  aside { display: none; }
  .mobile-pick { display: block; margin-bottom: 16px; }
  .mobile-pick select { width: 100%; font: inherit; padding: 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--bg); color: var(--fg); }
  main { padding: 20px 16px; }
  .map li { grid-template-columns: 1fr auto; }
  .map-type { grid-column: 1 / -1; }
  .map-files { grid-column: 1 / -1; }
}

/* Footer */
.app-footer { grid-column: 1 / -1; border-top: 1px solid var(--line); padding: 14px 32px; display: flex; justify-content: space-between; font-size: 12px; color: var(--light); }
.app-footer a { color: var(--accent); text-decoration: none; }
.app-footer a:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="app">
  <aside>
    <div class="logo">${paw()}<span>PawsOff</span></div>
    <div class="side-label">Sessions</div>
    <ul class="slist" id="slist"></ul>
    <div class="side-foot"><span id="mode"></span><span id="logline"></span><span>Everything stays on this machine</span></div>
  </aside>
  <main>
    <div class="mobile-pick"><select id="spick" aria-label="Session"></select></div>
    <div class="header">
      <h1 id="title"></h1>
      <p class="sub" id="summary"></p>
    </div>
    <div class="stats" id="stats"></div>
    <div class="tabs" role="tablist">
      <button role="tab" aria-selected="true" data-tab="activity">Activity</button>
      <button role="tab" aria-selected="false" data-tab="saw">Replacements</button>
      <button role="tab" aria-selected="false" data-tab="rules">Policy</button>
    </div>
    <div data-panel="activity">
      <p class="tab-hint">Every time PawsOff blocks, redacts, or flags something.</p>
      <ul class="feed" id="feed"></ul>
    </div>
    <div data-panel="saw" hidden>
      <p class="tab-hint">Real values and what the AI saw instead. Click Reveal to see the original for 10 seconds.</p>
      <ul class="map" id="map"></ul>
    </div>
    <div data-panel="rules" hidden>
      <p class="tab-hint">Rules from your .pawsoff.yml. Edit the file to change them.</p>
      <ul class="rules" id="rules"></ul>
      <p class="note" id="lognote"></p>
    </div>
  </main>
</div>
<footer class="app-footer">
  <span>&copy; 2026 PawsOff &middot; Everything stays on your machine</span>
  <span><a href="https://mdkt.dev/pawsoff">Website</a> &middot; <a href="https://github.com/developerannaliese/pawsoff">GitHub</a></span>
</footer>
<script${nonce ? ` nonce="${nonce}"` : ''}>
(function () {
  var TOKEN = ${JSON.stringify(token)};
  var Q = ${JSON.stringify(root)} ? "?root=" + encodeURIComponent(${JSON.stringify(root)}) : "";
  var vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var state = null, current = null, tab = "activity", last = "", revealed = {}, pending = {};

  var LABEL = { EMAIL: "Email", PHONE: "Phone", TFN: "TFN", ABN: "ABN", MEDICARE: "Medicare", CARD: "Card", BSB: "BSB", ACCOUNT: "Account", ADDRESS: "Address", DOB: "DOB", NAME: "Name", SECRET: "Secret", PRIVATE_KEY: "Key", CONFIDENTIAL: "Confidential" };
  function plural(n, w) { return n + " " + w + (n === 1 ? "" : "s"); }
  function words(f) { return Object.keys(f || {}).map(function (k) { return plural(f[k], (LABEL[k] || k).toLowerCase()); }).join(", "); }
  function barClass(e) {
    if (e === "redacted" || e === "gateway_redacted") return "bar-accent";
    if (e === "blocked" || e === "read_blocked") return "bar-red";
    if (e === "asked" || e === "warned") return "bar-amber";
    return "bar-green";
  }
  function describe(e) {
    var f = e.path ? "<code>" + esc(e.path) + "</code>" : "";
    switch (e.event) {
      case "redacted": return "Replaced " + esc(words(e.found)) + " in " + f;
      case "gateway_redacted": return "Replaced " + esc(words(e.found)) + " in outgoing message";
      case "read_blocked": return "Blocked AI from reading " + f;
      case "blocked": return "Blocked AI edit to " + f;
      case "asked": return "Asked you to approve edit to " + f;
      case "warned": return "Flagged AI edit to " + f;
      case "edited": return "AI edited " + f;
      case "restored": return "Restored " + plural(e.count || 0, "real value") + " in " + f;
      case "gateway_restored": return "Restored " + plural(e.count || 0, "real value") + " in reply";
      default: return esc(e.event) + " " + f;
    }
  }
  function time(ts) { return new Date(ts).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); }
  function day(ts) {
    var d = new Date(ts), now = new Date();
    if (d.toDateString() === now.toDateString()) return "Today";
    var y = new Date(now); y.setDate(now.getDate() - 1);
    return d.toDateString() === y.toDateString() ? "Yesterday" : d.toLocaleDateString([], { day: "numeric", month: "short" });
  }
  function ago(ts) {
    var s = (Date.now() - new Date(ts).getTime()) / 1000;
    return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + "m" : s < 86400 ? Math.floor(s / 3600) + "h" : day(ts);
  }

  function render() {
    if (!state) return;
    var r = state.policy && state.policy.redact;
    $("mode").textContent = !r || !r.enabled ? "Redaction off" : r.mode === "fake" ? "Mode: realistic fakes" : "Mode: placeholders";
    $("logline").textContent = state.log.intact ? "Audit log intact (" + state.log.entries + " entries)" : "Audit log broken";

    var ss = state.sessions;
    if (!current || !ss.some(function (s) { return s.id === current; })) current = ss.length ? ss[0].id : null;
    $("slist").innerHTML = ss.length ? ss.map(function (s) {
      var n = s.stats.replaced + s.stats.readsBlocked + s.stats.editsBlocked + s.stats.asked;
      return '<li><button data-id="' + esc(s.id) + '" aria-current="' + (s.id === current) + '"><div class="s-title">' + esc(day(s.end)) + ", " + esc(time(s.start)) + '</div><div class="s-meta">' + n + " guarded" + (s.viaAgent ? " \u00b7 via proxy" : "") + "</div></button></li>";
    }).join("") : '<li class="empty">No sessions yet</li>';
    $("spick").innerHTML = ss.map(function (s) { return '<option value="' + esc(s.id) + '"' + (s.id === current ? " selected" : "") + ">" + esc(day(s.end) + " " + time(s.start)) + "</option>"; }).join("");

    var s = ss.find(function (x) { return x.id === current; });
    if (!s) {
      $("title").textContent = "No activity yet";
      $("summary").innerHTML = "Run <b>pawsoff run claude</b> to start a session.";
      $("stats").innerHTML = ""; $("feed").innerHTML = ""; $("map").innerHTML = "";
      return;
    }
    var title = s.id === "none" ? "Outside a session" : "Session " + s.short;
    $("title").textContent = title;
    var st = s.stats, parts = [];
    if (st.replaced) parts.push("replaced <b>" + st.replaced + "</b> values");
    if (st.readsBlocked + st.editsBlocked) parts.push("blocked <b>" + (st.readsBlocked + st.editsBlocked) + "</b> actions");
    if (st.restored) parts.push("restored <b>" + st.restored + "</b>");
    $("summary").innerHTML = parts.length ? parts.join(" &middot; ") + " &middot; " + esc(day(s.start)) + " " + esc(time(s.start)) + "\u2013" + esc(time(s.end)) : esc(day(s.start)) + " " + esc(time(s.start));

    var stat = function (cls, n, w) { return n ? '<div class="stat stat-' + cls + '"><b>' + n + "</b> " + w + "</div>" : ""; };
    $("stats").innerHTML = stat("accent", st.replaced, "replaced") + stat("green", st.restored, "restored") + stat("red", st.readsBlocked + st.editsBlocked, "blocked") + stat("amber", st.asked, "approvals");

    $("feed").innerHTML = s.events.length ? s.events.map(function (e) {
      return '<li><div class="bar ' + barClass(e.event) + '"></div><div class="ev-text">' + describe(e) + '</div><div class="ev-time">' + esc(ago(e.ts)) + "</div></li>";
    }).join("") : '<li class="empty">Nothing in this session yet.</li>';

    $("map").innerHTML = s.mapping.length ? s.mapping.map(function (m) {
      var shown = revealed[m.standIn];
      var can = m.label !== "PRIVATE_KEY" && m.label !== "SECRET";
      return '<li><div class="map-type">' + esc(LABEL[m.label] || m.label) + '</div><div class="map-pair"><span class="map-real' + (shown ? " shown" : "") + '">' + esc(shown || m.masked) + '</span><span class="map-arrow">\u2192</span><span class="map-fake">' + esc(m.standIn) + "</span></div>"
        + (can ? '<button class="map-reveal" data-s="' + esc(m.standIn) + '">' + (shown ? "Hide" : "Reveal") + "</button>" : "<span></span>")
        + (m.seenIn.length ? '<div class="map-files">' + esc(m.seenIn.join(", ")) + "</div>" : "") + "</li>";
    }).join("") : '<li class="empty">No replacements in this session.</li>';

    var rules = state.policy ? state.policy.rules : [];
    $("rules").innerHTML = state.policyError ? '<li class="empty">' + esc(state.policyError) + "</li>" : rules.length ? rules.map(function (ru) {
      var k = ru.ai_read === "block" ? "hidden" : ru.ai_read === "redact" ? "redact" : ru.ai_edit;
      var t = { hidden: "Hidden", redact: "Redact", block: "Block", review: "Review", warn: "Warn", allow: "Allow" }[k];
      return '<li><code>' + esc(ru.path) + '</code><span class="rule-tag ' + esc(k) + '">' + esc(t) + "</span></li>";
    }).join("") : '<li class="empty">No rules. Run pawsoff init.</li>';
    $("lognote").textContent = state.log.intact ? "Audit log is intact (" + state.log.entries + " entries). Each entry is hash-chained." : "Audit log is broken: " + (state.log.reason || "unknown");
  }

  function received(text) { if (text !== last) { last = text; state = JSON.parse(text); render(); } }
  function refresh() {
    if (vscode) { vscode.postMessage({ type: "state" }); return; }
    fetch("/api/state" + Q, { headers: { "x-pawsoff-token": TOKEN } }).then(function (r) { return r.text(); }).then(received).catch(function () {});
  }
  function askReveal(standIn) {
    if (vscode) { vscode.postMessage({ type: "reveal", standIn: standIn }); return; }
    fetch("/api/reveal" + Q, { method: "POST", headers: { "x-pawsoff-token": TOKEN, "content-type": "application/json" }, body: JSON.stringify({ standIn: standIn }) })
      .then(function (r) { return r.ok ? r.json() : null; }).then(function (j) { if (j) showRevealed(j.standIn, j.value); });
  }
  function showRevealed(standIn, value) {
    revealed[standIn] = value; render();
    clearTimeout(pending[standIn]);
    pending[standIn] = setTimeout(function () { delete revealed[standIn]; render(); }, 10000);
  }
  window.addEventListener("message", function (ev) {
    var m = ev.data || {};
    if (m.type === "state") received(m.json);
    if (m.type === "revealed") showRevealed(m.standIn, m.value);
    if (m.type === "focus" && m.session) { current = m.session; render(); }
  });
  $("slist").addEventListener("click", function (e) { var b = e.target.closest("button"); if (b) { current = b.dataset.id; render(); } });
  $("spick").addEventListener("change", function (e) { current = e.target.value; render(); });
  document.querySelector(".tabs").addEventListener("click", function (e) {
    var b = e.target.closest("button"); if (!b) return;
    tab = b.dataset.tab;
    document.querySelectorAll(".tabs button").forEach(function (x) { x.setAttribute("aria-selected", String(x === b)); });
    document.querySelectorAll("[data-panel]").forEach(function (p) { p.hidden = p.dataset.panel !== tab; });
  });
  $("map").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-s]"); if (!b) return;
    var s = b.dataset.s;
    if (revealed[s]) { delete revealed[s]; render(); } else askReveal(s);
  });
  refresh();
  setInterval(refresh, 2000);
})();
</script>
</body>
</html>`;
}

module.exports = { page };
