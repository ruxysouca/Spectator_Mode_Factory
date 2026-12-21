"""The operations dashboard served at GET /dashboard: one self-contained HTML page.

`page()` returns the document. Its styles and script are inline and it loads nothing from
anywhere else; it reads GET /summary and GET /exposures from the service that served it, with
the ops token typed into it. The token is kept in memory only.
"""
from __future__ import annotations

_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'">
<title>Exposure · fleet dashboard</title>
<link rel="icon" href="data:,">
<style>
:root {
  color-scheme: light;
  --page: #f9f9f9; --surface: #ffffff; --ink: #191919; --ink-2: #5c5c5c;
  --line: #e7e7e7; --edge: rgba(11,11,11,.12); --accent: #1b64be; --accent-ink: #ffffff;
  --critical: #dc3c3d; --serious: #f18a59; --calm: #8a8a8a;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --page: #0b0b0b; --surface: #191919; --ink: #efefef; --ink-2: #a6a6a6;
    --line: #303030; --edge: rgba(255,255,255,.14); --accent: #6aabf1; --accent-ink: #0b0b0b;
  }
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; background: var(--page); color: var(--ink);
  font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 1.5rem; margin: 0; }
h2 { font-size: 1.1rem; margin: 0; }
.sub { color: var(--ink-2); margin: 2px 0 20px; }
.card { background: var(--surface); border: 1px solid var(--edge); border-radius: 10px; }
form { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; padding: 14px; }
.field { flex: 1 1 260px; display: flex; flex-direction: column; gap: 4px; }
label { font-size: .85rem; color: var(--ink-2); }
input[type=text], select { font: inherit; color: inherit; background: var(--surface);
  border: 1px solid var(--edge); border-radius: 7px; padding: 8px 10px; min-height: 40px; }
input.masked { -webkit-text-security: disc; }
.show { display: flex; align-items: center; gap: 6px; min-height: 40px; }
button { font: inherit; min-height: 40px; padding: 8px 16px; border-radius: 7px; cursor: pointer;
  border: 1px solid var(--accent); background: var(--accent); color: var(--accent-ink); }
button.quiet { background: transparent; color: var(--accent); }
button:disabled { opacity: .45; cursor: default; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.alert { margin: 14px 0 0; padding: 12px 14px; border-radius: 10px;
  border: 1px solid var(--critical); border-left-width: 6px; background: var(--surface); }
.status { min-height: 1.45em; margin: 10px 2px; color: var(--ink-2); font-size: .9rem; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px;
  margin: 0 0 22px; padding: 0; }
.tile { padding: 12px 14px; }
.tile dt { color: var(--ink-2); font-size: .85rem; display: flex; align-items: center; gap: 6px; }
.tile dd { margin: 4px 0 0; font-size: 1.7rem; font-weight: 600; overflow-wrap: anywhere; }
.bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
  gap: 10px; margin-bottom: 10px; }
.bar .pick { display: flex; flex-direction: column; gap: 4px; }
.grid { overflow: hidden; }
.row { display: grid; gap: 4px 12px; padding: 10px 14px; border-top: 1px solid var(--line);
  grid-template-columns: minmax(0, 2fr) minmax(0, 1.6fr) minmax(0, 1.4fr) minmax(0, 1fr) 7.5rem;
  align-items: center; }
.row.head { border-top: 0; color: var(--ink-2); font-size: .82rem; }
.cell { min-width: 0; overflow-wrap: anywhere; }
.num { font-variant-numeric: tabular-nums; }
.minor { display: block; color: var(--ink-2); font-size: .8rem; }
.rows { min-height: 1px; }
.badge { display: inline-flex; align-items: center; gap: 7px; padding: 2px 10px 2px 8px;
  border-radius: 999px; border: 1px solid var(--edge); font-size: .85rem; }
.mark { width: 10px; height: 10px; flex: none; }
.mark.exploited { background: var(--critical); clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.mark.overdue { background: var(--serious); transform: rotate(45deg) scale(.85); }
.mark.open { border: 2px solid var(--calm); border-radius: 50%; }
.empty, .more { padding: 14px; color: var(--ink-2); margin: 0; border-top: 1px solid var(--line); }
.loading .grid { opacity: .6; }
@media (max-width: 720px) {
  .row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); padding: 12px 14px; }
  .row.head { display: none; }
  .cell::before { content: attr(data-label); display: block; color: var(--ink-2);
    font-size: .72rem; }
  .cell.wide { grid-column: 1 / -1; }
}
</style>
</head>
<body>
<main>
  <h1>Exposure</h1>
  <p class="sub">What the fleet runs, what is exposed, and what is running out of time.</p>

  <form class="card" id="access" autocomplete="off">
    <div class="field">
      <label for="token">Ops token</label>
      <input type="text" id="token" class="masked" data-testid="dashboard-token"
             autocomplete="off" autocapitalize="off" spellcheck="false">
    </div>
    <label class="show"><input type="checkbox" id="reveal"> Show token</label>
    <button type="submit" data-testid="dashboard-open">Open fleet</button>
    <button type="button" class="quiet" id="refresh" data-testid="dashboard-refresh" disabled>Refresh</button>
  </form>

  <div class="alert" role="alert" id="error" data-testid="dashboard-error" hidden></div>
  <p class="status" role="status" aria-live="polite" id="status">Enter the ops token to read the fleet.</p>

  <section id="fleet" aria-label="Fleet" hidden>
    <dl class="tiles">
      <div class="card tile"><dt>Day</dt><dd data-testid="summary-day"></dd></div>
      <div class="card tile"><dt>Open exposures</dt><dd data-testid="summary-open-exposures"></dd></div>
      <div class="card tile"><dt><span class="mark overdue" aria-hidden="true"></span>Overdue</dt><dd data-testid="summary-overdue"></dd></div>
      <div class="card tile"><dt><span class="mark exploited" aria-hidden="true"></span>Exploited, still open</dt><dd data-testid="summary-exploited-open"></dd></div>
      <div class="card tile"><dt>Risk</dt><dd data-testid="summary-risk"></dd></div>
    </dl>

    <div class="bar">
      <h2>Open exposures</h2>
      <div class="pick">
        <label for="ecosystem">Ecosystem</label>
        <select id="ecosystem" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </div>
    </div>

    <div class="card grid" role="table" aria-label="Open exposures">
      <div class="row head" role="row">
        <span role="columnheader">Deployment · advisory</span>
        <span role="columnheader">Package</span>
        <span role="columnheader">Running version</span>
        <span role="columnheader">Fix by day</span>
        <span role="columnheader">State</span>
      </div>
      <div class="rows" id="rows" role="rowgroup" data-testid="exposures"></div>
      <p class="empty" id="empty" hidden></p>
      <p class="more" id="more" hidden></p>
    </div>
  </section>
</main>
<script>
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const tile = (name) => document.querySelector(`[data-testid="summary-${name}"]`);
  const TILES = [["day", "day"], ["open-exposures", "open_exposures"], ["overdue", "overdue"],
                 ["exploited-open", "exploited_open"], ["risk", "risk"]];
  let token = null;      // the token of the last successful open
  let latest = 0;        // only the newest read may draw
  let shown = "";        // the ecosystem of the rows on screen

  class Denied extends Error {}

  async function read(path, bearer) {
    let headers;
    try {
      headers = new Headers({ Authorization: `Bearer ${bearer}` });
    } catch {
      throw new Denied();                      // text no header can carry is no token
    }
    const answer = await fetch(path, { headers, cache: "no-store" });
    if (answer.status === 401 || answer.status === 403) throw new Denied();
    if (!answer.ok) throw new Error(`the service answered ${answer.status}`);
    return answer.json();
  }

  function element(tag, className, text) {
    const made = document.createElement(tag);
    if (className) made.className = className;
    if (text !== undefined) made.textContent = text;
    return made;
  }

  function cell(label, testid, text, note, extra) {
    const box = element("div", `cell${extra ? ` ${extra}` : ""}`);
    box.setAttribute("role", "cell");
    box.dataset.label = label;
    const value = element("span", "", text);
    if (testid) value.dataset.testid = testid;
    box.append(value);
    if (note) box.append(element("span", "minor", note));
    return box;
  }

  function dueNote(left) {
    if (left < 0) return `${-left} ${left === -1 ? "day" : "days"} late`;
    if (left === 0) return "due today";
    return `in ${left} ${left === 1 ? "day" : "days"}`;
  }

  function row(exposure, day) {
    const id = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    const line = element("div", "row");
    line.setAttribute("role", "row");
    line.dataset.testid = id;
    const badge = element("span", "badge");
    const mark = element("span", `mark ${state}`);
    mark.setAttribute("aria-hidden", "true");
    const word = element("span", "", state);
    word.dataset.testid = `${id}-state`;
    badge.append(mark, word);
    const last = element("div", "cell");
    last.setAttribute("role", "cell");
    last.dataset.label = "State";
    last.append(badge);
    line.append(
      cell("Deployment · advisory", "", exposure.deployment_id, exposure.advisory_id, "wide"),
      cell("Package", `${id}-package`, `${exposure.ecosystem || "plain"} ${exposure.package}`),
      cell("Running version", `${id}-version`, exposure.version),
      cell("Fix by day", `${id}-due`, String(exposure.fix_by), dueNote(exposure.fix_by - day), "num"),
      last);
    return line;
  }

  function draw(summary, listed, ecosystem) {
    for (const [name, field] of TILES) tile(name).textContent = String(summary[field]);
    const rows = listed.exposures.slice(0, 50);
    $("rows").replaceChildren(...rows.map((exposure) => row(exposure, summary.day)));
    shown = ecosystem;
    const where = ecosystem ? ` in ${ecosystem}` : "";
    $("empty").textContent = `No open exposures${where}.`;
    $("empty").hidden = rows.length > 0;
    $("more").textContent = `Showing the first ${rows.length} open exposures${where}; there are more.`;
    $("more").hidden = !listed.has_more;
  }

  function close(message) {
    token = null;
    $("fleet").hidden = true;
    $("rows").replaceChildren();
    for (const [name] of TILES) tile(name).textContent = "";
    $("refresh").disabled = true;
    $("error").textContent = message;
    $("error").hidden = false;
    $("status").textContent = "";
  }

  async function load(bearer) {
    const mine = ++latest;
    const ecosystem = $("ecosystem").value;
    $("fleet").classList.add("loading");
    $("fleet").setAttribute("aria-busy", "true");
    $("status").textContent = "Reading the fleet…";
    if (ecosystem !== shown) {               // never show rows of another ecosystem
      $("rows").replaceChildren();
      $("empty").hidden = true;
      $("more").hidden = true;
    }
    try {
      const summary = await read("/summary", bearer);   // ops only, so it vouches for the token
      const query = ecosystem ? `&ecosystem=${encodeURIComponent(ecosystem)}` : "";
      const listed = await read(`/exposures?limit=50${query}`, bearer);
      if (mine !== latest) return;
      token = bearer;
      draw(summary, listed, ecosystem);
      $("error").hidden = true;
      $("fleet").hidden = false;
      $("refresh").disabled = false;
      $("status").textContent = `Read at ${new Date().toLocaleTimeString()}.`;
    } catch (problem) {
      if (mine !== latest) return;
      if (problem instanceof Denied) {
        close("That is not the ops token. Nothing from the fleet is shown.");
      } else {
        $("status").textContent = $("fleet").hidden
          ? "The fleet could not be read. Check the service and try again."
          : "The last read failed; the figures shown are from the read before it.";
      }
    } finally {
      if (mine === latest) {
        $("fleet").classList.remove("loading");
        $("fleet").removeAttribute("aria-busy");
      }
    }
  }

  $("access").addEventListener("submit", (event) => {
    event.preventDefault();
    token = null;
    shown = "";
    $("fleet").hidden = true;
    $("rows").replaceChildren();
    $("error").hidden = true;
    $("refresh").disabled = true;
    load($("token").value);
  });
  $("refresh").addEventListener("click", () => { if (token !== null) load(token); });
  $("ecosystem").addEventListener("change", () => { if (token !== null) load(token); });
  $("reveal").addEventListener("change", (event) => {
    $("token").classList.toggle("masked", !event.target.checked);
  });
})();
</script>
</body>
</html>
"""


def page() -> str:
    """The dashboard document, to be served as `text/html; charset=utf-8`."""
    return _PAGE
