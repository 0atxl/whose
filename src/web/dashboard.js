import {views, snapshot, filtered, recordRates, esc, icon, agentIcon, processIcon, sessionIcon, dot, duration, plural} from "./model.js";
import {inspector} from "./inspector.js";
import {Liveline} from "./liveline.js";

const $ = id => document.getElementById(id);
const dialog = $("inspector"), list = $("list"), search = $("q");
const compact = matchMedia("(max-width: 1000px)");
const dark = matchMedia("(prefers-color-scheme: dark)");
const themeKey = "whose-color-scheme";
const history = new Map();
const traffic = new Liveline();
// Keep the text label and a neutral glyph even if the browser cannot decode
// a locally installed icon. Image errors do not bubble.
document.addEventListener("error", event => {
  if (event.target.matches?.("img.app")) event.target.outerHTML = icon("terminal");
}, true);
const collapsed = new Set();
const expanded = new Set();
let model, view = "ports", selected, visible = [], lastOk = 0, failed = false;
let paused = false, resuming = false, inFlight = false, toastTimer, showInspector = true;
const defaults = name => ({
  query: "", scope: "all", launcher: "", timewait: false, order: Object.keys(views[name].order)[0]
});
let filters = defaults(view);

function theme(value) {
  const choice = ["light","dark"].includes(value) ? value : "system";
  document.documentElement.dataset.theme = choice;
  $("theme").value = choice;
  const isDark = choice === "dark" || (choice === "system" && dark.matches);
  $("theme-icon").setAttribute("href", isDark ? "#ico-sun" : "#ico-moon");
  traffic.restyle();
}

theme(document.documentElement.dataset.theme);
dark.addEventListener("change", () => theme($("theme").value));
window.addEventListener("storage", e => { if (e.key === themeKey) theme(e.newValue); });
$("theme").onchange = e => {
  const value = e.target.value;
  theme(value);
  try {
    if (value === "system") localStorage.removeItem(themeKey);
    else localStorage.setItem(themeKey, value);
  } catch {}
};

function toast(message) {
  clearTimeout(toastTimer);
  (dialog.matches(":modal") ? dialog : document.body).append($("toast"));
  $("toast").textContent = message;
  toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 2600);
}

function html(el, markup) {
  if (el._markup !== markup) {
    el.innerHTML = markup;
    el._markup = markup;
  }
}

function options(select, entries, value) {
  const signature = JSON.stringify(entries);
  if (select.dataset.options !== signature) {
    select.replaceChildren(...entries.map(([key, label]) => new Option(label, key)));
    select.dataset.options = signature;
  }
  select.value = value;
}

function navigation() {
  for (const [name, def] of Object.entries(views)) {
    let button = $("nav-" + name);
    if (!button) {
      button = document.createElement("button");
      button.id = "nav-" + name;
      button.onclick = () => go(name);
      $("navigation").append(button);
    }
    const count = model?.[name].length;
    const badge = count && ["ports","sweep"].includes(name) ? `<small class="badge ${name}">${count}</small>` : "";
    html(button, `${icon(name)}${def.title}${badge}`);
    if (name === view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  const agents = [...(model?.launchers || [])].sort(([a],[b]) => a.localeCompare(b));
  if (filters.launcher && !agents.some(([a]) => a === filters.launcher)) agents.push([filters.launcher, 0]);
  $("agents").hidden = !agents.length;
  const focused = document.activeElement.dataset.agent;
  html($("launchers"), agents.map(([name, count]) =>
    `<button data-agent="${esc(name)}" aria-pressed="${filters.launcher === name}">${agentIcon(name)}${esc(name)}<small>${count}</small></button>`
  ).join(""));
  if (focused) [...$("launchers").children].find(el => el.dataset.agent === focused)?.focus({preventScroll: true});
  options($("launcher"), [["", "All launchers"], ...agents.map(([name]) => [name,name])], filters.launcher);
  $("launcher").parentElement.hidden = view !== "ports" || !agents.length;
  $("timewait").parentElement.hidden = view !== "outbound";
  $("timewait").checked = filters.timewait;
  options($("order"), Object.entries(views[view].order), filters.order);
  options($("scope"), Object.entries(views[view].scope), filters.scope);
}

function activity(row) {
  const l = row.listen;
  if (row.shared) return dot("amber") + "Shared";
  if (row.candidate && view === "ports") return dot("amber") + (row.candidate.tier === "session" ? "Leftover" : "Idle candidate");
  if (l.protocol !== "tcp") return "UDP";
  if (l.idle_ms >= 60000) return "Idle " + esc(duration(l.idle_ms));
  if (l.active_clients) return dot("green") + plural(l.active_clients, "client");
  return l.idle_status === "no_clients" ? "No clients" : "—";
}

function cells(row) {
  const {listen, flow, proc, project} = row;
  if (view === "sessions") {
    return [sessionIcon(row) + esc(row.name), row.port_count, row.remote_count,
      !row.ended_at ? dot("green") + "Running" : row.leftover_port_count
        ? dot("amber") + plural(row.leftover_port_count, "leftover") : `Exit ${esc(row.exit_code ?? "—")}`];
  }
  const name = processIcon(row) + esc(row.name);
  if (flow) return [esc(flow.remote), name,
    (flow.state === "CLOSE_WAIT" ? dot("amber") : "") + esc(flow.state),
    flow.rtt_ms == null ? "—" : `${flow.rtt_ms.toFixed(1)} ms`];
  const exposure = listen.exposure === "loopback" ? "" :
    `<span class="warning" title="${esc(listen.warning)}" aria-label="Non-loopback">${icon("shield-alert")}</span>`;
  const port = `<strong>:${esc(listen.port)}</strong>${exposure}`;
  const owner = row.launcher ? agentIcon(row.launcher) + esc(row.launcher) : "—";
  const subtitle = row.shared ? `${listen.protocol.toUpperCase()} ${listen.local} · ${proc.pid ? "PID " + proc.pid : "uid " + listen.uid}`
    : filters.order !== "group" && project.repo ? `${project.repo} · ${project.branch}` : "";
  const process = subtitle ? `<span class="stack"><span>${name}</span><small>${esc(subtitle)}</small></span>` : name;
  return [port, process, view === "sweep" ? (row.candidate.tier === "session" ? "Session" : "Orphan") : owner, activity(row)];
}

function groups(rows, searching) {
  if (filters.order !== "group") return [{rows, open: true}];
  const result = new Map();
  for (const r of rows) {
    const project = r.kind === "project" ? r.project : null;
    const id = project ? "repo/" + project.label : r.kind;
    if (!result.has(id)) {
      const label = project?.repo || (r.kind === "unknown" ? "Unknown owners" : "System services");
      const open = searching || (!collapsed.has(id) && (project || expanded.has(id) || !rows.some(p => p.kind === "project")));
      result.set(id, {id, label, project, open: !!open, rows: []});
    }
    result.get(id).rows.push(r);
  }
  return [...result.values()];
}

// Keep the actual buttons in the document across polls, including the focused
// one. Only insert or move when order changes.
function renderRows(rows, searching) {
  const previous = new Map([...list.children].map(el => [el.dataset.key, el]));
  const focused = list.contains(document.activeElement) ? document.activeElement : null;
  let cursor = list.firstElementChild;
  visible = [];
  function button(key, cls, markup) {
    const el = previous.get(key) || document.createElement("button");
    previous.delete(key);
    el.className = cls;
    el.dataset.key = key;
    html(el, markup);
    if (el !== cursor) list.insertBefore(el, cursor);
    cursor = el.nextElementSibling;
    return el;
  }
  for (const group of groups(rows, searching)) {
    if (group.id) {
      const p = group.project;
      const suffix = p?.branch ? `<span class="branch">${icon("git-branch")}${esc(p.branch)}</span>` :
        `<small class="badge">${group.rows.length}</small>`;
      const el = button("group/" + group.id, "group",
        `${icon(group.open ? "chevron-down" : "chevron-right")}${icon("folder")}<b>${esc(group.label)}</b>${suffix}`);
      el.title = p?.worktree || group.label;
      el.setAttribute("aria-expanded", group.open);
      el.disabled = searching;
      el.onclick = () => {
        if (group.open) { collapsed.add(group.id); expanded.delete(group.id); }
        else { collapsed.delete(group.id); expanded.add(group.id); }
        render();
      };
    }
    if (!group.open) continue;
    for (const row of group.rows) {
      visible.push(row);
      const markup = cells(row).map(cell => `<span>${cell}</span>`).join("");
      const el = button(row.key, "row columns", markup);
      el.title = row.listen ? `${row.listen.protocol.toUpperCase()} ${row.listen.local} · ${row.name}` :
        row.flow ? `${row.flow.local} → ${row.flow.remote}` : row.name;
      el.onclick = () => select(row.key, true);
    }
  }
  for (const el of previous.values()) el.remove();
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = searching ? "No results match your filters." : ({
      ports: "No listening sockets found.",
      outbound: "No visible connections. Use Filter to include TIME_WAIT.",
      sessions: "No sessions recorded. Start one with whose run -- <command>.",
      sweep: "No cleanup candidates found."
    })[view];
    list.append(empty);
  }
  if (focused?.isConnected && document.activeElement !== focused) focused.focus({preventScroll:true});
}

function showDetails() {
  const row = visible.find(r => r.key === selected);
  for (const el of list.querySelectorAll(".row")) {
    const active = el.dataset.key === selected;
    el.setAttribute("aria-pressed", active);
    el.tabIndex = active || (!row && el.dataset.key === visible[0]?.key) ? 0 : -1;
  }
  $("inspect").hidden = dialog.open || !visible.length;
  if (!dialog.open) return traffic.detach();
  const body = $("details");
  const same = body.dataset.key === row?.key;
  const scroll = same ? dialog.scrollTop : 0;
  const open = same ? [...body.querySelectorAll("details")].map(el => el.open) : [];
  const focus = same && body.contains(document.activeElement) ? document.activeElement.outerHTML : "";
  const selection = window.getSelection();
  const enabled = !failed && !paused && !resuming;
  // A text selection may defer cosmetic updates, never a change in action scope.
  const scope = JSON.stringify([enabled, row?.shared, row?.candidate?.tier, row?.candidate?.session_id]);
  const defer = same && body.dataset.scope === scope && !selection.isCollapsed && body.contains(selection.anchorNode);
  if (!defer) {
    body.dataset.scope = scope;
    const {overview, extra = ""} = inspector(row, model, enabled);
    html($("overview"), overview);
    html($("extra"), extra);
    body.dataset.key = row?.key || "";
  }
  traffic.update(body.querySelector(".traffic"), history.get(row?.key), enabled);
  if (defer) return;
  body.querySelectorAll("details").forEach((el,i) => { el.open = !!open[i]; });
  if (focus) [...body.querySelectorAll("button, a, summary")].find(el => el.outerHTML === focus)?.focus({preventScroll:true});
  dialog.scrollTop = scroll;
}

function activeRow() {
  return list.querySelector('.row[aria-pressed="true"]');
}

function select(key, open) {
  selected = key;
  if (open && !dialog.open) {
    if (compact.matches) dialog.showModal();
    else { showInspector = true; dialog.show(); activeRow()?.focus({preventScroll:true}); }
  }
  showDetails();
  activeRow()?.scrollIntoView({block:"nearest"});
}

function closeInspector() {
  if (!compact.matches) showInspector = false;
  dialog.close();
  showDetails();
  (activeRow() || search).focus({preventScroll: true});
}

function layout() {
  if (dialog.open) dialog.close();
  if (!compact.matches && showInspector) dialog.show();
  showDetails();
}

function updateAlerts() {
  const notices = (model.warnings || []).filter(w => w.endsWith("data unavailable")).map(esc);
  for (const item of model.triage) {
    if (item.kind === "exposed" || item.kind === "close_wait") {
      notices.push(`<button data-alert="${esc(item.kind)}" title="${esc(item.detail)}">${icon("alert-triangle")}${esc(item.title)}${icon("chevron-right")}</button>`);
    }
  }
  if (view === "sweep") notices.push("Preview only. Shared port numbers are skipped.");
  html($("alerts"), notices.map(n => `<div>${n}</div>`).join(""));
}

function render(poll = false) {
  navigation();
  if (!model) return;
  const all = model[view];
  const rows = filtered(all, view, filters);
  const searching = !!(filters.query.trim() || filters.scope !== "all" || filters.launcher);
  $("summary").hidden = !searching && view !== "outbound";
  $("clear").hidden = !searching;
  $("count").textContent = `${rows.length} of ${all.length} ${view === "outbound" ? "flows" : view === "sweep" ? "candidates" : view}`
    + (filters.launcher ? ` · ${filters.launcher}` : "")
    + (filters.alertPorts ? " · Flagged ports" : filters.scope !== "all" ? ` · ${views[view].scope[filters.scope]}` : "");
  $("filter").classList.toggle("active", filters.scope !== "all" || !!filters.launcher || filters.timewait);
  updateAlerts();
  renderRows(rows, searching);
  if (selected && !visible.some(r => r.key === selected)) {
    // A vanished target cannot be silently replaced in an open inspector.
    selected = poll ? null : undefined;
    if (poll && dialog.open) toast("Selection disappeared. Choose a new row.");
  }
  if (selected === undefined || (!poll && !selected)) selected = visible[0]?.key;
  showDetails();
}

function go(name, changes = {}, key) {
  if (compact.matches && dialog.open) dialog.close();
  view = name;
  filters = {...defaults(view), ...changes};
  selected = key;
  document.title = views[view].title + " · Whose";
  $("title").textContent = views[view].title;
  document.body.dataset.view = view;
  $("columns").innerHTML = views[view].columns.map(title => `<span>${title}</span>`).join("");
  search.value = filters.query;
  search.placeholder = matchMedia("(max-width: 530px)").matches ? "Search " + view : views[view].placeholder;
  search.setAttribute("aria-label", "Search " + view);
  list.scrollTop = 0;
  render();
}

function applyFilters(changes) {
  if (changes.scope) delete filters.alertPorts;
  Object.assign(filters, changes);
  list.scrollTop = 0;
  render();
}

function menu(open) {
  $("filters").hidden = !open;
  $("filter").setAttribute("aria-expanded", open);
  if (open) $("order").focus();
}

$("filter").onclick = () => menu($("filters").hidden);
$("done").onclick = () => { menu(false); $("filter").focus(); };
document.addEventListener("click", e => {
  if (!e.target.closest("#filter,#filters")) menu(false);
});
for (const id of ["order", "scope", "launcher"]) $(id).onchange = e => applyFilters({[id]: e.target.value});
$("timewait").onchange = e => applyFilters({timewait:e.target.checked});
$("reset").onclick = () => { go(view); $("order").focus(); };
$("clear").onclick = () => { go(view); search.focus(); };
search.oninput = () => applyFilters({query: search.value});
$("launchers").onclick = e => {
  const agent = e.target.closest("[data-agent]")?.dataset.agent;
  if (agent) go("ports", {launcher: filters.launcher === agent ? "" : agent});
};
$("alerts").onclick = e => {
  const kind = e.target.closest("[data-alert]")?.dataset.alert;
  if (kind === "close_wait") go("outbound", {scope:"CLOSE_WAIT"});
  if (kind === "exposed") {
    const ports = model.triage.find(item => item.kind === kind)?.ports;
    go("ports", {scope:"exposed", alertPorts:ports});
  }
};
$("details").onclick = async e => {
  const button = e.target.closest("button");
  if (!button) return;
  const {copy, jump} = button.dataset;
  if (copy) {
    try {
      await navigator.clipboard.writeText(copy);
      toast("Copied to clipboard");
    } catch { toast("Clipboard unavailable. Select the text to copy it."); }
  }
  if (jump) {
    const dest = jump.startsWith("port/") ? "ports" : "outbound";
    go(dest, dest === "ports" ? {order:"port"} : {timewait:true}, jump);
    if (selected === jump) select(jump, true);
  }
};
$("close").onclick = closeInspector;
dialog.oncancel = e => { e.preventDefault(); closeInspector(); };
$("inspect").onclick = () => select(selected || visible[0]?.key, true);
compact.addEventListener("change", layout);
matchMedia("(max-width: 530px)").addEventListener("change", e => {
  search.placeholder = e.matches ? "Search " + view : views[view].placeholder;
});

document.addEventListener("keydown", e => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "Escape" && !$("filters").hidden) {
    e.preventDefault();
    $("done").click();
    return;
  }
  if (e.target.matches("select") || !$("filters").hidden) return;
  if (e.key === "Escape") {
    if (e.target === search && search.value) { search.value = ""; applyFilters({query:""}); }
    else if (dialog.open && (compact.matches || !search.value)) closeInspector();
    else if (search.value) { search.value = ""; applyFilters({query:""}); }
    return;
  }
  if (compact.matches && dialog.open) return;
  if (e.key === "/" && e.target !== search) {
    e.preventDefault(); search.select(); return;
  }
  if (e.target === search && !["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) return;
  if (e.key === "i") {
    if (dialog.open) closeInspector();
    else $("inspect").click();
    return;
  }
  if (!visible.length) return;
  if (e.key === "Enter" && e.target === search) {
    e.preventDefault();
    select(selected || visible[0].key, true);
    if (!compact.matches) activeRow()?.focus();
    return;
  }
  if (["ArrowDown","ArrowUp","j","k"].includes(e.key)) {
    e.preventDefault();
    const delta = ["j","ArrowDown"].includes(e.key) ? 1 : -1;
    const idx = visible.findIndex(r => r.key === selected);
    const next = idx < 0 || e.target === search ? 0 : Math.max(0, Math.min(visible.length - 1, idx + delta));
    select(visible[next].key, false);
    activeRow()?.focus({preventScroll:true});
  }
});

function status() {
  const age = duration(Date.now() - lastOk);
  const label = paused ? "Paused" : failed ? "Disconnected" : resuming || !lastOk ? "Connecting…" : "Live";
  const state = paused || failed;
  html($("status"), dot(state ? "amber" : "green") + label);
  $("status").title = model?.source || "";
  $("machine").title = model?.source || "";
  $("machine").classList.toggle("offline", state);
  $("notice").hidden = !state;
  $("error").textContent = (paused ? "Updates paused." : "Connection lost. Retrying.") +
    (lastOk ? ` Last sample ${age} ago.` : "");
  $("retry").textContent = paused ? "Resume" : "Retry";
  $("pause").title = paused ? "Resume live updates" : "Pause live updates";
  $("pause").setAttribute("aria-label", $("pause").title);
  html($("pause"), icon(paused ? "play" : "pause"));
}

async function refresh() {
  if (paused || inFlight) return;
  inFlight = true;
  try {
    const response = await fetch("/api/overview", {cache:"no-store", signal:AbortSignal.timeout(8000)});
    if (!response.ok) throw new Error(String(response.status));
    const data = await response.json();
    if (paused) return;
    model = snapshot(data);
    lastOk = Date.now();
    recordRates(history, model.ports, lastOk, resuming || failed);
    resuming = false;
    failed = false;
  } catch {
    failed = true;
  } finally {
    inFlight = false;
  }
  status();
  render(true);
}
$("pause").onclick = () => {
  paused = !paused;
  resuming = !paused;
  status();
  showDetails();
  if (!paused) refresh();
};
$("retry").onclick = () => paused ? $("pause").click() : refresh();
go(view);
layout();
if (!compact.matches) search.focus();
refresh();
setInterval(() => { status(); refresh(); }, 1000);
