import {bytes, duration, esc, icon, plural, processIcon, sessionIcon, agentIcon} from "./model.js";

function copy(label, value, primary = false) {
  return `<button class="${primary ? "primary" : ""}" data-copy="${esc(value)}">${icon("copy")}${esc(label)}</button>`;
}

function code(title, text, canCopy = false) {
  if (!text) return "";
  return `<section><h3>${esc(title)}${canCopy ? copy("Copy", text) : ""}</h3><pre>${esc(text)}</pre></section>`;
}

function fields(title, pairs) {
  const lines = pairs.filter(([, value]) => value != null && value !== "")
    .map(([label, value, mark = ""]) => `<dt>${esc(label)}</dt><dd>${mark}${esc(value)}</dd>`);
  return lines.length ? `<section><h3>${esc(title)}</h3><dl>${lines.join("")}</dl></section>` : "";
}

function notice(title, detail) {
  return `<div class="notice">${icon("clock")}<div><b>${esc(title)}</b>${esc(detail)}</div></div>`;
}

function related(row, model) {
  const {proc, flow} = row;
  if (!proc?.pid) return "";
  const links = (flow ? model.ports : model.outbound).filter(item => item.proc === proc);
  const env = proc.env.map(e => `${e.key}=${e.value}`).join("\n");
  return `<details><summary>Process details</summary>${fields("Process", [
      ["Protocol", (flow || row.listen).protocol.toUpperCase()],
      ["Clients", row.listen?.active_clients], ["Idle", row.listen?.idle_ms != null ? duration(row.listen.idle_ms) : null],
      ["Memory", proc.rss_bytes ? bytes(proc.rss_bytes) : null],
      ["Supervisor", proc.supervisor], ["Stop command", proc.stop],
      ["Working directory", proc.cwd], ["Ancestry", proc.ancestry.join(" → ")]
    ])}${code("Environment", env)}</details>` +
    (links.length ? `<details><summary>${flow ? "Listening ports" : "Outbound"} (${links.length})</summary>
      ${links.map(item => `<button class="related" data-jump="${esc(item.key)}">${esc(item.flow?.remote || item.listen.local)} ${icon("arrow-up-right")}</button>`).join("")}</details>` : "");
}

function sessionPanel(s, model, enabled) {
  const live = model.sweep.filter(r => r.candidate.session_id === s.id);
  const canCopy = enabled && /^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(s.id);
  return `<h3 class="identity">${sessionIcon(s)}${esc(s.name)}</h3>
    <p class="mono">${esc(s.id)}</p>
    ${canCopy ? copy("Copy inspect command", `whose session ${s.id}`, true) : ""}
    ${fields("Session", [["Status", s.ended_at ? `Exit ${s.exit_code ?? "unknown"}` : "Running"],
      ["Started", s.started_at], ["Ended", s.ended_at], ["Proxy", s.proxy_enabled ? "Enabled" : "Off"],
      ["Processes", s.process_count], ["Ports", s.port_count], ["Remotes", s.remote_count],
      ["Left at exit", s.ended_at ? s.leftover_port_count : null]])}
    ${live.length ? `<section><h3>Still listening</h3>${live.map(item =>
      `<button class="related" data-jump="${esc(item.key)}">${esc(item.listen.local)} ${icon("arrow-up-right")}</button>`).join("")}
      <p>Preview all candidates, including other sessions and idle servers.</p>
      ${enabled ? copy("Copy sweep preview", "whose sweep") : ""}</section>` : ""}`;
}

function cleanup(row) {
  const port = Number(row.listen.port);
  if (!row.proc.pid || !Number.isInteger(port) || port < 1 || port > 65535) return "";
  if (row.shared) return notice("Shared port", "Several bindings or owners use this number. Sweep will skip it.") +
    copy("Copy inspect command", `whose :${port}`);
  const command = `whose kill :${port} --dry-run`;
  const scope = `Preview all listeners on :${port} and their descendants.`;
  if (!row.candidate) return `<section>${copy("Copy dry-run command", command)}<p class="muted">${scope}</p></section>`;
  return `<section><h3>Cleanup preview</h3>
    <p>${scope}</p><pre>${command}</pre>
    ${copy("Copy dry-run command", command, true)}
    <p class="muted">Run in your terminal to preview. No signals sent.</p></section>`;
}

function candidateNotice(row) {
  if (!row.candidate) return "";
  if (row.candidate.tier !== "session") return notice("Idle candidate", row.candidate.reason);
  const elapsed = Date.now() - Date.parse(row.session?.ended_at);
  const age = elapsed >= 0 ? ` ${duration(elapsed)} ago` : "";
  return notice("Session ended", `The tracked session ended${age}. This server is still listening.`);
}

function endpointActions(row, enabled) {
  const {listen, proc} = row;
  const port = Number(listen.port);
  const local = /^127(\.\d{1,3}){3}$|^\[::1\]$/.test(listen.local.slice(0, listen.local.lastIndexOf(":")))
    ? listen.local.slice(0, listen.local.lastIndexOf(":")) : "localhost";
  const web = listen.protocol === "tcp" && ["loopback","wildcard","dual-stack"].includes(listen.exposure)
    && !["db","service"].includes(proc.runtime) && Number.isInteger(port) && port > 0 && port <= 65535;
  return `<div class="endpoint mono">${esc(listen.local)}
      <button class="plain" data-copy="${esc(listen.local)}" aria-label="Copy address">${icon("copy")}</button></div>
    ${enabled && proc.pid ? `<div class="actions">
      ${web ? `<a class="${row.candidate ? "" : "primary"}" href="http://${local}:${port}" target="_blank" rel="noopener noreferrer">Open localhost ${icon("arrow-up-right")}</a>` : ""}
      ${copy("Copy PID", proc.pid)}</div>` : ""}`;
}

// The two fragments surround a persistent traffic canvas. A change in uptime
// or client count should never replace the focused chart.
export function inspector(row, model, enabled) {
  if (!row) return {overview: `<p class="empty">Select a visible row to inspect it.</p>`};
  if (row.id) return {overview: sessionPanel(row, model, enabled)};
  const {proc, project, listen, launcher, flow} = row;
  const ownership = proc.pid ? [
    ["Project", project.repo], ["Branch", project.branch], ["Launcher", launcher, launcher && agentIcon(launcher)],
    ["PID", proc.pid], ["Uptime", proc.uptime], ["Supervisor", proc.supervisor],
    ["Clients", row.candidate ? listen?.active_clients : null]
  ] : [["Owner", listen?.owner_status || "Unknown"], ["UID", (listen || flow).uid]];
  const title = `<h3 class="identity">${processIcon(row)}<span>${esc(row.name)}</span>
    ${listen ? `<strong>:${esc(listen.port)}</strong>` : ""}</h3>`;
  if (flow) return {overview: title + fields("Connection", [
    ["Remote", flow.remote], ["Local", flow.local], ["State", flow.state],
    ["Latency", flow.rtt_ms == null ? "—" : `${flow.rtt_ms.toFixed(2)} ms`],
    ["Retransmits", flow.total_retrans ?? "—"], ["Received", bytes(flow.bytes_received)],
    ["Sent", bytes(flow.bytes_sent)], ["Acknowledged", bytes(flow.bytes_acked)], ["Idle", duration(flow.idle_ms)]
  ]) + fields("Ownership", ownership) + (proc.pid ? code("Command", proc.cmdline, true) : "") + related(row, model)};
  const overview = title + endpointActions(row, enabled) + candidateNotice(row)
    + (listen.warning ? notice("Non-loopback", listen.warning) : "")
    + fields("Ownership", ownership)
    + (row.candidate && enabled ? cleanup(row) : "");
  const extra = (proc.pid ? code("Command", proc.cmdline, true) : "")
    + (!row.candidate && enabled ? cleanup(row) : "")
    + related(row, model);
  return {overview, extra};
}
