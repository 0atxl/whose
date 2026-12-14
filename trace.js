const examples = {
  ":3000": { process: "Next.js", pid: 16183, branch: "main", launcher: "Codex" },
  ":5173": { process: "Vite", pid: 28412, branch: "fix/checkout", launcher: "Claude Code" },
};
let port = ":3000";
const svg = document.querySelector("#route"),
  phone = matchMedia("(max-width:760px)"),
  reduce = matchMedia("(prefers-reduced-motion: reduce)");
const accent = "var(--accent)",
  ink = "var(--ink)",
  paper = "var(--paper)",
  soft = "var(--muted)";
const draw = (parent, tag, attrs, t = "") => {
  const el = document.createElementNS(svg.namespaceURI, tag);
  for (const k in attrs) el.setAttribute(k, attrs[k]);
  el.textContent = t;
  parent.append(el);
  return el;
};
// Draw the same family of curves in both layouts. On mobile the group
// rotates by 90 degrees while the labels stay upright.
function path(offset) {
  const a = 250 + offset,
    b = 180 + offset,
    c = 280 + 0.6 * offset,
    d = 150 + 1.3 * offset;
  return `M0 ${a} C200 ${a} 300 ${b} 470 ${b} S700 ${c} 820 ${c} S1000 ${d} 1100 ${d} H1200`;
}

let stroke, len, tip, markers, frame;
const distances = [];

// The path is monotone in x. Sample it once per layout so scrolling can
// look up distance along the curve without a geometry search each frame.
function distanceAt(x) {
  const index = Math.floor(x);
  const fraction = x - index;
  return distances[index] + fraction * ((distances[index + 1] ?? len) - distances[index]);
}

function samplePath() {
  let previous = { x: 0, distance: 0 };
  let x = 0;
  for (let i = 1; i <= 300; i++) {
    const distance = (len * i) / 300;
    const point = stroke.getPointAtLength(distance);
    while (x <= point.x) {
      const fraction = (x - previous.x) / (point.x - previous.x);
      distances[x++] = previous.distance + fraction * (distance - previous.distance);
    }
    previous = { x: point.x, distance };
  }
  distances[1200] = len;
}

function build() {
  const example = examples[port];
  const p = phone.matches;
  svg.replaceChildren();
  svg.setAttribute("viewBox", p ? "0 0 440 1200" : "0 0 1200 440");
  const group = draw(svg, "g", { transform: p ? "translate(440 0) rotate(90)" : "" });
  for (let i = -5; i <= 6; i++)
    draw(group, "path", {
      d: path(16 * i),
      fill: "none",
      stroke: i ? ink : accent,
      opacity: i ? 0.16 + (6 - Math.abs(i)) * 0.015 : 0.22,
      "stroke-width": i ? 0.8 : 1.5,
      "stroke-dasharray": i && i % 3 === 0 ? "2 4" : "none",
    });
  const stops = [120, 470, 820, 1100];
  for (const x of stops)
    draw(group, "line", {
      x1: x,
      x2: x,
      y1: 30,
      y2: 410,
      stroke: "var(--line)",
      "stroke-width": 0.7,
    });
  stroke = draw(group, "path", { d: path(0), fill: "none", stroke: accent, "stroke-width": 2.4 });
  len = stroke.getTotalLength();
  samplePath();
  stroke.setAttribute("stroke-dasharray", len + " " + len);
  markers = stops.map((x, i) => {
    const dist = distanceAt(x),
      pos = stroke.getPointAtLength(dist),
      y = pos.y;
    const ring = draw(group, "circle", {
      cx: x,
      cy: y,
      r: i ? 6 : 8,
      fill: paper,
      stroke: accent,
      "stroke-width": 2.4,
    });
    const dot = draw(group, "circle", { cx: x, cy: y, r: 3, fill: accent });
    const left = i === 3;
    const tx = (p ? 440 - y : x) + (left ? -16 : 16),
      ty = p ? x + 5 : y - 18;
    const attrs = {
      x: tx,
      y: ty,
      "text-anchor": left ? "end" : "start",
      "font-size": p ? 18 : 17,
      "font-family": i ? "inherit" : "monospace",
      fill: ink,
      "paint-order": "stroke",
      stroke: paper,
      "stroke-width": 5,
      "stroke-linejoin": "round",
    };
    draw(
      svg,
      "text",
      { ...attrs, "font-weight": 600 },
      [port, example.process, "storefront / " + example.branch, example.launcher][i],
    );
    draw(
      svg,
      "text",
      {
        ...attrs,
        y: ty - 19,
        "font-family": "monospace",
        "font-size": p ? 13 : 12,
        "letter-spacing": ".06em",
        fill: soft,
      },
      ["TCP LISTENER", "PID " + example.pid, "WORKTREE · BRANCH", "LAUNCHER"][i],
    );
    return { ring, dot, dist };
  });
  tip = draw(group, "g", {});
  draw(tip, "circle", { r: 12, fill: accent, opacity: 0.12 });
  draw(tip, "circle", { r: 5, fill: accent, stroke: paper, "stroke-width": 1.6 });
  paint();
}
function paint() {
  frame = 0;
  const rect = svg.getBoundingClientRect();
  const height = window.innerHeight;
  // Keep the leading dot near the middle of the phone as the page moves.
  // On desktop let the whole horizontal diagram pass through the viewport.
  const start = phone.matches ? height * 0.51 : height * 0.79;
  const end = phone.matches ? height * 0.51 : height * 0.37;
  const progress = (start - rect.top) / (rect.height + start - end);
  const fraction =
    reduce.matches || document.documentElement.scrollHeight <= height
      ? 1
      : Math.max(0, Math.min(1, progress));
  const d = phone.matches ? distanceAt(fraction * 1200) : len * fraction;
  if (stroke.getAttribute("stroke-dashoffset") === String(len - d)) return;
  const pos = stroke.getPointAtLength(d);
  stroke.setAttribute("stroke-dashoffset", len - d);
  tip.setAttribute("transform", "translate(" + pos.x + " " + pos.y + ")");
  tip.style.display = d > 0 && d < len ? "" : "none";
  for (const m of markers) {
    const on = d >= m.dist;
    m.ring.setAttribute("opacity", on ? 1 : 0.52);
    m.dot.setAttribute("opacity", on ? 1 : 0);
  }
}
function update() {
  if (!frame) frame = requestAnimationFrame(paint);
}
const ports = document.querySelector(".ports");
ports.hidden = false;
for (const button of ports.querySelectorAll("button")) {
  button.addEventListener("click", () => {
    port = button.textContent.trim();
    const example = examples[port];
    for (const item of ports.children) item.setAttribute("aria-pressed", item === button);
    document.querySelector("#number").textContent = port.slice(1);
    document.querySelector("#port").textContent = port;
    document.querySelector("#process").textContent = example.process + " · PID " + example.pid;
    document.querySelector("#branch").textContent = "storefront / " + example.branch;
    document.querySelector("#launcher").textContent = example.launcher;
    const number = port.slice(1);
    document.querySelector("#target-port").textContent = number;
    for (const [id, command] of Object.entries({
      outbound: `whose outbound --pid ${example.pid}`,
      cleanup: `whose kill ${port} --dry-run`,
      "try-port": `whose ${port}`,
    })) {
      const code = document.getElementById(id);
      code.textContent = command;
      code.nextElementSibling.setAttribute("aria-label", "Copy " + command);
    }
    const description = `${example.process} on port ${number}, storefront / ${example.branch}, started by ${example.launcher}.`;
    svg.setAttribute("aria-label", description);
    document.querySelector("picture source").srcset = "whose-phone-" + port.slice(1) + ".png";
    const preview = document.querySelector("picture img");
    preview.src = "whose-desktop-" + port.slice(1) + ".png";
    preview.alt = "Whose dashboard showing " + description;
    build();
  });
}
build();
phone.onchange = build;
reduce.onchange = update;
addEventListener("resize", update);
addEventListener("scroll", update, { passive: true });
document.fonts.ready.then(update);

for (const code of document.querySelectorAll("pre code")) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Copy";
  button.setAttribute("aria-label", "Copy " + code.textContent);
  button.setAttribute("aria-live", "polite");
  let reset;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected";
    }
    clearTimeout(reset);
    reset = setTimeout(() => (button.textContent = "Copy"), 1800);
  });
  code.after(button);
}
