import {bytes} from "./model.js";

const channels = ["rx", "tx"];
const inset = 8;
const lerp = (a, b, f) => a + (b - a) * f;
const rate = value => value == null ? "—" : bytes(value) + "/s";
const precise = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});

function timestamp(t) {
  const d = new Date(t);
  return [d.getHours(), d.getMinutes(), d.getSeconds()].map(n => String(n).padStart(2, "0")).join(":")
    + "." + String(d.getMilliseconds()).padStart(3, "0");
}

// Monotone cubic Hermite interpolation. Zero slope at a local extremum and
// the harmonic mean elsewhere keep the curve inside each measured interval.
function runs(points, key) {
  const result = [];
  let run;
  for (const point of points) {
    if (point[key] == null) {
      run = null;
      continue;
    }
    if (!run) {
      run = [];
      result.push(run);
    }
    const prev = run.at(-1);
    const slope = prev ? (point[key] - prev.value) / (point.t - prev.t) : 0;
    if (prev) {
      const a = prev.slope;
      prev.tangent = run.length === 1 ? slope : a * slope > 0 ? 2 * a * slope / (a + slope) : 0;
    }
    run.push({t: point.t, value: point[key], slope, tangent: slope});
  }
  return result;
}

// Split the just-arrived segment at the presentation time. The leading dot
// follows the same curve as the stroke and never travels past the last sample.
function trace(ctx, run, end, x, y) {
  let tip = run[0].value;
  ctx.beginPath();
  ctx.moveTo(x(run[0].t), y(tip));
  for (let i = 1; i < run.length; i++) {
    const a = run[i - 1], b = run[i];
    if (a.t >= end) break;
    const dt = b.t - a.t;
    const f = Math.min(1, (end - a.t) / dt);
    const u = a.value + dt * a.tangent / 3, v = b.value - dt * b.tangent / 3;
    const p = lerp(a.value, u, f), q = lerp(u, v, f), r = lerp(v, b.value, f);
    const s = lerp(p, q, f);
    tip = lerp(s, lerp(q, r, f), f);
    const dx = (x(b.t) - x(a.t)) * f / 3;
    const left = x(a.t);
    ctx.bezierCurveTo(left + dx, y(p), left + 2 * dx, y(s), left + 3 * dx, y(tip));
  }
  return tip;
}

function circle(ctx, x, y, radius, color, alpha = 1) {
  ctx.fillStyle = color;
  ctx.globalAlpha = alpha;
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, Math.PI * 2);
  ctx.fill();
  ctx.globalAlpha = 1;
}

export class Liveline {
  constructor() {
    this.root = document.createElement("div");
    this.root.innerHTML = `<h3>Traffic <span class="muted"></span></h3>
      <div class="rates"><span><i class="dot rx"></i> RX <b></b></span>
        <span><i class="dot tx"></i> TX <b></b></span></div>
      <canvas tabindex="0" role="slider" aria-label="Traffic history" aria-valuemin="0"
        aria-description="Use the left and right arrow keys to inspect samples. Escape returns to live rates."></canvas>
      <div class="timeline"><span></span><span></span></div>`;
    this.caption = this.root.querySelector("h3 span");
    this.labels = this.root.querySelectorAll(".rates b");
    this.axis = this.root.querySelectorAll(".timeline span");
    const canvas = this.canvas = this.root.querySelector("canvas");
    this.ctx = canvas.getContext("2d");
    this.motion = matchMedia("(prefers-reduced-motion: reduce)");
    this.motion.addEventListener("change", () => this.redraw());
    document.addEventListener("visibilitychange", () => this.redraw());
    new ResizeObserver(() => this.redraw()).observe(canvas);
    new IntersectionObserver(([entry]) => {
      this.visible = entry.isIntersecting;
      this.redraw();
    }).observe(canvas);

    canvas.onpointermove = canvas.onpointerdown = e => {
      if (!this.points || !this.span) return;
      const x = e.clientX - canvas.getBoundingClientRect().left;
      const t = this.right - this.span * (1 - (x - inset) / (this.width - 2 * inset));
      this.inspect(this.points.reduce((a, b) =>
        b.t <= this.right && Math.abs(t - b.t) <= Math.abs(t - a.t) ? b : a));
    };
    canvas.onpointerleave = e => { if (e.pointerType !== "touch") this.inspect(null); };
    canvas.onblur = canvas.onpointercancel = () => this.inspect(null);
    canvas.onkeydown = e => {
      if (!this.points || e.altKey || e.ctrlKey || e.metaKey) return;
      const i = this.points.indexOf(this.cursor || this.points.at(-1));
      const last = this.points.length - 1;
      switch (e.key) {
        case "ArrowLeft": this.inspect(this.points[Math.max(0, i - 1)]); break;
        case "ArrowRight": this.inspect(this.points[Math.min(last, i + 1)]); break;
        case "Home": this.inspect(this.points[0]); break;
        case "End": this.inspect(this.points[last]); break;
        case "Escape":
          if (!this.cursor) return;
          this.inspect(null);
          break;
        default: return;
      }
      e.preventDefault();
      e.stopPropagation();
    };
  }

  detach() {
    cancelAnimationFrame(this.frame);
    this.source = this.points = this.cursor = this.series = null;
    this.span = this.scale = 0;
  }

  update(slot, points, live) {
    slot.hidden = !points?.length;
    if (slot.hidden) {
      if (slot.firstChild) slot.replaceChildren();
      return this.detach();
    }
    const changed = points !== this.source;
    if (changed) this.detach();
    // The first counter snapshot establishes a baseline, not a hover target.
    const first = points.findIndex(p => p.rx != null || p.tx != null);
    if (first < 0) {
      this.detach();
      const last = points.at(-1);
      const message = last.recv == null && last.sent == null
        ? "Traffic counters unavailable" : "Waiting for a second sample…";
      slot.innerHTML = `<h3>Traffic</h3><span class="muted">${message}</span>`;
      return;
    }
    const mounted = this.root.parentNode === slot;
    if (!mounted) slot.replaceChildren(this.root);
    const last = points.at(-1);
    if (!this.points || this.latest !== last) {
      const now = performance.now();
      if (!this.points) this.origin = points[first].t;
      const continuous = this.points && this.live && live && last.t > this.latest.t
        && last.t - this.latest.t < 4000 && channels.some(k => last[k] != null && this.latest[k] != null);
      this.from = continuous ? this.presentation(now) : last.t;
      this.started = now;
      this.latest = last;
      this.source = points;
      this.points = points.slice(first);
      this.series = channels.map(key => runs(this.points, key));
      this.previousPeak = this.points.slice(0, -1).reduce((peak, p) => Math.max(peak, p.rx || 0, p.tx || 0), 0);
      this.peak = Math.max(this.previousPeak, last.rx || 0, last.tx || 0);
      if (!this.points.includes(this.cursor)) this.cursor = null;
    }
    this.live = live;
    this.readout();
    if (!mounted || changed) this.restyle();
    else this.redraw();
  }

  restyle() {
    if (!this.points) return;
    const color = selector => getComputedStyle(this.root.querySelector(selector)).color;
    this.colors = [color(".rx"), color(".tx")];
    this.guide = color(".timeline");
    this.redraw();
  }

  presentation(now) {
    // Reveal each measured interval over one poll period. If polling stalls
    // the trace stops at the sample instead of continuing at its last rate.
    return lerp(this.from, this.latest.t, Math.min(1, Math.max(0, now - this.started) / 1000));
  }

  inspect(point) {
    if (!this.points || this.cursor === point) return;
    if (point === this.latest) this.from = this.latest.t;
    this.cursor = point;
    this.readout();
    this.redraw();
  }

  readout() {
    const p = this.cursor || this.latest;
    this.caption.textContent = this.cursor ? timestamp(p.t) : `Peak ${rate(this.peak)}`;
    const labels = channels.map((key, i) => {
      const value = this.cursor && p[key] != null ? precise.format(p[key]) + " B/s" : rate(p[key]);
      this.labels[i].textContent = value;
      return key.toUpperCase() + " " + value;
    });
    this.canvas.setAttribute("aria-valuemax", this.points.length - 1);
    this.canvas.setAttribute("aria-valuenow", this.points.indexOf(p));
    this.canvas.setAttribute("aria-valuetext", [timestamp(p.t), ...labels].join(", "));
  }

  redraw() {
    cancelAnimationFrame(this.frame);
    if (!this.points || !this.visible || document.hidden || !this.canvas.isConnected) return;
    const {width, height} = this.canvas.getBoundingClientRect();
    if (width <= 2 * inset || height <= 2 * inset) return;
    const dpr = window.devicePixelRatio || 1;
    this.width = width;
    this.height = height;
    if (this.canvas.width !== Math.round(width * dpr) || this.canvas.height !== Math.round(height * dpr)) {
      this.canvas.width = Math.round(width * dpr);
      this.canvas.height = Math.round(height * dpr);
    }
    this.ctx.setTransform(this.canvas.width / width, 0, 0, this.canvas.height / height, 0, 0);
    this.draw(performance.now());
  }

  draw = now => {
    const {ctx, width, height, latest, cursor} = this;
    const animate = this.live && !this.motion.matches && now - this.started < 3500;
    if (!animate) this.from = latest.t;
    const right = this.right = this.presentation(now);
    // Once the 60s window fills, pruning an old sample must not change zoom.
    const span = this.span = Math.max(5000, Math.min(60000, right - this.origin));
    const bottom = height - inset;
    const x = t => width - inset - (right - t) / span * (width - 2 * inset);
    const elapsed = Math.max(0, now - (this.lastFrame ?? now));
    this.lastFrame = now;
    const target = Math.max(1, this.peak * 1.14);
    // Ease towards a new range, but never crop a spike already on screen.
    const alpha = animate && this.scale ? 1 - Math.exp(-elapsed / 230) : 1;
    const visiblePeak = right >= latest.t ? this.peak : this.previousPeak;
    this.scale = Math.max(1, visiblePeak, lerp(this.scale, target, alpha));
    const y = v => bottom - v / this.scale * (height - 2 * inset);
    const age = `−${Math.round(span / 1000)}s`;
    if (this.axis[0].textContent !== age) this.axis[0].textContent = age;
    const label = this.live ? "Latest" : timestamp(latest.t);
    if (this.axis[1].textContent !== label) this.axis[1].textContent = label;

    ctx.clearRect(0, 0, width, height);
    ctx.strokeStyle = this.guide;
    ctx.lineWidth = 1;
    ctx.globalAlpha = .22;
    ctx.beginPath();
    for (const level of [0, .5, 1]) {
      const line = Math.round(y(level * this.scale)) + .5;
      ctx.moveTo(inset, line);
      ctx.lineTo(width - inset, line);
    }
    ctx.stroke();
    ctx.globalAlpha = 1;

    const pulse = animate ? .5 + .5 * Math.sin(now * .004) : 0;
    for (const [i, runs] of this.series.entries()) {
      const color = this.colors[i];
      const gradient = ctx.createLinearGradient(0, inset, 0, bottom);
      gradient.addColorStop(0, color);
      gradient.addColorStop(1, "transparent");
      ctx.lineWidth = 1.85;
      ctx.lineCap = "round";
      ctx.strokeStyle = color;
      for (const run of runs) {
        const first = run[0], last = run.at(-1);
        if (first.t > right) continue;
        const value = trace(ctx, run, right, x, y);
        const tip = x(Math.min(last.t, right));
        ctx.stroke();
        ctx.lineTo(tip, bottom);
        ctx.lineTo(x(first.t), bottom);
        ctx.fillStyle = gradient;
        ctx.globalAlpha = .13;
        ctx.fill();
        ctx.globalAlpha = 1;
        if (!cursor && last.t === latest.t) {
          if (value > 0 && animate) circle(ctx, tip, y(value), 5 + pulse * 2, color, .11 + .09 * pulse);
          circle(ctx, tip, y(value), 3, color);
        } else if (run.length === 1) {
          circle(ctx, tip, y(value), 2, color);
        }
      }
    }
    if (cursor) {
      const cx = x(cursor.t);
      ctx.save();
      ctx.globalCompositeOperation = "destination-out";
      ctx.fillStyle = "rgba(0, 0, 0, .52)";
      ctx.fillRect(cx, 0, width - cx, height);
      ctx.restore();
      ctx.strokeStyle = this.guide;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx, inset);
      ctx.lineTo(cx, bottom);
      ctx.stroke();
      channels.forEach((key, i) => {
        if (cursor[key] != null) circle(ctx, cx, y(cursor[key]), 3.5, this.colors[i]);
      });
    }
    if (animate) this.frame = requestAnimationFrame(this.draw);
  };
}
