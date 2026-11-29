import { useEffect, useMemo, useRef, useState } from "react";
import { cssVar, fmt } from "../format";
import { useThemeSignal } from "../useTheme";
import Help from "./Help";

// Zero-fill quiet seconds, bucket long spans, and pad the time domain.
function entriesOf(raw: Array<[number, number]>): Array<[number, number]> {
  if (raw.length < 2) return raw;
  const span = raw[raw.length - 1][0] - raw[0][0];
  if (span > 1 && span <= 3600) {
    const known = new Map(raw);
    const out: Array<[number, number]> = [];
    for (let t = raw[0][0]; t <= raw[raw.length - 1][0]; t++) {
      out.push([t, known.get(t) || 0]);
    }
    return out;
  }
  if (span > 3600) {
    const B = Math.ceil(span / 600);      // ~600 points maximum
    const buckets = new Map<number, number>();
    for (const [t, n] of raw) {
      const b = raw[0][0] + Math.floor((t - raw[0][0]) / B) * B;
      buckets.set(b, (buckets.get(b) || 0) + n);
    }
    return [...buckets.entries()].sort((a, b) => a[0] - b[0]);
  }
  return raw;
}

function summaryOf(timeline: Record<string, number>) {
  const raw = Object.entries(timeline)
    .map(([s, n]) => [Number(s), Number(n)] as [number, number])
    .filter(([t, n]) => Number.isFinite(t) && Number.isFinite(n))
    .sort((a, b) => a[0] - b[0]);
  const entries = entriesOf(raw);
  const span = raw.length ? Math.max(0, raw[raw.length - 1][0] - raw[0][0]) : 0;
  return {
    total: entries.reduce((sum, [, n]) => sum + n, 0),
    peak: entries.reduce((top, [, n]) => Math.max(top, n), 0),
    span,
    barSeconds: span > 3600 ? Math.ceil(span / 600) : 1,
  };
}

export default function TimelineChart({ timeline }: {
  timeline: Record<string, number>;
}) {
  const cv = useRef<HTMLCanvasElement | null>(null);
  const theme = useThemeSignal();
  const [viewport, setViewport] = useState(0);
  const summary = useMemo(() => summaryOf(timeline), [timeline]);
  const bucketed = summary.barSeconds > 1;

  useEffect(() => {
    const onResize = () => setViewport((v) => v + 1);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    const el = cv.current;
    if (!el) return;
    const dpr = window.devicePixelRatio || 1;
    const W = el.clientWidth || Number(el.getAttribute("width"));
    const H = el.clientHeight || Number(el.getAttribute("height"));
    el.width = Math.round(W * dpr);
    el.height = Math.round(H * dpr);
    const ctx = el.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw(ctx, W, H, timeline);
  }, [timeline, theme, viewport]);

  return (
    <section className="card chartcard">
      <div className="card-head">
        <div>
          <b>Alert Timeline</b>
          {" "}<Help about="Alert Timeline">Alerts per capture-second across the replay,
            zero-filled so bursts read as spikes against quiet seconds.</Help>
          <p className="muted small">
            {bucketed
              ? `one bar ≈ ${summary.barSeconds}s · green cap = peak`
              : "one bar per capture-second · green cap = peak"}
          </p>
        </div>
        <div className="legend">
          <span><i className="lg lg--alerts" />Alerts</span>
          <span><i className="lg lg--peak" />{bucketed ? "Peak bucket" : "Peak second"}</span>
        </div>
      </div>
      {summary.total > 0 && (
        <div className="timeline-facts">
          <span><b>{fmt(summary.total)}</b> alerts</span>
          <span>peak <b>{fmt(summary.peak)}</b> / {bucketed ? "bucket" : "sec"}</span>
          <span><b>{fmt(summary.span)}s</b> window</span>
        </div>
      )}
      <canvas
        ref={cv}
        width={900}
        height={250}
        role="img"
        aria-label={`Alert timeline: ${fmt(summary.total)} alerts across ${fmt(summary.span)} seconds, with a peak of ${fmt(summary.peak)} alerts per ${bucketed ? `~${summary.barSeconds} seconds` : "second"}.`}
      />
    </section>
  );
}

function draw(
  ctx: CanvasRenderingContext2D, W: number, H: number,
  timeline: Record<string, number>,
) {
  const grid = cssVar("--chart-grid"), sub = cssVar("--chart-sub");
  const accent = cssVar("--chart-accent"), peak = cssVar("--chart-peak");
  ctx.clearRect(0, 0, W, H);
  const pad = { l: 54, r: 16, t: 28, b: 42 };

  const raw = Object.entries(timeline)
    .map(([s, n]) => [Number(s), n] as [number, number])
    .filter(([t, n]) => Number.isFinite(t) && Number.isFinite(n))
    .sort((a, b) => a[0] - b[0]);
  if (!raw.length) {
    ctx.fillStyle = sub;
    ctx.font = "500 11px ui-monospace,Consolas,monospace";
    ctx.textAlign = "center";
    ctx.fillText("no alerts yet", W / 2, H / 2 - 5);
    ctx.font = "400 9px ui-monospace,Consolas,monospace";
    ctx.fillText("the timeline fills as alerts fire", W / 2, H / 2 + 12);
    return;
  }

  const rawSpan = raw[raw.length - 1][0] - raw[0][0];
  const barSeconds = rawSpan > 3600 ? Math.ceil(rawSpan / 600) : 1;
  const entries = entriesOf(raw);
  const peakValue = Math.max(1, ...entries.map((e) => e[1]));
  const t0 = entries[0][0];
  const t1 = Math.max(entries[entries.length - 1][0], t0 + 1);
  const padT = Math.max(1, (t1 - t0) * 0.04);
  const d0 = t0 - padT, d1 = t1 + padT;
  const x = (t: number) => pad.l + ((t - d0) / (d1 - d0)) * (W - pad.l - pad.r);

  // Integer-only ticks: alert counts are whole numbers.
  const step = peakValue <= 4 ? 1 : Math.ceil(peakValue / 4);
  const top = Math.ceil(peakValue / step) * step;
  const base = H - pad.b;
  const y = (n: number) => pad.t + (1 - n / top) * (base - pad.t);
  const plotW = W - pad.l - pad.r;

  ctx.strokeStyle = grid;
  ctx.lineWidth = 1;
  ctx.font = "500 9px ui-monospace,Consolas,monospace";
  ctx.textAlign = "right";
  for (let v = 0; v <= top; v += step) {
    const gy = y(v);
    ctx.beginPath(); ctx.moveTo(pad.l, gy); ctx.lineTo(W - pad.r, gy); ctx.stroke();
    ctx.fillStyle = sub;
    ctx.fillText(String(v), pad.l - 8, gy + 3);
  }

  // The zero line is the anchor for every bar, so make it slightly stronger.
  ctx.strokeStyle = sub;
  ctx.globalAlpha = 0.35;
  ctx.beginPath(); ctx.moveTo(pad.l, base); ctx.lineTo(W - pad.r, base); ctx.stroke();
  ctx.globalAlpha = 1;

  // Units live on the axis, not in a separate legend.
  ctx.save();
  ctx.translate(12, pad.t + (base - pad.t) / 2);
  ctx.rotate(-Math.PI / 2);
  ctx.fillStyle = sub;
  ctx.font = "500 8px ui-monospace,Consolas,monospace";
  ctx.textAlign = "center";
  ctx.fillText(barSeconds > 1 ? "ALERTS / BUCKET" : "ALERTS / SEC", 0, 0);
  ctx.restore();

  const slot = plotW / Math.max(1, entries.length);
  const bw = Math.max(2, Math.min(24, slot * 0.62));
  for (const [t, n] of entries) {
    if (n <= 0) continue;
    const isPeak = n === peakValue;
    const by = y(n);
    const height = Math.max(3, base - by);
    ctx.fillStyle = accent;
    ctx.fillRect(x(t) - bw / 2, base - height, bw, height);
    if (isPeak) {
      // A green cap marks the busiest bar(s) without turning the whole bar into a second series.
      ctx.fillStyle = peak;
      ctx.fillRect(x(t) - bw / 2, base - height, bw, Math.min(4, height));
    }
  }

  // Count labels make the bar height legible without guessing the grid.
  if (slot >= 15) {
    ctx.font = "600 10px ui-monospace,Consolas,monospace";
    ctx.textAlign = "center";
    for (const [t, n] of entries) {
      if (n <= 0) continue;
      ctx.fillStyle = n === peakValue ? peak : accent;
      ctx.fillText(String(n), x(t), Math.max(pad.t - 3, y(n) - 8));
    }
  }

  // Time ticks at readable whole-second intervals.
  const span = t1 - t0;
  const rough = span / 4;
  const mag = 10 ** Math.floor(Math.log10(Math.max(1, rough)));
  const nice = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= rough) || 10 * mag;
  const tickStep = Math.max(1, nice);
  ctx.fillStyle = sub;
  ctx.font = "500 9px ui-monospace,Consolas,monospace";
  ctx.textAlign = "center";
  for (let tick = 0; tick <= span + 1e-9; tick += tickStep) {
    const t = t0 + tick;
    ctx.fillText(`+${Math.round(tick)}s`, x(t), base + 18);
  }
  ctx.fillStyle = sub;
  ctx.font = "500 8px ui-monospace,Consolas,monospace";
  ctx.fillText("CAPTURE SECONDS", pad.l + plotW / 2, H - 7);
}
