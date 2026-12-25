import { useId, useState } from 'react';
import { BandShape, BAND_LABEL } from './BandShape';
import type { Band } from '@/lib/band';
import type { BandTrendPoint } from '@/api/types';

/*
 * Charts of the overview and the application pages (docs/13 §6, docs/16 D93, D247). Colour is risk: a mark is coloured only by its risk
 * band, and the band is always named next to it with its shape, because the band colours are too close to tell
 * apart by colour alone (critical/high in dark mode). Everything else is ink. Each chart has its numbers as text
 * or in a table, so nothing depends on seeing the marks.
 */

export const OPEN_BANDS = ['critical', 'high', 'medium', 'low'] as const;
export type ChartBand = (typeof OPEN_BANDS)[number];

const BAND_VAR: Record<ChartBand, string> = {
  critical: 'var(--band-critical)',
  high: 'var(--band-high)',
  medium: 'var(--band-medium)',
  low: 'var(--band-low)',
};

/**
 * The open findings of one application as one bar, worst band first, on a scale shared by every row so the rows
 * compare. Segments are separated by a 2 px gap; each names itself on hover. The row's text gives the counts.
 */
export function BandMixBar({ open, max, label }: { open: Record<ChartBand, number>; max: number; label: string }) {
  const W = 200;
  const H = 8;
  const GAP = 2;
  const total = OPEN_BANDS.reduce((n, b) => n + (open[b] ?? 0), 0);
  if (total === 0 || max <= 0) return <svg width="100%" height={H} aria-hidden="true" />;
  const present = OPEN_BANDS.filter((b) => (open[b] ?? 0) > 0);
  const widths = present.map((b) => Math.max(2, ((open[b] ?? 0) / max) * W));
  const segs = present.map((b, i) => ({ band: b, w: widths[i]!, x: widths.slice(0, i).reduce((n, w) => n + w + GAP, 0) }));
  return (
    <svg viewBox={`0 0 ${W + GAP * 4} ${H}`} preserveAspectRatio="none" className="block h-2 w-full" role="img" aria-label={label}>
      {segs.map((s, i) => {
        const last = i === segs.length - 1;
        const w = Math.max(1, s.w);
        // the data end of the bar is rounded; the start stays square on the baseline
        const r = last ? Math.min(3, w / 2) : 0;
        const d = `M${s.x} 0H${s.x + w - r}${r ? `Q${s.x + w} 0 ${s.x + w} ${r}V${H - r}Q${s.x + w} ${H} ${s.x + w - r} ${H}` : `V${H}`}H${s.x}Z`;
        return (
          <path key={s.band} d={d} fill={BAND_VAR[s.band]}>
            <title>{`${open[s.band]} ${s.band}`}</title>
          </path>
        );
      })}
    </svg>
  );
}

function dayLabel(day: string): string {
  const d = new Date(`${day}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? day : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

function changeText(from: number, to: number): string {
  const d = to - from;
  if (d === 0) return 'no change';
  return d > 0 ? `up ${d}` : `down ${-d}`;
}

/**
 * Open findings per day, one small panel per band (small multiples instead of four coloured lines on one plot,
 * which the band colours cannot keep apart). The panels share the day axis and the hover: pointing at a day in
 * any panel shows that day in all four, read out in one line above them. Each panel has its own scale, written
 * as its peak, so a band with few findings still shows its shape. Arrow keys move the day when the chart has focus.
 */
export function BandTrendPanels({ points, days }: { points: BandTrendPoint[]; days: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const captionId = useId();
  const n = points.length;
  const last = n > 0 ? points[n - 1]! : undefined;
  const first = n > 0 ? points[0]! : undefined;
  const at = hover !== null && hover < n ? points[hover]! : undefined;

  if (!last || !first) return null;
  const caption = at
    ? `${dayLabel(at.day)}: ${at.critical} critical, ${at.high} high, ${at.medium} medium, ${at.low} low open.`
    : `Today: ${last.critical} critical, ${last.high} high, ${last.medium} medium, ${last.low} low open. Point at a day to read it.`;

  const move = (e: React.PointerEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    setHover(Math.round(f * (n - 1)));
  };

  return (
    <figure
      className="m-0"
      tabIndex={0}
      aria-describedby={captionId}
      aria-label={`Open findings by band over the last ${days} days`}
      onKeyDown={(e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          const cur = hover ?? n - 1;
          setHover(Math.min(n - 1, Math.max(0, cur + (e.key === 'ArrowRight' ? 1 : -1))));
        } else if (e.key === 'Escape') setHover(null);
      }}
      onBlur={() => setHover(null)}
    >
      <figcaption id={captionId} aria-live="polite" className="mb-2 min-h-5 text-15 text-ink tnum">
        {caption}
      </figcaption>
      <div className="grid grid-cols-1 gap-x-6 gap-y-4 tablet:grid-cols-2">
        {OPEN_BANDS.map((b) => (
          <TrendPanel key={b} band={b} points={points} hover={hover} onMove={move} onLeave={() => setHover(null)} from={first[b]} to={last[b]} />
        ))}
      </div>
      <div className="mt-1 flex justify-between text-14 text-ink-2 tnum" aria-hidden="true">
        <span>{dayLabel(first.day)}</span>
        <span>{dayLabel(last.day)}</span>
      </div>
      <details className="mt-2 text-14">
        <summary className="cursor-pointer text-ink-2">Show the numbers</summary>
        <div className="max-h-64 overflow-auto">
          <table className="mt-1 text-14 tnum">
            <thead>
              <tr>
                <th className="pe-4 text-start font-medium">Day</th>
                {OPEN_BANDS.map((b) => (
                  <th key={b} className="ps-3 text-end font-medium">{BAND_LABEL[b]}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {points.map((p) => (
                <tr key={p.day}>
                  <td className="pe-4">{p.day}</td>
                  {OPEN_BANDS.map((b) => (
                    <td key={b} className="ps-3 text-end">{p[b]}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

function TrendPanel({
  band,
  points,
  hover,
  onMove,
  onLeave,
  from,
  to,
}: {
  band: ChartBand;
  points: BandTrendPoint[];
  hover: number | null;
  onMove: (e: React.PointerEvent<SVGSVGElement>) => void;
  onLeave: () => void;
  from: number;
  to: number;
}) {
  const n = points.length;
  return (
    <LinePanel
      heading={
        <>
          <BandShape band={band as Band} size={12} />
          <span className="font-medium">{BAND_LABEL[band as Band]}</span>
        </>
      }
      values={points.map((p) => p[band])}
      places={points.map((_, i) => (n === 1 ? 1 : i / (n - 1)))}
      stroke={BAND_VAR[band]}
      change={changeText(from, to)}
      hover={hover}
      onMove={onMove}
      onLeave={onLeave}
    />
  );
}

/**
 * One small line: its name, today's value, the change and the peak above the plot. places are where the values stand
 * on the shared axis, from 0 to 1. A null value is a day that was not counted: the line breaks there.
 */
function LinePanel({
  heading,
  values,
  places,
  stroke,
  change,
  hover,
  onMove,
  onLeave,
}: {
  heading: React.ReactNode;
  values: (number | null)[];
  places: number[];
  stroke: string;
  change: string;
  hover: number | null;
  onMove: (e: React.PointerEvent<SVGSVGElement>) => void;
  onLeave: () => void;
}) {
  const W = 320;
  const H = 64;
  const PAD = 4;
  const known = values.filter((v) => v !== null);
  const peak = Math.max(0, ...known);
  const max = Math.max(1, peak);
  const x = (i: number) => (places[i] ?? 0) * W;
  const y = (v: number) => H - PAD - (v / max) * (H - PAD * 2);
  const path = values
    .map((v, i) => (v === null ? '' : `${i === 0 || values[i - 1] === null ? 'M' : 'L'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`))
    .filter(Boolean)
    .join(' ');
  const today = values[values.length - 1];
  // A line needs two days; a value alone is shown as its point.
  const at = hover ?? (known.length === 1 ? values.findIndex((v) => v !== null) : null);
  const value = at !== null ? values[at] : undefined;
  return (
    <div>
      <div className="flex items-baseline gap-2 text-15">
        {heading}
        <span className="text-16 font-semibold tnum">{today ?? 'not counted'}</span>
        <span className="text-14 text-ink-2">{change}</span>
        <span className="ms-auto text-14 text-ink-2 tnum">peak {peak}</span>
      </div>
      <div className="relative mt-1">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          className="block h-16 w-full touch-none"
          aria-hidden="true"
          onPointerMove={onMove}
          onPointerLeave={onLeave}
        >
          <line x1="0" y1={H - 0.5} x2={W} y2={H - 0.5} stroke="var(--rule)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
          <path d={path} fill="none" stroke={stroke} strokeWidth="2" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
          {hover !== null && value !== undefined && (
            <line x1={x(hover)} y1="0" x2={x(hover)} y2={H} stroke="var(--ink-2)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
          )}
        </svg>
        {at !== null && value !== undefined && value !== null && (
          // the marker is HTML so the stretched plot does not squash it into an ellipse
          <span
            aria-hidden="true"
            className="pointer-events-none absolute size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full ring-2 ring-surface"
            style={{ left: `${(x(at) / W) * 100}%`, top: `${(y(value) / H) * 100}%`, background: stroke }}
          />
        )}
      </div>
    </div>
  );
}

export interface CountSeries {
  key: string;
  label: string;
  /** One value for each day; null when it was not counted that day. */
  values: (number | null)[];
}

/**
 * Counts per day as small multiples, each with its own scale, in ink: they are amounts and not risk, so they have no
 * risk colour. The days stand at their dates, so a day that was not counted leaves its gap. Hover and the arrow keys
 * move one day in every panel together, as in BandTrendPanels.
 */
export function CountTrendPanels({ days, series, label }: { days: string[]; series: CountSeries[]; label: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const captionId = useId();
  const n = days.length;
  if (n === 0) return null;
  const time = days.map((d) => Date.parse(`${d}T00:00:00Z`));
  const span = time[n - 1]! - time[0]!;
  const places = time.map((v) => (span > 0 ? (v - time[0]!) / span : 1));
  const at = hover !== null && hover < n ? hover : n - 1;
  const say = (v: number | null | undefined) => (v === null || v === undefined ? 'not counted' : String(v));
  const caption = `${hover === null ? 'Latest' : dayLabel(days[at]!)}: ${series.map((s) => `${s.label.toLowerCase()} ${say(s.values[at])}`).join(', ')}.`;
  const move = (e: React.PointerEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    setHover(places.reduce((best, p, i) => (Math.abs(p - f) < Math.abs(places[best]! - f) ? i : best), 0));
  };
  return (
    <figure
      className="m-0"
      tabIndex={0}
      aria-describedby={captionId}
      aria-label={label}
      onKeyDown={(e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          setHover(Math.min(n - 1, Math.max(0, (hover ?? n - 1) + (e.key === 'ArrowRight' ? 1 : -1))));
        } else if (e.key === 'Escape') setHover(null);
      }}
      onBlur={() => setHover(null)}
    >
      <figcaption id={captionId} aria-live="polite" className="mb-2 min-h-5 text-15 text-ink tnum">
        {caption}
      </figcaption>
      <div className={`grid grid-cols-1 gap-x-6 gap-y-4 ${series.length > 1 ? 'tablet:grid-cols-2' : ''}`}>
        {series.map((s) => {
          const known = s.values.filter((v) => v !== null);
          return (
            <LinePanel
              key={s.key}
              heading={<span className="font-medium">{s.label}</span>}
              values={s.values}
              places={places}
              stroke="var(--ink)"
              change={known.length > 1 ? changeText(known[0]!, known[known.length - 1]!) : ''}
              hover={hover}
              onMove={move}
              onLeave={() => setHover(null)}
            />
          );
        })}
      </div>
      {n > 1 && (
        <div className="mt-1 flex justify-between text-14 text-ink-2 tnum" aria-hidden="true">
          <span>{dayLabel(days[0]!)}</span>
          <span>{dayLabel(days[n - 1]!)}</span>
        </div>
      )}
      <details className="mt-2 text-14">
        <summary className="cursor-pointer text-ink-2">Show the numbers</summary>
        <div className="max-h-64 overflow-auto" tabIndex={0} role="region" aria-label={`${label}: the numbers`}>
          <table className="mt-1 text-14 tnum">
            <thead>
              <tr>
                <th scope="col" className="pe-4 text-start font-medium">Day</th>
                {series.map((s) => (
                  <th key={s.key} scope="col" className="ps-3 text-end font-medium">{s.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {days.map((d, i) => (
                <tr key={d}>
                  <th scope="row" className="pe-4 text-start font-normal">{d}</th>
                  {series.map((s) => (
                    <td key={s.key} className="ps-3 text-end">{say(s.values[i])}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

/**
 * One bar per band on a shared scale (the time to fix of each band). The band is named with its shape at the
 * start of the row, and the value is written at the end, so the colour only repeats what the words say.
 */
export function BandBars({
  rows,
  unit,
  describe,
}: {
  rows: { band: ChartBand; value: number }[];
  unit: string;
  describe: (row: { band: ChartBand; value: number }) => string;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="m-0 flex list-none flex-col gap-1.5 p-0 text-15">
      {rows.map((r) => (
        <li key={r.band} className="grid grid-cols-[101px_1fr] items-center gap-3 tablet:grid-cols-[101px_1fr_13rem]">
          <span className="flex items-center gap-2">
            <BandShape band={r.band as Band} size={12} />
            {BAND_LABEL[r.band as Band]}
          </span>
          <span className="block h-2" aria-hidden="true">
            <span
              className="block h-2 rounded-e-[3px]"
              style={{ width: `${Math.max(1, (r.value / max) * 100)}%`, background: BAND_VAR[r.band] }}
              title={`${r.value.toFixed(1)} ${unit}`}
            />
          </span>
          <span className="col-span-2 text-ink-2 tablet:col-span-1">{describe(r)}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * How the deadlines went, as parts of one bar: resolved in time, resolved late, still open past the deadline.
 * These are not risk bands, so they are ink, from light to dark, and each part is named below the bar.
 */
export function DeadlineBar({ within, late, breached }: { within: number; late: number; breached: number }) {
  const total = within + late + breached;
  if (total === 0) return null;
  const parts = [
    { key: 'within', n: within, cls: 'bg-ink-2/35', text: 'resolved in time' },
    { key: 'late', n: late, cls: 'bg-ink-2', text: 'resolved late' },
    { key: 'breached', n: breached, cls: 'bg-ink', text: 'still open past the deadline' },
  ].filter((p) => p.n > 0);
  return (
    <div>
      <div className="flex h-2 w-full max-w-[640px] gap-[2px]" aria-hidden="true">
        {parts.map((p, i) => (
          <span
            key={p.key}
            className={`${p.cls} block h-2 ${i === parts.length - 1 ? 'rounded-e-[3px]' : ''}`}
            style={{ width: `${(p.n / total) * 100}%` }}
            title={`${p.n} ${p.text}`}
          />
        ))}
      </div>
      <ul className="m-0 mt-1.5 flex list-none flex-wrap gap-x-5 gap-y-1 p-0 text-14 text-ink-2">
        {parts.map((p) => (
          <li key={p.key} className="flex items-center gap-1.5">
            <span className={`${p.cls} inline-block size-2`} aria-hidden="true" />
            <span className="tnum text-ink">{p.n}</span> {p.text}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Sums daily new and fixed counts into weeks ending on the last day, oldest first. */
export function toWeeks(points: { day: string; new: number; fixed: number }[]): { end: string; new: number; fixed: number }[] {
  const out: { end: string; new: number; fixed: number }[] = [];
  for (let i = points.length; i > 0; i -= 7) {
    const slice = points.slice(Math.max(0, i - 7), i);
    out.unshift({ end: slice[slice.length - 1]!.day, new: slice.reduce((n, p) => n + p.new, 0), fixed: slice.reduce((n, p) => n + p.fixed, 0) });
  }
  return out;
}

/**
 * Velocity: each week, findings that arrived (above the line, ink) against findings fixed (below the line, the
 * resolved teal). Position carries the meaning, so the two never depend on telling colours apart. Hover or focus
 * a week to read it.
 */
export function VelocityBars({ weeks }: { weeks: { end: string; new: number; fixed: number }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const captionId = useId();
  if (weeks.length === 0) return null;
  const W = 640;
  const H = 120;
  const mid = H / 2;
  const max = Math.max(1, ...weeks.map((w) => Math.max(w.new, w.fixed)));
  const slot = W / weeks.length;
  const bw = Math.max(4, slot * 0.55);
  const h = (v: number) => (v / max) * (mid - 4);
  const totalNew = weeks.reduce((n, w) => n + w.new, 0);
  const totalFixed = weeks.reduce((n, w) => n + w.fixed, 0);
  const at = hover !== null ? weeks[hover] : undefined;
  const caption = at
    ? `Week ending ${dayLabel(at.end)}: ${at.new} new, ${at.fixed} fixed.`
    : `${totalNew} new and ${totalFixed} fixed in ${weeks.length} weeks: ${totalFixed >= totalNew ? 'fixing keeps up' : `${totalNew - totalFixed} more arrived than were fixed`}.`;
  return (
    <figure
      className="m-0"
      tabIndex={0}
      aria-describedby={captionId}
      aria-label="New and fixed findings per week"
      onKeyDown={(e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          const cur = hover ?? weeks.length - 1;
          setHover(Math.min(weeks.length - 1, Math.max(0, cur + (e.key === 'ArrowRight' ? 1 : -1))));
        }
      }}
      onBlur={() => setHover(null)}
    >
      <figcaption id={captionId} aria-live="polite" className="mb-2 text-15 tnum">
        {caption}
      </figcaption>
      <div className="flex gap-3 text-14 text-ink-2" aria-hidden="true">
        <span className="flex items-center gap-1.5"><span className="inline-block size-2 bg-ink" />New, above the line</span>
        <span className="flex items-center gap-1.5"><span className="inline-block size-2" style={{ background: 'var(--resolved)' }} />Fixed, below</span>
        <span className="ms-auto tnum">peak {max} a week</span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="mt-1 block h-[137px] w-full" aria-hidden="true" onPointerLeave={() => setHover(null)}>
        {weeks.map((w, i) => {
          const cx = i * slot + slot / 2;
          return (
            <g key={w.end} onPointerEnter={() => setHover(i)}>
              <rect x={i * slot} y="0" width={slot} height={H} fill={hover === i ? 'var(--chrome)' : 'transparent'} />
              {w.new > 0 && <rect x={cx - bw / 2} y={mid - 1 - h(w.new)} width={bw} height={h(w.new)} fill="var(--ink)" />}
              {w.fixed > 0 && <rect x={cx - bw / 2} y={mid + 1} width={bw} height={h(w.fixed)} fill="var(--resolved)" />}
            </g>
          );
        })}
        <line x1="0" y1={mid} x2={W} y2={mid} stroke="var(--rule)" strokeWidth="1" />
      </svg>
      <div className="mt-1 flex justify-between text-14 text-ink-2 tnum" aria-hidden="true">
        <span>{dayLabel(weeks[0]!.end)}</span>
        <span>{dayLabel(weeks[weeks.length - 1]!.end)}</span>
      </div>
    </figure>
  );
}

export interface CountRow {
  key: string;
  label: React.ReactNode;
  n: number;
  /** Set darker: what asks for attention. */
  strong?: boolean;
  /** Said after the number. */
  note?: string;
}

/** Counts as bars on one scale, in ink: they are amounts and not risk. The label may be a link; the number is text. */
export function CountBars({ rows, wide }: { rows: CountRow[]; wide?: boolean }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    // the rows take their columns from the list: a longer number would shorten the bar of its own row alone
    <ul className={`m-0 grid list-none gap-x-3 gap-y-1.5 p-0 text-15 ${wide ? 'grid-cols-[minmax(0,10rem)_1fr_auto]' : 'grid-cols-[137px_1fr_auto]'}`}>
      {rows.map((r) => (
        <li key={r.key} className="col-span-3 grid grid-cols-subgrid items-center">
          <span className={`min-w-0 truncate ${r.strong ? 'font-medium' : 'text-ink-2'}`}>{r.label}</span>
          <span className="block h-2" aria-hidden="true">
            {r.n > 0 && (
              <span className={`block h-2 rounded-e-[3px] ${r.strong ? 'bg-ink' : 'bg-ink-2/45'}`} style={{ width: `${Math.max(1, (r.n / max) * 100)}%` }} />
            )}
          </span>
          <span className="min-w-12 text-end tnum">
            {r.n}
            {r.note && <span className="text-ink-2"> {r.note}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

export interface GaugePart {
  key: string;
  label: string;
  n: number;
  /** A CSS colour. */
  color: string;
}

/**
 * A half circle that is a whole number of points: the first part is what is left, the others are what was taken off.
 * The number stands in the middle, and every part is named with its points beside it, so nothing is read from colour.
 */
export function Gauge({ value, max, of, parts, label }: { value: number; max: number; of: string; parts: GaugePart[]; label: string }) {
  const GAP = max / 125; // two pixels of the arc
  const shown = parts.filter((p) => p.n > 0);
  const from = shown.map((_, i) => shown.slice(0, i).reduce((n, p) => n + p.n, 0));
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
      <div className="relative w-52 shrink-0">
        <svg viewBox="0 0 200 108" className="block w-full" role="img" aria-label={label}>
          {shown.map((p, i) => (
            <path
              key={p.key}
              d="M14 100A86 86 0 0 1 186 100"
              pathLength={max}
              fill="none"
              stroke={p.color}
              strokeWidth="20"
              strokeDasharray={`${Math.max(p.n - (i < shown.length - 1 ? GAP : 0), 1)} ${max * 2}`}
              strokeDashoffset={-from[i]!}
            >
              <title>{`${p.n} ${p.label}`}</title>
            </path>
          ))}
        </svg>
        <p className="absolute inset-x-0 bottom-0 m-0 text-center leading-none" aria-hidden="true">
          <span className="block text-32 font-semibold tnum">{value}</span>
          <span className="mt-1 block text-14 text-ink-2">{of}</span>
        </p>
      </div>
      <ul className="m-0 grid min-w-52 flex-1 list-none grid-cols-[auto_minmax(0,1fr)_auto] gap-x-2 gap-y-1.5 p-0 text-15">
        {parts.map((p) => (
          <li key={p.key} className="col-span-3 grid grid-cols-subgrid items-center">
            <span className="inline-block size-2.5" style={{ background: p.color }} aria-hidden="true" />
            <span className="text-ink-2">{p.label}</span>
            <span className="text-end tnum">{p.n}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
