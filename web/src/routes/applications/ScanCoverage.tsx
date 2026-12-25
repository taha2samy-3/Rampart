import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { CategoryCoverage, OpenBand } from '@/api/types';
import { BandMixBar, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { openText, worstBand } from '@/lib/apps';
import { cn } from '@/lib/cn';
import { absoluteDate, shortAge } from '@/lib/format';
import { toolNames } from '@/lib/tools';

/** A scan older than this is called stale: the code it read has likely moved on. */
export const STALE_DAYS = 30;

const BANDS: OpenBand[] = ['critical', 'high', 'medium', 'low'];

/**
 * What is known about one kind of testing (D258). `clean` and `unsure` both have nothing open: the first because a scanner
 * looked for it, the second because one ran that can look for it and nothing shows that it did. `none`: nothing ran.
 */
export type CoverageState = 'open' | 'clean' | 'unsure' | 'none';

interface Side {
  category: string;
  state: CoverageState;
  open: Record<OpenBand, number>;
  total: number;
  tools: string[];
  lastScan?: string;
  stale: boolean;
}

export function sideOf(c: CategoryCoverage, now: number): Side {
  const open = Object.fromEntries(BANDS.map((b) => [b, c.open[b] ?? 0])) as Record<OpenBand, number>;
  const total = BANDS.reduce((n, b) => n + open[b], 0);
  return {
    category: c.category,
    state: total > 0 ? 'open' : !c.last_scan ? 'none' : c.unconfirmed ? 'unsure' : 'clean',
    open,
    total,
    tools: toolNames(c.scanners),
    lastScan: c.last_scan,
    stale: !!c.last_scan && now - Date.parse(c.last_scan) > STALE_DAYS * 86_400_000,
  };
}

const W = 440;
const H = 320;
const OUTER = 104;
const INNER = 66;
const GAP = 3.5;

/**
 * One side for each kind of testing (D258), always in the table's order, so two applications compare. A side is filled when
 * something is known about it: with the colour of its worst open finding, or green when it was tested and nothing is open. It is
 * an outline when it is not certain, and dashes when nothing tested it. Each side also has a mark and words, so colour is never
 * the only sign; a side with an old scan is hatched. The table beside it is the exact reading, and what a screen reader gets.
 */
function CoverageShape({ sides, label, active, onActive }: { sides: Side[]; label: string; active: string | null; onActive: (c: string | null) => void }) {
  const { t } = useTranslation();
  const hatch = useId();
  const n = sides.length;
  const step = (2 * Math.PI) / n;
  const cx = W / 2;
  const cy = H / 2;
  const at = (a: number, q: number) => [cx + q * Math.sin(a), cy - q * Math.cos(a)] as const;
  // a corner of side i, moved along the side so that the gap is as wide inside as outside
  const corner = (i: number, end: -1 | 1, q: number) => {
    const [x, y] = at((i + end / 2) * step, q / Math.cos(step / 2));
    return `${(x - end * GAP * Math.cos(i * step)).toFixed(1)} ${(y - end * GAP * Math.sin(i * step)).toFixed(1)}`;
  };
  const short = (c: string) => t(`apps.catShort_${c}`, { defaultValue: c });
  const words = (s: Side) => t(`apps.side_${s.state}`, { count: s.total });
  const tested = sides.filter((s) => s.state === 'open' || s.state === 'clean').length;
  const shown = sides.find((s) => s.category === active);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="mx-auto block h-auto w-full max-w-[440px]" role="img" aria-label={label}>
      <defs>
        <pattern id={hatch} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="2.5" height="7" fill="var(--surface)" fillOpacity="0.55" />
        </pattern>
      </defs>
      {sides.map((s, i) => {
        const d = `M${corner(i, -1, OUTER)}L${corner(i, 1, OUTER)}L${corner(i, 1, INNER)}L${corner(i, -1, INNER)}Z`;
        const [mx, my] = at(i * step, (OUTER + INNER) / 2);
        const colour = s.state === 'open' ? `var(--band-${worstBand(s.open)})` : s.state === 'none' ? 'var(--ink-2)' : 'var(--resolved)';
        const filled = s.state === 'open' || s.state === 'clean';
        const [lx, ly] = at(i * step, OUTER + 26);
        const sin = Math.sin(i * step);
        const cos = Math.cos(i * step);
        const anchor = Math.abs(sin) < 0.25 ? 'middle' : sin > 0 ? 'start' : 'end';
        const y = ly + (cos > 0.8 ? -6 : cos > -0.7 ? 6 : 14) - (anchor === 'middle' ? 0 : 6);
        return (
          <g
            key={s.category}
            data-side={s.category}
            data-state={s.state}
            opacity={active && active !== s.category ? 0.45 : 1}
            className="transition-opacity motion-reduce:transition-none"
            onMouseEnter={() => onActive(s.category)}
            onMouseLeave={() => onActive(null)}
          >
            {/* the whole side answers the pointer, an empty one too */}
            <path
              d={d}
              pointerEvents="all"
              fill={s.state === 'none' ? 'none' : colour}
              fillOpacity={s.state === 'unsure' ? 0.14 : 1}
              stroke={colour}
              strokeWidth={filled ? 3 : 1.5}
              strokeDasharray={s.state === 'none' ? '4 4' : undefined}
              strokeLinejoin="round"
            />
            {s.stale && <path d={d} fill={`url(#${hatch})`} pointerEvents="none" data-stale="" />}
            {s.state !== 'none' && <circle cx={mx} cy={my} r={s.total > 999 ? 18 : 13.5} fill="var(--surface)" pointerEvents="none" />}
            {s.state === 'clean' && (
              <path d={`M${(mx - 5.5).toFixed(1)} ${(my + 0.3).toFixed(1)}l3.8 3.9 7.4-8`} fill="none" stroke="var(--resolved)" strokeWidth="2.4" pointerEvents="none" />
            )}
            {(s.state === 'open' || s.state === 'unsure') && (
              <text x={mx} y={my + 5} textAnchor="middle" fontSize={s.total > 99 ? 12 : 14} fontWeight="700" fill="var(--ink)" pointerEvents="none">
                {s.state === 'unsure' ? '?' : s.total > 9999 ? '9999+' : s.total}
              </text>
            )}
            <text x={lx} y={y} textAnchor={anchor} fontSize="13.5" fontWeight="600" fill="var(--ink)">{short(s.category)}</text>
            <text x={lx} y={y + 16} textAnchor={anchor} fontSize="12.5" fill="var(--ink-2)">{words(s)}</text>
          </g>
        );
      })}
      {shown ? (
        <g textAnchor="middle" pointerEvents="none">
          <text x={cx} y={cy - 12} fontSize="14" fontWeight="600" fill="var(--ink)">{short(shown.category)}</text>
          <text x={cx} y={cy + 7} fontSize="13" fill="var(--ink)">
            {shown.tools.length === 0 ? t('apps.notTested') : shown.tools.length > 1 ? t('apps.toolAndMore', { tool: shown.tools[0], count: shown.tools.length - 1 }) : shown.tools[0]}
          </text>
          <text x={cx} y={cy + 25} fontSize="12.5" fill="var(--ink-2)">
            {shown.lastScan ? (shown.stale ? t('apps.staleScan', { age: shortAge(shown.lastScan) }) : shortAge(shown.lastScan)) : ''}
          </text>
        </g>
      ) : (
        <g textAnchor="middle" pointerEvents="none">
          <text x={cx} y={cy + 4} fontSize="34" fontWeight="700" fill="var(--ink)" style={{ fontFamily: 'var(--font-display)' }}>
            {tested}
            <tspan fontSize="20" fontWeight="500" fill="var(--ink-2)">{` / ${n}`}</tspan>
          </text>
          <text x={cx} y={cy + 23} fontSize="13" fill="var(--ink-2)">{t('apps.tested')}</text>
        </g>
      )}
    </svg>
  );
}

/** The bar of a row: the risk mix when something is open, and otherwise the same sign as the side of the drawing. */
function OpenMark({ side, max, text }: { side: Side; max: number; text: string }) {
  if (side.state === 'open') return <BandMixBar open={side.open} max={max} label={text} />;
  if (side.state === 'none') return <span aria-hidden="true" className="block w-full border-t-[1.5px] border-dashed border-ink-2 opacity-60" />;
  return <span aria-hidden="true" className={cn('block h-3.5 w-1.5 border border-resolved', side.state === 'clean' && 'bg-resolved')} />;
}

/**
 * Which kinds of testing an application has, by which tool, and what each left open (D101, D258). The drawing answers "where is
 * the gap" at a glance and the table says the rest; pointing at one shows the same kind in the other.
 */
export function ScanCoverage({ rows, now: fixedNow }: { rows: CategoryCoverage[]; now?: number }) {
  const { t } = useTranslation();
  const [clock] = useState(() => Date.now()); // read once: the page is about today
  const [active, setActive] = useState<string | null>(null);
  const now = fixedNow ?? clock;
  const sides = rows.map((r) => sideOf(r, now));
  const name = (c: string) => t(`apps.cat_${c}`, { defaultValue: c });
  const which = (f: (s: Side) => boolean) => sides.filter(f).map((s) => name(s.category)).join(', ');
  const missing = which((s) => s.state === 'none');
  const unsure = which((s) => s.state === 'unsure');
  const stale = which((s) => s.stale);
  const tested = sides.filter((s) => s.state === 'open' || s.state === 'clean').length;
  const max = Math.max(1, ...sides.map((s) => s.total));
  const summary = [
    tested === sides.length ? t('apps.scanCoverageAll', { count: tested }) : t('apps.scanCoverageSome', { tested, total: sides.length }),
    unsure && t('apps.scanCoverageUnsure', { which: unsure }),
    missing && t('apps.scanCoverageMissing', { which: missing }),
    stale && t('apps.scanCoverageStale', { days: STALE_DAYS, which: stale }),
  ].filter(Boolean).join(' ');

  return (
    <section className="mt-6" aria-labelledby="app-scan-coverage">
      <h2 id="app-scan-coverage" className="mb-1 text-16 font-semibold">{t('apps.scanCoverage')}</h2>
      <p className="m-0 mb-3 max-w-[90ch] text-15">{summary}</p>
      <div className="grid items-center gap-x-6 gap-y-3 xl:grid-cols-[minmax(0,440px)_minmax(0,1fr)]">
        <CoverageShape sides={sides} label={summary} active={active} onActive={setActive} />
        <Table stack aria-label={t('apps.scanCoverage')}>
          <THead>
            <tr>
              <Th className="w-[26%]">{t('apps.colKind')}</Th>
              <Th className="w-[23%]">{t('apps.colScannedBy')}</Th>
              <Th className="w-[13%]">{t('apps.colWhen')}</Th>
              <Th>{t('apps.colOpen')}</Th>
            </tr>
          </THead>
          <TBody>
            {sides.map((s) => {
              const text = s.state === 'open' ? openText(s.open, t) : t(`apps.row_${s.state}`);
              return (
                <Tr
                  key={s.category}
                  className={cn('h-10', active === s.category && 'bg-chrome')}
                  onMouseEnter={() => setActive(s.category)}
                  onMouseLeave={() => setActive(null)}
                >
                  <Td className="whitespace-normal py-1.5 text-15 font-medium">{name(s.category)}</Td>
                  <Td className="text-14" title={s.tools.join(', ') || undefined}>
                    {s.tools.length === 0 ? (
                      <span className={s.state === 'none' ? 'font-semibold' : 'text-ink-2'}>{t(s.state === 'none' ? 'apps.notTested' : 'apps.toolUnknown')}</span>
                    ) : (
                      <span className="flex flex-wrap gap-1 py-1">
                        {s.tools.map((tool) => <span key={tool} className="border border-rule bg-chrome px-1.5 py-0.5 text-ink">{tool}</span>)}
                      </span>
                    )}
                  </Td>
                  <Td className={s.stale ? 'text-14 font-medium text-ink' : 'text-14 text-ink-2'} title={s.lastScan ? absoluteDate(s.lastScan) : undefined}>
                    {s.lastScan ? (s.stale ? t('apps.staleScan', { age: shortAge(s.lastScan, now) }) : shortAge(s.lastScan, now)) : '–'}
                  </Td>
                  <Td>
                    <div className="flex items-center gap-3">
                      <div className="w-[28%] shrink-0"><OpenMark side={s} max={max} text={text} /></div>
                      <span className="min-w-0 whitespace-normal py-1 text-14 text-ink-2">{text}</span>
                    </div>
                  </Td>
                </Tr>
              );
            })}
          </TBody>
        </Table>
      </div>
      <p className="m-0 mt-2 max-w-[90ch] text-14 text-ink-2">
        {unsure ? `${t('apps.scanCoverageUnsureHelp')} ` : ''}{t('apps.scanCoverageHelp')}
      </p>
    </section>
  );
}
