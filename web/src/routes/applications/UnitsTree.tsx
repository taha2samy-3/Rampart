import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listHierarchy, qk, toProblem } from '@/api';
import type { HierarchyUnit } from '@/api/types';
import { BandShape, BAND_TEXT_CLASS, EmptyState, ProblemMessage, Skeleton } from '@/components';
import { worstBand } from '@/lib/apps';
import { cn } from '@/lib/cn';
import { UnitSummaryCard } from './SummaryCards';

const CARD_W = 228;
const CARD_H = 92;
const COL_GAP = 40;
const ROW_GAP = 16;
const PAD = 16;

interface TreeNode {
  unit: HierarchyUnit;
  children: TreeNode[];
}

interface PlacedNode {
  unit: HierarchyUnit;
  x: number;
  y: number;
  childCount: number;
  collapsed: boolean;
}

interface TreeEdge {
  id: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

function buildForest(units: HierarchyUnit[]): TreeNode[] {
  const byId = new Map<string, TreeNode>();
  const byPath = new Map<string, TreeNode>();
  for (const u of units) {
    const node: TreeNode = { unit: u, children: [] };
    byId.set(u.id, node);
    byPath.set(u.path, node);
  }
  const roots: TreeNode[] = [];
  for (const u of units) {
    const node = byId.get(u.id)!;
    const parentById = u.parent_id ? byId.get(u.parent_id) : undefined;
    const dot = u.path.lastIndexOf('.');
    const parentByPath = !parentById && dot > 0 ? byPath.get(u.path.slice(0, dot)) : undefined;
    const parent = parentById ?? parentByPath;
    if (parent && parent !== node) {
      parent.children.push(node);
    } else {
      roots.push(node);
    }
  }
  return roots;
}

function layoutForest(roots: TreeNode[], collapsed: Set<string>): { nodes: PlacedNode[]; edges: TreeEdge[]; width: number; height: number } {
  const nodes: PlacedNode[] = [];
  const edges: TreeEdge[] = [];
  let maxDepth = 0;

  const measure = (n: TreeNode): number => {
    if (collapsed.has(n.unit.id) || n.children.length === 0) return CARD_H;
    const sum = n.children.reduce((acc, c) => acc + measure(c), 0);
    return sum + ROW_GAP * (n.children.length - 1);
  };

  const place = (n: TreeNode, depth: number, top: number): number => {
    maxDepth = Math.max(maxDepth, depth);
    const isCollapsed = collapsed.has(n.unit.id);
    const visibleChildren = isCollapsed ? [] : n.children;
    const span = measure(n);
    const x = PAD + depth * (CARD_W + COL_GAP);
    const y = top + (span - CARD_H) / 2;
    nodes.push({ unit: n.unit, x, y, childCount: n.children.length, collapsed: isCollapsed });

    let cursor = top;
    for (const c of visibleChildren) {
      const cSpan = measure(c);
      const cy = place(c, depth + 1, cursor);
      edges.push({
        id: `${n.unit.id}->${c.unit.id}`,
        x1: x + CARD_W,
        y1: y + CARD_H / 2,
        x2: PAD + (depth + 1) * (CARD_W + COL_GAP),
        y2: cy + CARD_H / 2,
      });
      cursor += cSpan + ROW_GAP;
    }
    return y;
  };

  let cursorY = PAD;
  for (const r of roots) {
    place(r, 0, cursorY);
    cursorY += measure(r) + ROW_GAP * 2;
  }

  return {
    nodes,
    edges,
    width: Math.max(CARD_W + 2 * PAD, PAD * 2 + (maxDepth + 1) * CARD_W + maxDepth * COL_GAP),
    height: Math.max(CARD_H + 2 * PAD, cursorY - ROW_GAP * 2 + PAD),
  };
}

/**
 * Interactive 2D tree view for Business units (`HierarchyNode`, D244).
 * Uses only live fields returned by GET /api/v1/hierarchy and shows a live summary
 * panel on hover, keyboard focus, or click.
 */
export function UnitsTree() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.hierarchy(), queryFn: ({ signal }) => listHierarchy(signal) });
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const units = useMemo(() => q.data ?? [], [q.data]);
  const roots = useMemo(() => buildForest(units), [units]);
  const layout = useMemo(() => layoutForest(roots, collapsed), [roots, collapsed]);
  const maxOpen = useMemo(() => Math.max(1, ...units.map((u) => u.open.critical + u.open.high + u.open.medium + u.open.low)), [units]);

  const activeUnit = useMemo(() => {
    // A unit that was clicked stays, also when the pointer crosses others on its way to the panel. Without one, the last
    // unit that was pointed at stays, so that the link in the panel can be reached.
    const id = selectedId ?? hoveredId;
    return id ? units.find((u) => u.id === id) ?? null : null;
  }, [hoveredId, selectedId, units]);

  const toggle = (id: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  if (q.isPending) {
    return (
      <div aria-busy="true" aria-label={t('common.loading')} className="p-4">
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }
  if (q.isError) return <div className="p-4"><ProblemMessage problem={toProblem(q.error)} title={t('units.failed')} onRetry={() => void q.refetch()} /></div>;
  if (units.length === 0) return <EmptyState title={t('units.emptyTitle')}>{t('units.emptyBody')}</EmptyState>;

  return (
    <div className="flex h-full min-h-0 flex-col gap-0 lg:flex-row">
      <div
        role="region"
        aria-label={t('units.treeLabel')}
        className="min-h-[280px] min-w-0 flex-1 overflow-auto bg-chrome/40"
      >
        <div className="relative" style={{ width: layout.width, height: layout.height }}>
          <svg
            aria-hidden="true"
            width={layout.width}
            height={layout.height}
            className="pointer-events-none absolute inset-0"
          >
            {layout.edges.map((e) => {
              const mx = (e.x1 + e.x2) / 2;
              return (
                <path
                  key={e.id}
                  data-edge={e.id}
                  d={`M ${e.x1} ${e.y1} C ${mx} ${e.y1}, ${mx} ${e.y2}, ${e.x2} ${e.y2}`}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth={1.5}
                  className="text-rule"
                />
              );
            })}
          </svg>
          {layout.nodes.map(({ unit: u, x, y, childCount, collapsed: isCollapsed }) => {
            const band = worstBand(u.open);
            const active = activeUnit?.id === u.id;
            const pinned = selectedId === u.id;
            return (
              <div
                key={u.id}
                style={{ left: x, top: y, width: CARD_W, height: CARD_H }}
                className="absolute flex items-stretch"
              >
                <button
                  type="button"
                  aria-pressed={pinned}
                  onMouseEnter={() => setHoveredId(u.id)}
                  onFocus={() => setHoveredId(u.id)}
                  onClick={() => setSelectedId((cur) => (cur === u.id ? null : u.id))}
                  className={cn(
                    'flex min-w-0 flex-1 cursor-pointer flex-col justify-between gap-1 rounded border bg-surface px-2.5 py-2 text-start transition-colors focus-visible:outline-offset-[-2px]',
                    active ? 'border-accent ring-1 ring-accent/30' : 'border-rule hover:border-ink-2',
                  )}
                >
                  <div className="flex min-w-0 items-center gap-1.5 leading-5">
                    {band ? <BandShape band={band} size={11} /> : <span aria-hidden="true" className="inline-block h-2.5 w-2.5 shrink-0 rounded-full border border-rule" />}
                    <span className="truncate text-14 font-medium text-ink">{u.name}</span>
                  </div>
                  <div className="truncate font-mono text-13 text-ink-2" title={u.path}>{u.path}</div>
                  <div className="flex items-center justify-between gap-2 text-13 text-ink-2 tnum">
                    <span>{t('units.appCount', { count: u.app_count })}</span>
                    <span className="flex items-center gap-1.5">
                      {u.sla_breached > 0 && <span className="font-semibold text-ink">{t('units.overdueShort', { count: u.sla_breached })}</span>}
                      <span className={cn('font-semibold', band ? BAND_TEXT_CLASS[band] : 'text-ink-2')}>{u.risk_score}</span>
                    </span>
                  </div>
                </button>
                {childCount > 0 && (
                  <button
                    type="button"
                    aria-expanded={!isCollapsed}
                    aria-label={isCollapsed ? t('units.expand', { name: u.name }) : t('units.collapse', { name: u.name })}
                    onClick={() => toggle(u.id)}
                    className="ms-1 flex w-5 shrink-0 cursor-pointer items-center justify-center rounded border border-rule bg-surface text-13 font-semibold text-ink-2 hover:bg-chrome hover:text-ink"
                  >
                    {isCollapsed ? '+' : '−'}
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>

      <aside
        aria-label={t('units.summaryLabel')}
        className="w-full shrink-0 border-t border-rule bg-surface p-4 lg:w-[290px] xl:w-[320px] lg:border-s lg:border-t-0"
      >
        {activeUnit ? (
          <UnitSummaryCard unit={activeUnit} maxOpen={maxOpen} />
        ) : (
          <p className="m-0 text-14 text-ink-2">{t('units.hoverHint')}</p>
        )}
      </aside>
    </div>
  );
}
