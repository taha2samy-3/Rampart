import { useEffect, useLayoutEffect, useMemo, useRef } from 'react';
import { locationOf, whereText } from '@/lib/location';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { createColumnHelper, getCoreRowModel, useReactTable } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { listApplications, qk } from '@/api';
import type { FindingRow } from '@/api/types';
import { BandShape, Button, ScoreBar, Table, Td, TBody, Th, THead, Tr } from '@/components';
import { UpgradeCell } from '@/features/packages/NewestVersion';
import { toBand } from '@/lib/band';
import { cn } from '@/lib/cn';
import { deadline, isOpen } from '@/lib/deadline';
import { absoluteDate, shortAge, shortId } from '@/lib/format';

const col = createColumnHelper<FindingRow>();

/** Column visibility by list-pane width (container query on the pane). */
const HIDE_NARROW = '@max-[850px]/list:hidden';
const HIDE_NARROWER = '@max-[594px]/list:hidden';
/** Beside the open finding there is no room for the newest version, which that pane says too; on a laptop it takes the place of the date. */
const HIDE_NEWEST = '@max-[960px]/list:hidden';
const HIDE_FIRST = '@min-[960px]/list:@max-[1120px]/list:hidden';

function locationText(r: FindingRow): string {
  return whereText(locationOf(r.finding.location)) || (r.finding.vulnerability_id ?? r.finding.rule_id ?? '');
}

export const ROW_HEIGHT = { comfortable: 52, compact: 36 } as const;

export function FindingsTable({
  rows,
  selectedId,
  onSelect,
  density,
  sort,
  onToggleSort,
  hasMore,
  loadingMore,
  loadError,
  onLoadMore,
  checked,
  onToggleChecked,
}: {
  rows: FindingRow[];
  selectedId: string | undefined;
  onSelect: (id: string) => void;
  density: 'comfortable' | 'compact';
  sort: string;
  onToggleSort: () => void;
  hasMore: boolean;
  loadingMore: boolean;
  loadError?: boolean;
  onLoadMore: () => void;
  /** Findings picked for a bulk change (docs/13: x selects); absent when the caller may not triage. */
  checked?: ReadonlySet<string>;
  onToggleChecked?: (id: string) => void;
}) {
  const { t } = useTranslation();
  // The application column named the application by the first 8 characters of its UUID.
  const apps = useQuery({ queryKey: qk.applications.list(), queryFn: ({ signal }) => listApplications(signal), staleTime: 60_000 });
  const appName = useMemo(() => new Map((apps.data ?? []).map((a) => [a.id, a.name || a.slug])), [apps.data]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const rowH = ROW_HEIGHT[density];
  // A list of code findings only has nothing to upgrade, and keeps the space.
  const upgrades = useMemo(() => rows.some((r) => r.package), [rows]);

  const columns = useMemo(
    () => [
      col.display({ id: 'score', header: t('findings.colScore') }),
      col.display({ id: 'finding', header: t('findings.colFinding') }),
      col.display({ id: 'application', header: t('findings.colApplication') }),
      col.display({ id: 'newest', header: t('findings.colNewest') }),
      col.display({ id: 'state', header: t('findings.colState') }),
      col.display({ id: 'due', header: t('findings.colDue') }),
      col.display({ id: 'first', header: t('findings.colFirstSeen') }),
    ],
    [t],
  );
  // TanStack Table returns unmemoizable functions; this component is not compiler-optimised.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({ data: rows, columns, getCoreRowModel: getCoreRowModel(), getRowId: (r) => r.finding.id });
  const modelRows = table.getRowModel().rows;

  const virt = useVirtualizer({
    count: modelRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowH,
    overscan: 12,
    initialRect: { width: 800, height: 640 },
  });
  const items = virt.getVirtualItems();
  const padTop = items.length ? (items[0]?.start ?? 0) : 0;
  const padBottom = items.length ? virt.getTotalSize() - (items[items.length - 1]?.end ?? 0) : 0;

  // Invalidate cached virtual row offsets when density changes while mounted.
  useLayoutEffect(() => {
    virt.measure();
  }, [rowH, virt]);

  // Infinite scroll: ask for the next page when the last rows come into view, stopping on error until retried.
  const lastIndex = items.length ? (items[items.length - 1]?.index ?? 0) : -1;
  useEffect(() => {
    if (hasMore && !loadingMore && !loadError && lastIndex >= modelRows.length - 8) onLoadMore();
  }, [hasMore, loadingMore, loadError, lastIndex, modelRows.length, onLoadMore]);

  // Keyboard: j/k and arrows move, selection follows focus.
  const focusAfter = useRef<string | null>(null);
  const move = (delta: number) => {
    if (!modelRows.length) return;
    let next: number;
    if (delta === -Infinity) {
      next = 0;
    } else if (delta === Infinity) {
      next = modelRows.length - 1;
    } else {
      const cur = modelRows.findIndex((r) => r.id === selectedId);
      next = Math.min(modelRows.length - 1, Math.max(0, cur < 0 ? 0 : cur + delta));
    }
    const id = modelRows[next]?.id;
    if (!id) return;
    focusAfter.current = id;
    virt.scrollToIndex(next);
    onSelect(id);
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      move(1);
    } else if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      move(-1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      move(-Infinity);
    } else if (e.key === 'End') {
      e.preventDefault();
      move(Infinity);
    } else if (e.key === 'x' && onToggleChecked && selectedId) {
      e.preventDefault();
      onToggleChecked(selectedId);
    }
  };
  useEffect(() => {
    const id = focusAfter.current;
    if (!id) return;
    const el = scrollRef.current?.querySelector<HTMLElement>(`[data-row-id="${CSS.escape(id)}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      focusAfter.current = null;
    }
  });

  const tabbableId = selectedId && modelRows.some((r) => r.id === selectedId) ? selectedId : modelRows[0]?.id;
  const sortState = sort === 'score' ? 'ascending' : sort === '-score' ? 'descending' : 'none';
  const now = Date.now();

  return (
    <div ref={scrollRef} className="@container/list min-h-0 flex-1 overflow-auto">
      <Table role="grid" aria-label={t('findings.tableLabel')} aria-rowcount={modelRows.length} onKeyDown={onKeyDown}>
        <colgroup>
          {onToggleChecked && <col className="w-[37px]" />}
          <col className="w-[171px] @max-[594px]/list:w-[98px]" />
          <col />
          <col className={cn('w-[118px]', HIDE_NARROW)} />
          {upgrades && <col className={cn('w-[152px]', HIDE_NEWEST)} />}
          <col className="w-[157px] @max-[594px]/list:hidden" />
          <col className="w-[82px]" />
          <col className={cn('w-[101px]', HIDE_NARROWER, upgrades && HIDE_FIRST)} />
        </colgroup>
        <THead className="sticky top-0 z-10">
          <tr role="row">
            {onToggleChecked && <Th><span className="sr-only">{t('bulk.action')}</span></Th>}
            <Th sort={sortState} onSort={onToggleSort}>{t('findings.colScore')}</Th>
            <Th>{t('findings.colFinding')}</Th>
            <Th className={HIDE_NARROW}>{t('findings.colApplication')}</Th>
            {upgrades && <Th className={HIDE_NEWEST}>{t('findings.colNewest')}</Th>}
            <Th className={HIDE_NARROWER}>{t('findings.colState')}</Th>
            <Th align="end">{t('findings.colDue')}</Th>
            <Th align="end" className={cn(HIDE_NARROWER, upgrades && HIDE_FIRST)}>{t('findings.colFirstSeen')}</Th>
          </tr>
        </THead>
        <TBody>
          {/* One cell, not a colSpan: it would bring back the columns hidden on a narrow list, as empty space. */}
          {padTop > 0 && (
            <tr aria-hidden="true">
              <td className="p-0" style={{ blockSize: padTop }} />
            </tr>
          )}
          {items.map((vi) => {
            const row = modelRows[vi.index];
            if (!row) return null;
            const r = row.original;
            const f = r.finding;
            const band = toBand(r.risk?.band ?? f.severity);
            const selected = f.id === selectedId;
            const due = deadline(r, t, now);
            return (
              <Tr
                key={row.id}
                data-row-id={f.id}
                data-index={vi.index}
                aria-rowindex={vi.index + 2}
                selected={selected}
                tabIndex={f.id === tabbableId ? 0 : -1}
                onClick={() => onSelect(f.id)}
                className="cursor-default align-middle focus-visible:outline-offset-[-2px]"
                style={{ blockSize: rowH }}
              >
                {onToggleChecked && (
                  <Td className={cn('py-0 pe-0', selected && 'shadow-[inset_3px_0_0_var(--accent)]')} onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      tabIndex={-1}
                      aria-label={t('bulk.select', { title: f.title })}
                      checked={checked?.has(f.id) ?? false}
                      onChange={() => onToggleChecked(f.id)}
                      className="size-3.5 accent-[var(--accent)] align-middle"
                    />
                  </Td>
                )}
                <Td className={cn('py-0', selected && !onToggleChecked && 'shadow-[inset_3px_0_0_var(--accent)]')}>
                  <span className="flex items-center gap-2">
                    <BandShape band={band} size={14} />
                    <span className="w-9 text-end text-16 font-semibold tnum">{r.risk?.total_score ?? f.risk_score}</span>
                    <ScoreBar breakdown={r.risk} score={r.risk?.total_score ?? f.risk_score} className={HIDE_NARROWER} />
                  </span>
                </Td>
                <Td className="py-0">
                  <span className="block truncate font-medium">{f.title}</span>
                  {density === 'comfortable' && (
                    <span className="block truncate font-mono text-13 leading-4 text-ink-2">{locationText(r)}</span>
                  )}
                </Td>
                <Td className={cn('text-14 text-ink-2', HIDE_NARROW, !appName.has(f.application_id ?? '') && 'font-mono')} title={appName.get(f.application_id ?? '') ?? f.application_id}>
                  <span className="block max-w-[11rem] truncate">{appName.get(f.application_id ?? '') ?? shortId(f.application_id)}</span>
                  {density === 'comfortable' && f.team && (
                    <span className="block max-w-[11rem] truncate font-sans text-13 leading-4" title={t('findings.teamOf', { team: f.team })}>
                      <span className="sr-only">{t('findings.facetTeam')}: </span>{f.team}
                    </span>
                  )}
                </Td>
                {upgrades && (
                  <Td className={cn('py-0', HIDE_NEWEST)}>
                    {r.package && <UpgradeCell p={r.package} fixed={locationOf(f.location).fixed_version} compact={density === 'compact'} />}
                  </Td>
                )}
                <Td className={HIDE_NARROWER}>
                  <span className={cn('block truncate', !isOpen(f.state) && 'text-ink-2')}>{t(`state.${f.state}`, { defaultValue: f.state.replace(/_/g, ' ') })}</span>
                </Td>
                <Td align="end" className={due.late ? 'font-semibold text-critical' : undefined} title={due.title}>
                  {due.text}
                </Td>
                <Td align="end" className={cn('text-ink-2', HIDE_NARROWER, upgrades && HIDE_FIRST)} title={absoluteDate(f.first_seen)}>
                  {shortAge(f.first_seen, now)}
                </Td>
              </Tr>
            );
          })}
          {padBottom > 0 && (
            <tr aria-hidden="true">
              <td className="p-0" style={{ blockSize: padBottom }} />
            </tr>
          )}
        </TBody>
      </Table>
      <div className="flex items-center gap-3 px-3 py-3 text-14 text-ink-2" aria-live="polite">
        {loadError ? (
          <>
            <span role="alert" className="text-critical">{t('findings.loadFailed')}</span>
            <Button onClick={onLoadMore}>{t('common.retry')}</Button>
          </>
        ) : (
          <span>{loadingMore ? t('findings.loadingMore') : hasMore ? '' : t('findings.reachedEnd')}</span>
        )}
      </div>
    </div>
  );
}
