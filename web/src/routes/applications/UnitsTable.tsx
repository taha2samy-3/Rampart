import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listHierarchy, qk, toProblem } from '@/api';
import type { HierarchyUnit } from '@/api/types';
import { BandMixBar, BandShape, BAND_TEXT_CLASS, EmptyState, ProblemMessage, ScoreBar, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { openText, worstBand } from '@/lib/apps';
import { cn } from '@/lib/cn';
import { FloatingSummaryCard, UnitSummaryCard } from './SummaryCards';

/** The units of the organisation as a tree, each with the open findings of everything under it (docs/06 section 2, D244). */
export function UnitsTable() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.hierarchy(), queryFn: ({ signal }) => listHierarchy(signal) });
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const closeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const show = (id: string) => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
    setHoveredId(id);
  };
  const scheduleHide = () => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => setHoveredId(null), 120);
  };
  const keepOpen = () => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  };
  useEffect(() => () => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  }, []);

  if (q.isPending) {
    return (
      <div aria-busy="true" aria-label={t('common.loading')}>
        {Array.from({ length: 4 }, (_, i) => (
          <div key={i} className="flex h-[53px] items-center border-b border-rule px-3"><Skeleton className="h-3 flex-1" /></div>
        ))}
      </div>
    );
  }
  if (q.isError) return <div className="p-4"><ProblemMessage problem={toProblem(q.error)} title={t('units.failed')} onRetry={() => void q.refetch()} /></div>;
  if (q.data.length === 0) return <EmptyState title={t('units.emptyTitle')}>{t('units.emptyBody')}</EmptyState>;
  // The server sorts by path, so a unit comes right after its parent. The bars share one scale: that of the largest root.
  const units = q.data;
  const max = Math.max(1, ...units.map((u) => u.open.critical + u.open.high + u.open.medium + u.open.low));
  const hovered = hoveredId ? units.find((u) => u.id === hoveredId) ?? null : null;
  return (
    <>
      <Table aria-label={t('units.tableLabel')}>
        <colgroup>
          <col />
          <col className="w-[126px] @max-[594px]/list:hidden" />
          <col className="w-[274px] @max-[800px]/list:hidden" />
          <col className="w-[194px]" />
          <col className="w-[126px] @max-[594px]/list:hidden" />
        </colgroup>
        <THead className="sticky top-0 z-10">
          <tr>
            <Th>{t('units.colUnit')}</Th>
            <Th align="end" className="@max-[594px]/list:hidden">{t('units.colApps')}</Th>
            <Th className="@max-[800px]/list:hidden">{t('apps.colOpen')}</Th>
            <Th>{t('apps.colRisk')}</Th>
            <Th align="end" className="@max-[594px]/list:hidden">{t('apps.colBreached')}</Th>
          </tr>
        </THead>
        <TBody>
          {units.map((u) => (
            <UnitRow key={u.id} unit={u} max={max} onHover={() => show(u.id)} onLeave={scheduleHide} />
          ))}
        </TBody>
      </Table>
      {hovered && (
        <FloatingSummaryCard label={t('units.summaryLabel')} onMouseEnter={keepOpen} onMouseLeave={scheduleHide}>
          <UnitSummaryCard unit={hovered} maxOpen={max} />
        </FloatingSummaryCard>
      )}
    </>
  );
}

function UnitRow({ unit: u, max, onHover, onLeave }: { unit: HierarchyUnit; max: number; onHover: () => void; onLeave: () => void }) {
  const { t } = useTranslation();
  const depth = u.path.split('.').length - 1;
  const text = openText(u.open, t);
  const band = worstBand(u.open);
  return (
    <Tr className="h-[53px] align-middle" onMouseEnter={onHover} onMouseLeave={onLeave} onFocus={onHover} onBlur={onLeave}>
      <Td className="py-0">
        <div style={{ paddingInlineStart: `${Math.min(depth, 8) * 20}px` }}>
          <Link
            to="/findings"
            search={{ q: `hierarchy:${u.path} state:open,under_investigation,affected` }}
            className="block truncate font-medium text-ink no-underline hover:underline"
          >
            {u.name}
          </Link>
          <span className="block truncate text-13 leading-4 text-ink-2">
            <span className="font-mono">{u.path}</span>
            {u.tags && u.tags.length > 0 ? `, ${u.tags.join(', ')}` : ''}
          </span>
        </div>
      </Td>
      <Td align="end" className={cn('@max-[594px]/list:hidden', u.app_count === 0 && 'text-ink-2')}>{u.app_count}</Td>
      <Td className="py-0 @max-[800px]/list:hidden">
        <BandMixBar open={u.open} max={max} label={text || t('apps.noOpen')} />
        <span className={`mt-1 block truncate text-13 leading-4 ${text ? '' : 'text-ink-2'}`}>{text || t('apps.noOpen')}</span>
      </Td>
      <Td>
        <span className="flex items-center gap-2">
          {band ? <BandShape band={band} size={13} /> : <span aria-hidden="true" className="inline-block w-[13px]" />}
          <span className={`w-9 text-end text-16 font-semibold tnum ${band ? BAND_TEXT_CLASS[band] : 'text-ink-2'}`}>{u.risk_score}</span>
          <ScoreBar breakdown={null} score={u.risk_score} band={band} />
        </span>
      </Td>
      <Td align="end" className={cn('@max-[594px]/list:hidden', u.sla_breached > 0 ? 'font-semibold' : 'text-ink-2')}>{u.sla_breached}</Td>
    </Tr>
  );
}
