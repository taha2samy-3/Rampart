import type { ReactNode } from 'react';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import type { AppSummary, HierarchyUnit } from '@/api/types';
import { BandMixBar, BandShape, BAND_TEXT_CLASS, ScoreBar } from '@/components';
import { openText, whereText, worstBand } from '@/lib/apps';
import { cn } from '@/lib/cn';
import { absoluteDate, shortAge } from '@/lib/format';

/** Compact live overview card for one Business unit (`HierarchyNode`). Bound strictly to GET /api/v1/hierarchy. */
export function UnitSummaryCard({ unit: u, maxOpen }: { unit: HierarchyUnit; maxOpen: number }) {
  const { t } = useTranslation();
  const band = worstBand(u.open);
  const text = openText(u.open, t);
  return (
    <div className="flex flex-col gap-3">
      <div>
        <div className="flex items-center gap-2">
          {band && <BandShape band={band} size={13} />}
          <h2 className="m-0 text-16 font-semibold text-ink">{u.name}</h2>
        </div>
        <div className="mt-0.5 break-all font-mono text-13 text-ink-2">{u.path}</div>
        {u.tags && u.tags.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {u.tags.map((tag) => (
              <span key={tag} className="rounded border border-rule bg-chrome px-1.5 py-0.5 text-12 text-ink-2">
                {tag}
              </span>
            ))}
          </div>
        )}
      </div>

      <div>
        <div className="mb-1 text-12 text-ink-2">{t('apps.colOpen')}</div>
        <BandMixBar open={u.open} max={maxOpen} label={text || t('apps.noOpen')} />
        <div className={cn('mt-1 text-13', text ? 'text-ink' : 'text-ink-2')}>{text || t('apps.noOpen')}</div>
      </div>

      <div className="grid grid-cols-2 gap-3 border-y border-rule py-2.5 text-13">
        <div>
          <div className="text-12 text-ink-2">{t('apps.colRisk')}</div>
          <div className="mt-0.5 flex items-center gap-2">
            <span className={cn('text-16 font-semibold tnum', band ? BAND_TEXT_CLASS[band] : 'text-ink-2')}>{u.risk_score}</span>
            <ScoreBar breakdown={null} score={u.risk_score} band={band} />
          </div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('apps.colBreached')}</div>
          <div className={cn('mt-0.5 text-16 font-semibold tnum', u.sla_breached > 0 ? 'text-ink' : 'text-ink-2')}>{u.sla_breached}</div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('units.colApps')}</div>
          <div className="mt-0.5 text-15 font-medium tnum text-ink">{u.app_count}</div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('units.subUnits')}</div>
          <div className="mt-0.5 text-15 font-medium tnum text-ink">{u.children_count}</div>
        </div>
      </div>

      <div className="text-13">
        <div className="text-12 text-ink-2">{t('units.declaredBy')}</div>
        <div className="mt-0.5 font-mono text-12 text-ink">
          {u.resource || <span className="font-sans text-ink-2">{t('units.implicitNode')}</span>}
        </div>
      </div>

      <Link
        to="/findings"
        search={{ q: `hierarchy:${u.path} state:open,under_investigation,affected` }}
        className="text-14 font-medium text-accent hover:underline"
      >
        {t('units.openFindingsLink')}
      </Link>
    </div>
  );
}

/** Compact live overview card for one Application. Bound strictly to GET /api/v1/applications. */
export function AppSummaryCard({ app, maxOpen }: { app: AppSummary; maxOpen: number }) {
  const { t } = useTranslation();
  const band = worstBand(app.open);
  const text = openText(app.open, t);
  const where = whereText(app, t);
  const appFilter = app.slug || `"${app.name}"`;
  return (
    <div className="flex flex-col gap-3">
      <div>
        <div className="flex items-center gap-2">
          {band && <BandShape band={band} size={13} />}
          <h2 className="m-0 text-16 font-semibold text-ink">{app.name}</h2>
        </div>
        <div className="mt-0.5 text-13 text-ink-2">
          {where ? `${where}. ` : ''}
          {t('apps.criticality', { level: app.business_criticality })}
          {app.internet_facing ? `, ${t('apps.internetFacing')}` : ''}
        </div>
        {app.tags && app.tags.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {app.tags.map((tag) => (
              <span key={tag} className="rounded border border-rule bg-chrome px-1.5 py-0.5 text-12 text-ink-2">
                {tag}
              </span>
            ))}
          </div>
        )}
      </div>

      <div>
        <div className="mb-1 text-12 text-ink-2">{t('apps.colOpen')}</div>
        <BandMixBar open={app.open} max={maxOpen} label={text || t('apps.noOpen')} />
        <div className={cn('mt-1 text-13', text ? 'text-ink' : 'text-ink-2')}>{text || t('apps.noOpen')}</div>
      </div>

      <div className="grid grid-cols-2 gap-3 border-y border-rule py-2.5 text-13">
        <div>
          <div className="text-12 text-ink-2">{t('apps.colRisk')}</div>
          <div className="mt-0.5 flex items-center gap-2">
            <span className={cn('text-16 font-semibold tnum', band ? BAND_TEXT_CLASS[band] : 'text-ink-2')}>{app.risk_score}</span>
            <ScoreBar breakdown={null} score={app.risk_score} band={band} />
          </div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('apps.colBreached')}</div>
          <div className={cn('mt-0.5 text-16 font-semibold tnum', app.sla_breached > 0 ? 'text-ink' : 'text-ink-2')}>{app.sla_breached}</div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('apps.exposure')}</div>
          <div className="mt-0.5 text-15 font-medium tnum text-ink">{app.exposure_count}</div>
        </div>
        <div>
          <div className="text-12 text-ink-2">{t('apps.colScan')}</div>
          <div
            className={cn('mt-0.5 text-13', app.last_scan ? 'text-ink' : 'text-ink-2')}
            title={app.last_scan ? absoluteDate(app.last_scan) : undefined}
          >
            {app.last_scan ? shortAge(app.last_scan) : t('apps.notScannedYet')}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-14 font-medium">
        <Link to="/applications/$id" params={{ id: app.id }} className="text-accent hover:underline">
          {t('apps.openAppLink')}
        </Link>
        <Link
          to="/findings"
          search={{ q: `app:${appFilter} state:open,under_investigation,affected` }}
          className="text-accent hover:underline"
        >
          {t('units.openFindingsLink')}
        </Link>
      </div>
    </div>
  );
}

/** Zero-shift floating summary card for table hover/focus previews. */
export function FloatingSummaryCard({
  label,
  onMouseEnter,
  onMouseLeave,
  children,
}: {
  label: string;
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  children: ReactNode;
}) {
  return (
    <aside
      aria-label={label}
      onMouseEnter={onMouseEnter}
      onMouseLeave={onMouseLeave}
      className="fixed bottom-4 end-4 z-30 w-[320px] max-w-[calc(100vw-2rem)] rounded-lg border border-rule bg-surface p-4 shadow-lg"
    >
      {children}
    </aside>
  );
}
