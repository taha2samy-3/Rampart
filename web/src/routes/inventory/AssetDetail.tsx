import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { analyzeAsset, toProblem } from '@/api';
import type { InventoryAsset } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import { BandShape, Button, IconRefresh, ProblemMessage } from '@/components';
import { absoluteDateTime, relativeDays } from '@/lib/format';

const BANDS = ['critical', 'high', 'medium', 'low'] as const;

/** One scanned target: what is open on it, the files Rampart holds of it, and a new analysis of its newest SBOM. */
export function AssetDetail({ asset: a }: { asset: InventoryAsset }) {
  const { t } = useTranslation();
  const { can } = useAccess();
  const [queued, setQueued] = useState<number | null>(null);
  const analyze = useMutation({ mutationFn: () => analyzeAsset(a.id), onMutate: () => setQueued(null), onSuccess: (r) => setQueued(r.queued) });
  const at = `/api/v1/assets/${encodeURIComponent(a.id)}`;
  const files = [
    ['sbom?format=cyclonedx', 'sbom-cyclonedx', t('inventory.fileCycloneDX')],
    ['sbom?format=spdx', 'sbom-spdx', t('inventory.fileSPDX')],
    ['vex?format=openvex', 'openvex', t('inventory.fileOpenVEX')],
    ['vex?format=cyclonedx', 'vex-cyclonedx', t('inventory.fileCycloneDXVEX')],
  ] as const;
  const has = a.component_count > 0;
  return (
    <div className="p-4">
      <h2 className="m-0 text-16 font-semibold [overflow-wrap:anywhere]">{a.name}</h2>
      <dl className="m-0 mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-15">
        <dt className="text-ink-2">{t('inventory.colKind')}</dt>
        <dd className="m-0">{t(`inventory.kind.${a.kind}`, { defaultValue: a.kind })}</dd>
        <dt className="text-ink-2">{t('inventory.colApplication')}</dt>
        <dd className="m-0">{a.application_id ? <Link to="/applications/$id" params={{ id: a.application_id }}>{a.application_name}</Link> : t('inventory.noApplication')}</dd>
        <dt className="text-ink-2">{t('inventory.lastSeen')}</dt>
        <dd className="m-0" title={absoluteDateTime(a.last_seen_at)}>{a.last_seen_at ? relativeDays(a.last_seen_at) : t('inventory.never')}</dd>
        <dt className="text-ink-2">{t('inventory.colPackages')}</dt>
        <dd className="m-0">{has ? a.component_count.toLocaleString() : t('inventory.noSbom')}</dd>
      </dl>

      <section aria-labelledby="asset-open" className="mt-5">
        <h3 id="asset-open" className="m-0 text-15 font-semibold">{t('inventory.colOpen')}</h3>
        {a.total_findings === 0 ? (
          <p className="m-0 mt-1 text-15 text-ink-2">{t('inventory.nothingOpen')}</p>
        ) : (
          <>
            <ul className="m-0 mt-1 list-none p-0 text-15">
              {BANDS.filter((b) => a[`${b}_findings`] > 0).map((b) => (
                <li key={b} className="flex items-center gap-2 py-0.5">
                  <BandShape band={b} size={14} />
                  <span className="w-20">{t(`apps.graph.band.${b}`)}</span>
                  <span className="tnum font-medium">{a[`${b}_findings`]}</span>
                </li>
              ))}
            </ul>
            <Link to="/findings" search={{ q: `asset:${a.id} state:open,under_investigation,affected` }} className="mt-1 inline-block text-15">{t('inventory.seeFindings')}</Link>
          </>
        )}
      </section>

      {has && (
        <section aria-labelledby="asset-files" className="mt-5">
          <h3 id="asset-files" className="m-0 text-15 font-semibold">{t('inventory.files')}</h3>
          <ul className="m-0 mt-1 list-none p-0 text-15">
            {files.map(([href, as, label]) => (
              <li key={as} className="py-0.5"><a href={`${at}/${href}`} download={`asset-${a.id.slice(0, 8)}-${as}.json`}>{label}</a></li>
            ))}
          </ul>
        </section>
      )}

      {has && can(a.application_id, 'analysis.run') && (
        <section aria-labelledby="asset-analyze" className="mt-5">
          <h3 id="asset-analyze" className="m-0 text-15 font-semibold">{t('inventory.analyze')}</h3>
          <p className="m-0 mt-1 text-15 text-ink-2">{t('inventory.analyzeWhy')}</p>
          <Button className="mt-2" loading={analyze.isPending} disabled={analyze.isPending} onClick={() => analyze.mutate()}>
            <IconRefresh className="size-4" />
            {t('inventory.analyzeNow')}
          </Button>
          {queued !== null && <p role="status" className="m-0 mt-2 text-15">{queued > 0 ? t('inventory.queued', { count: queued }) : t('inventory.queuedNone')}</p>}
          {analyze.isError && <ProblemMessage className="mt-2" problem={toProblem(analyze.error)} title={t('inventory.analyzeFailed')} />}
        </section>
      )}
    </div>
  );
}
