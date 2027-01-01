import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listFindings, qk, toProblem } from '@/api';
import type { ApplicationPage, FindingRow } from '@/api/types';
import { BandShape, ProblemMessage, Skeleton } from '@/components';
import { InstalledVersion, LatestVersion } from '@/features/packages/VersionCells';
import { NotComparedWhy } from '@/features/packages/NotCompared';
import { purlBase, type PackageRow } from '@/features/packages/packages';
import { toBand } from '@/lib/band';
import { quoteValue } from '@/lib/grammar';
import { isNotRecognised, licenceLabel } from '@/lib/license';
import { locationOf } from '@/lib/location';
import { ApplicationPackageSeen } from './ApplicationSBOMHistorySection';
import { identityRows } from './ComponentIdentity';
import type { FindingDetailTarget } from './ChangesSection';

const OPEN = 'state:open,under_investigation,affected';
const LIMIT = 50;

/** The query of an application in the findings filter. */
export const appQuery = (app: ApplicationPage) => `app:${quoteValue(app.slug || app.name)}`;

/** One package of an application: its versions, what its SBOM states of it, and its open vulnerabilities. */
export function PackageDetail({ app, pkg, compared = true, onSelectFinding }: { app: ApplicationPage; pkg: PackageRow; compared?: boolean; onSelectFinding: (f: FindingDetailTarget) => void }) {
  const { t } = useTranslation();
  const base = purlBase(pkg.purl);
  const assetId = pkg.asset_id ?? '';
  const track = pkg.track ?? '';
  const q = [
    appQuery(app),
    assetId ? `asset:${quoteValue(assetId)}` : '',
    track ? `track:${quoteValue(track)}` : '',
    OPEN,
    `purl:${quoteValue(base)}`,
  ].filter(Boolean).join(' ');
  const facts: { term: string; value: ReactNode }[] = [
    { term: t('appSbom.colInstalled'), value: <InstalledVersion p={pkg} /> },
    { term: t('appSbom.colLatest'), value: <LatestVersion p={pkg} /> },
    ...(pkg.asset_name ? [{ term: t('appSbom.colAsset'), value: pkg.track ? t('appSbom.assetTrack', { asset: pkg.asset_name, track: pkg.track }) : pkg.asset_name }] : []),
    ...(pkg.direct ? [{ term: t('appSbom.use'), value: t('appSbom.directWhy') }] : []),
    {
      term: t('appSbom.colLicense'),
      value: (
        <>
          {licenceLabel(pkg)}
          {isNotRecognised(pkg) && <span className="block text-14 text-ink-2">{t('appSbom.notSpdx')}</span>}
          {(pkg.license_groups ?? []).length > 0 && <span className="block text-14 text-ink-2">{(pkg.license_groups ?? []).join(', ')}</span>}
        </>
      ),
    },
    ...identityRows(pkg),
  ];
  return (
    <div className="p-4">
      <h3 className="m-0 text-16 font-semibold [overflow-wrap:anywhere]">{pkg.name}</h3>
      <p className="m-0 mt-0.5 font-mono text-14 text-ink-2 [overflow-wrap:anywhere]">{pkg.purl}</p>
      <dl className="m-0 mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-15">
        {facts.map((f) => (
          <div key={f.term} className="contents">
            <dt className="text-ink-2">{f.term}</dt>
            <dd className="m-0 [overflow-wrap:anywhere]">{f.value}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-3">
        <ApplicationPackageSeen appId={app.id} purlBase={base} />
      </div>

      <section aria-labelledby="pkg-vulns" className="mt-5">
        <h4 id="pkg-vulns" className="m-0 text-15 font-semibold">{t('appSbom.openVulns')}</h4>
        {pkg.vulnerabilities === 0 ? <p className="m-0 mt-1 text-15 text-ink-2">{compared && pkg.not_compared ? <NotComparedWhy gap={pkg.not_compared} /> : t(compared ? 'appSbom.noneOpen' : 'appSbom.notComparedWhy')}</p> : <Vulnerabilities q={q} appId={app.id} base={base} assetId={assetId} assetName={pkg.asset_name} track={track} onSelectFinding={onSelectFinding} />}
      </section>
    </div>
  );
}

function Vulnerabilities({ q, appId, base, assetId, assetName, track, onSelectFinding }: { q: string; appId: string; base: string; assetId: string; assetName?: string; track: string; onSelectFinding: (f: FindingDetailTarget) => void }) {
  const { t } = useTranslation();
  const query = useQuery({
    queryKey: qk.applications.packageFindings(appId, base, assetId, track),
    queryFn: ({ signal }) => listFindings({ q, sort: '-score', limit: LIMIT, signal }),
    retry: false,
  });
  if (query.isPending) return <div role="status" aria-busy="true" aria-label={t('appSbom.drawerLoading')} className="mt-2 space-y-2"><Skeleton className="h-4 w-3/4" /><Skeleton className="h-4 w-1/2" /></div>;
  if (query.isError) return <ProblemMessage className="mt-2" problem={toProblem(query.error)} title={t('appSbom.drawerFailed')} onRetry={() => void query.refetch()} />;
  const rows = query.data.items;
  return (
    <>
      {rows.length === 0 ? (
        <p className="m-0 mt-1 text-15 text-ink-2">{t('appSbom.drawerEmpty')}</p>
      ) : (
        <ul className="m-0 mt-1 list-none divide-y divide-rule p-0">
          {rows.map((r) => <Vulnerability key={r.finding.id} row={r} assetId={assetId} assetName={assetName} onSelect={onSelectFinding} />)}
        </ul>
      )}
      <Link to="/findings" search={{ q }} className="mt-2 inline-block text-15">{t('appSbom.drawerAll')}</Link>
    </>
  );
}

function Vulnerability({ row, assetId, assetName, onSelect }: { row: FindingRow; assetId: string; assetName?: string; onSelect: (f: FindingDetailTarget) => void }) {
  const { t } = useTranslation();
  const f = row.finding;
  const fixed = locationOf(f.location).fixed_version;
  const asset = f.asset_id && f.asset_id === assetId && assetName ? assetName : f.asset_id;
  return (
    <li className="py-2">
      <button
        type="button"
        onClick={() => onSelect({
          id: f.id, vulnerability_id: f.vulnerability_id, rule_id: f.rule_id, title: f.title, severity: f.severity,
          risk_score: row.risk?.total_score ?? f.risk_score, state: f.state, asset, first_seen: f.first_seen,
        })}
        className="flex w-full items-start gap-2 text-start hover:text-accent"
      >
        <span className="mt-1"><BandShape band={toBand(f.severity)} size={14} /></span>
        <span className="min-w-0">
          <span className="font-mono text-14 font-medium">{f.vulnerability_id || f.rule_id || f.id}</span>
          <span className="block text-15 [overflow-wrap:anywhere]">{f.title}</span>
          <span className="block text-14 text-ink-2">{fixed ? t('appSbom.fixedIn', { version: fixed }) : t('appSbom.noFix')}</span>
        </span>
      </button>
    </li>
  );
}
