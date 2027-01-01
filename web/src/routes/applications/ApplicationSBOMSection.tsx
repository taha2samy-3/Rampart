import { IconHistory, IconPackage, IconSearch } from '@/components/icons';
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { post, qk, toProblem } from '@/api';
import type { ApplicationPage, Problem } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import {
  Button,
  EmptyState,
  IconChevronDown,
  IconRefresh,
  IconWarning,
  Input,
  Menu,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuSeparator,
  MenuTrigger,
  ProblemMessage,
  Select,
  SidePane,
  Spinner,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TBody,
  Td,
  Th,
  THead,
  Tr,
} from '@/components';
import { InstalledVersion, LatestVersion } from '@/features/packages/VersionCells';
import { NotCompared } from '@/features/packages/NotCompared';
import { isBehind, useApplicationPackages, type PackageRow } from '@/features/packages/packages';
import { VexImportDialog } from '@/features/vex/VexImportDialog';
import { cn } from '@/lib/cn';
import { relativeDays, absoluteDateTime } from '@/lib/format';
import { licenceLabel } from '@/lib/license';
import { analyzerFailed, ApplicationFreshnessSection, useApplicationFreshness } from './ApplicationFreshnessSection';
import { ApplicationSBOMHistorySection } from './ApplicationSBOMHistorySection';
import { FindingDetailModal, type FindingDetailTarget } from './ChangesSection';
import { checkState } from './PackageCheck';
import { appQuery, PackageDetail } from './PackageDetail';

const VIEWS = ['packages', 'history', 'analyzers'] as const;
type View = (typeof VIEWS)[number];

/** The packages of an application as its newest SBOMs list them, the uploads before them, and who analysed them. */
export function ApplicationSBOMSection({ app, onSelectFinding }: { app: ApplicationPage; onSelectFinding?: (f: FindingDetailTarget) => void }) {
  const { t } = useTranslation();
  const [view, setView] = useState<View>('packages');
  const [localFinding, setLocalFinding] = useState<FindingDetailTarget | null>(null);
  const freshness = useApplicationFreshness(app.id);
  const sbom = freshness.data?.sbom;
  const check = freshness.data ? checkState(freshness.data) : undefined;
  const failing = (freshness.data?.analyzers ?? []).filter(analyzerFailed).length;

  return (
    <section aria-labelledby="app-sbom-section">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="app-sbom-section" className="m-0 text-18 font-semibold text-ink">{t('appSbom.title')}</h2>
          {freshness.data && (
            <p className="m-0 mt-0.5 text-15 text-ink-2" title={sbom ? absoluteDateTime(sbom.at) : undefined}>
              {sbom ? t('appSbom.newest', { count: sbom.components, when: relativeDays(sbom.at) }) : t('appSbom.noSbom')}
            </p>
          )}
          {check && check !== 'done' && check !== 'noSbom' && check !== 'failed' && (
            <p className="m-0 max-w-[80ch] text-15">
              {(check === 'noAnalyzer' || check === 'noData') && <IconWarning className="me-1.5 inline size-4 align-[-0.15em] text-critical" aria-hidden />}
              {t(`check.${check}`)}{' '}
              {check === 'noAnalyzer' && <Link to="/parsers" search={{ tab: 'analyzers' }}>{t('check.openAnalyzers')}</Link>}
              {check === 'noData' && <Link to="/feeds">{t('check.openFeeds')}</Link>}
            </p>
          )}
          {failing > 0 && (
            <p className="m-0 text-15">
              {t('freshness.failing', { count: failing })}{' '}
              <button type="button" className="text-accent underline underline-offset-2" onClick={() => setView('analyzers')}>{t('freshness.seeAnalyzers')}</button>
            </p>
          )}
        </div>
        <Actions app={app} />
      </div>

      <Tabs value={view} onValueChange={(v) => setView(VIEWS.find((x) => x === v) ?? 'packages')} className="mt-3">
        <TabsList label={t('appSbom.view')}>
          <TabsTrigger value="packages" icon={IconPackage}>{t('appSbom.viewPackages')}</TabsTrigger>
          <TabsTrigger value="history" icon={IconHistory}>{t('appSbom.viewHistory')}</TabsTrigger>
          <TabsTrigger value="analyzers" icon={IconSearch}>{t('appSbom.viewAnalyzers')}</TabsTrigger>
        </TabsList>
        <TabsContent value="packages" className="focus-visible:outline-none">
          <Packages app={app} compared={check === undefined || check === 'done'} onSelectFinding={onSelectFinding ?? setLocalFinding} />
        </TabsContent>
        <TabsContent value="history" className="focus-visible:outline-none">
          <ApplicationSBOMHistorySection appId={app.id} />
        </TabsContent>
        <TabsContent value="analyzers" className="focus-visible:outline-none">
          <ApplicationFreshnessSection appId={app.id} />
        </TabsContent>
      </Tabs>

      {localFinding && <FindingDetailModal change={localFinding} onClose={() => setLocalFinding(null)} />}
    </section>
  );
}

/** Ask the analyzers again, take in decisions, and download what Rampart holds. */
function Actions({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const { can } = useAccess();
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState('');
  const [importing, setImporting] = useState(false);
  const [failed, setFailed] = useState<Problem | null>(null);

  const refetch = () => {
    void queryClient.invalidateQueries({ queryKey: qk.applications.freshness(app.id) });
    void queryClient.invalidateQueries({ queryKey: qk.applications.components(app.id) });
  };
  const check = async () => {
    setBusy(true);
    setFailed(null);
    setSaid('');
    try {
      const res = await post<{ message: string }>(`/api/v1/applications/${encodeURIComponent(app.id)}/refresh-vulnerabilities`, {});
      setSaid(res.message);
      refetch();
      window.setTimeout(refetch, 4000);
    } catch (err) {
      setFailed(toProblem(err));
    } finally {
      setBusy(false);
    }
  };

  const at = `/api/v1/applications/${encodeURIComponent(app.id)}`;
  const name = app.slug || 'application';
  const file = (href: string, as: string, label: string) => (
    <MenuItem asChild>
      <a href={`${at}/${href}`} download={`${name}-${as}.json`} className="text-15 text-ink no-underline hover:text-accent">{label}</a>
    </MenuItem>
  );
  return (
    <div className="flex max-w-[60ch] flex-col items-end gap-2 max-sm:items-start">
      <div className="flex flex-wrap items-center justify-end gap-2 max-sm:justify-start">
        {can(app.id, 'analysis.run') && (
          <Button loading={busy} disabled={busy} onClick={() => void check()} title={t('appSbom.checkAgainWhy')}>
            <IconRefresh className="size-4" />
            {t('appSbom.checkAgain')}
          </Button>
        )}
        {can(app.id, 'findings.triage') && <Button onClick={() => setImporting(true)}>{t('vexImport.open')}</Button>}
        <Menu>
          <MenuTrigger asChild>
            <Button>
              {t('appSbom.download')}
              <IconChevronDown width={16} height={16} />
            </Button>
          </MenuTrigger>
          <MenuContent align="end">
            <MenuLabel>{t('appSbom.downloadSbom')}</MenuLabel>
            {file('sbom?format=cyclonedx', 'sbom-cyclonedx', 'CycloneDX')}
            {file('sbom?format=spdx', 'sbom-spdx', 'SPDX')}
            <MenuSeparator />
            <MenuLabel>{t('appSbom.downloadVex')}</MenuLabel>
            {file('vex?format=cyclonedx', 'vex-cyclonedx', 'CycloneDX VEX')}
            {file('vex?format=openvex', 'openvex', 'OpenVEX')}
          </MenuContent>
        </Menu>
      </div>
      {said && <p role="status" className="m-0 text-15 text-ink-2">{said}</p>}
      {failed && <ProblemMessage problem={failed} title={t('appSbom.checkFailed')} />}
      <VexImportDialog app={app} open={importing} onOpenChange={setImporting} />
    </div>
  );
}

const keyOf = (p: PackageRow) => `${p.asset_id ?? ''}|${p.track ?? ''}|${p.purl}`;
const STEP = 200;

const matches = (p: PackageRow, needle: string) =>
  !needle || [p.name, p.purl, p.version, p.asset_name, p.track, licenceLabel(p)].some((v) => (v ?? '').toLowerCase().includes(needle));

function Packages({ app, compared, onSelectFinding }: { app: ApplicationPage; compared: boolean; onSelectFinding: (f: FindingDetailTarget) => void }) {
  const { t } = useTranslation();
  const query = useApplicationPackages(app.id);
  const [search, setSearch] = useState('');
  const [which, setWhich] = useState('all');
  const [picked, setPicked] = useState<string | null>(null);
  const [limit, setLimit] = useState(STEP);

  if (query.isPending) return <div className="flex h-32 items-center justify-center"><Spinner /></div>;
  if (query.isError) return <ProblemMessage className="mt-4" problem={toProblem(query.error)} title={t('appSbom.loadFailed')} onRetry={() => void query.refetch()} />;
  const { rows: all, total, truncated } = query.data;
  if (all.length === 0) return <EmptyState title={t('appSbom.empty')}>{t('appSbom.emptyBody')}</EmptyState>;

  const vulnerable = all.filter((p) => p.vulnerabilities > 0).length;
  const behind = all.filter(isBehind).length;
  // Before any comparison the line above the tabs says that nothing was compared; this is for the ones a comparison left out.
  const left = compared ? all.filter((p) => p.not_compared).length : 0;
  // A package with an open vulnerability was compared by something, a scanner whose report was uploaded: "none open" then
  // says what is known. With no analysis and no vulnerability at all, "none" would be a promise nobody checked.
  const none = compared || vulnerable > 0 ? t('appSbom.none') : t('appSbom.notCompared');
  const manyAssets = new Set(all.map((p) => `${p.asset_id ?? ''}|${p.track ?? ''}`)).size > 1;
  const needle = search.trim().toLowerCase();
  const rows = all.filter((p) => matches(p, needle) && (which === 'vulnerable' ? p.vulnerabilities > 0 : which === 'behind' ? isBehind(p) : which === 'left' ? Boolean(p.not_compared) : true));
  const selected = all.find((p) => keyOf(p) === picked);
  const counts = [t('appSbom.count', { count: total }), vulnerable > 0 && t('appSbom.vulnerable', { count: vulnerable }), behind > 0 && t('appSbom.behind', { count: behind }), left > 0 && t('appSbom.left', { count: left })].filter(Boolean).join(', ');

  return (
    <>
      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Input className="w-64 max-sm:w-full" aria-label={t('appSbom.filter')} placeholder={t('appSbom.filter')} value={search} onChange={(e) => { setSearch(e.target.value); setLimit(STEP); }} />
        <Select
          label={t('appSbom.show')}
          value={which}
          onValueChange={(v) => { setWhich(v); setLimit(STEP); }}
          options={[{ value: 'all', label: t('appSbom.showAll') }, { value: 'vulnerable', label: t('appSbom.showVulnerable') }, { value: 'behind', label: t('appSbom.showBehind') }, ...(left > 0 ? [{ value: 'left', label: t('appSbom.showLeft') }] : [])]}
        />
        <p className="m-0 text-15 text-ink-2">{counts}</p>
        {vulnerable > 0 && <Link to="/findings" search={{ q: `${appQuery(app)} state:open,under_investigation,affected` }} className="text-15 sm:ms-auto">{t('appSbom.allFindings')}</Link>}
      </div>
      {left > 0 && <p className="m-0 mt-2 max-w-[90ch] text-15 text-ink-2"><NotCompared rows={all} /></p>}
      {truncated && <p className="m-0 mt-2 text-15">{t('appSbom.truncated', { shown: all.length, total })}</p>}

      {rows.length === 0 ? (
        <EmptyState title={t('appSbom.empty')}>{t('appSbom.emptyFilter')}</EmptyState>
      ) : (
        <div className={cn('mt-3 grid grid-cols-1', selected && 'lg:grid-cols-[minmax(0,1fr)_24rem]')}>
          <div className="@container/list min-w-0">
            <Table aria-label={t('appSbom.table')}>
              <colgroup>
                <col /><col className="w-[124px] @max-[594px]/list:w-[104px] @max-[420px]/list:hidden" /><col className="w-[178px] @max-[594px]/list:hidden" />
                {manyAssets && <col className="w-[160px] @max-[731px]/list:hidden" />}
                <col className="w-[168px] @max-[731px]/list:hidden" /><col className="w-[128px]" />
              </colgroup>
              <THead>
                <tr>
                  <Th>{t('appSbom.colPackage')}</Th>
                  <Th className="@max-[420px]/list:hidden">{t('appSbom.colInstalled')}</Th>
                  <Th className="@max-[594px]/list:hidden">{t('appSbom.colLatest')}</Th>
                  {manyAssets && <Th className="@max-[731px]/list:hidden">{t('appSbom.colAsset')}</Th>}
                  <Th className="@max-[731px]/list:hidden">{t('appSbom.colLicense')}</Th>
                  <Th align="end">{t('appSbom.colVulns')}</Th>
                </tr>
              </THead>
              <TBody>
                {rows.slice(0, limit).map((p) => {
                  const k = keyOf(p);
                  const licence = licenceLabel(p);
                  return (
                    <Tr key={k} selected={k === picked} className="h-12">
                      <Td>
                        <button type="button" data-row-id={k} aria-pressed={k === picked} onClick={() => setPicked(k)} className="block max-w-full text-start hover:text-accent">
                          <span className="block truncate font-medium">{p.name}</span>
                          <span className="block truncate font-mono text-14 text-ink-2" title={p.purl}>{p.purl}</span>
                        </button>
                      </Td>
                      {/* The purl under the name ends in the version. */}
                      <Td className="@max-[420px]/list:hidden"><InstalledVersion p={p} /></Td>
                      <Td className="@max-[594px]/list:hidden"><LatestVersion p={p} /></Td>
                      {manyAssets && (
                        <Td className="@max-[731px]/list:hidden">
                          <span className="block truncate" title={p.asset_name}>{p.asset_name}</span>
                          <span className="block truncate text-14 text-ink-2">{p.track}</span>
                        </Td>
                      )}
                      <Td className="@max-[731px]/list:hidden" title={licence}>{licence}</Td>
                      <Td align="end" className={p.vulnerabilities > 0 ? 'font-semibold' : 'text-ink-2'}>
                        {p.vulnerabilities > 0 ? t('appSbom.open', { count: p.vulnerabilities }) : p.not_compared ? t('appSbom.notCompared') : none}
                      </Td>
                    </Tr>
                  );
                })}
              </TBody>
            </Table>
            {rows.length > limit && (
              <Button variant="ghost" className="mt-2" onClick={() => setLimit(limit + STEP)}>{t('appSbom.showMore', { count: Math.min(STEP, rows.length - limit) })}</Button>
            )}
          </div>
          {selected && (
            <SidePane flow label={t('appSbom.detail')} rowId={keyOf(selected)} onClose={() => setPicked(null)}>
              <PackageDetail key={keyOf(selected)} app={app} pkg={selected} compared={compared || vulnerable > 0} onSelectFinding={onSelectFinding} />
            </SidePane>
          )}
        </div>
      )}
    </>
  );
}
