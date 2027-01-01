import { IconPackage, IconServer } from '@/components/icons';
import { PageTitle } from '@/app/PageTitle';
import { useDeferredValue, useEffect, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { get, qk, toProblem } from '@/api';
import type { InventoryAsset } from '@/api/types';
import { EmptyState, Input, ProblemMessage, SidePane, Spinner, Table, Tabs, TabsContent, TabsList, TabsTrigger, TBody, Td, Th, THead, Tr } from '@/components';
import { InstalledVersion, LatestVersion } from '@/features/packages/VersionCells';
import { purlBase, type PackageRow } from '@/features/packages/packages';
import { cn } from '@/lib/cn';
import { licenceLabel } from '@/lib/license';
import { AssetDetail } from './AssetDetail';

type Tab = 'assets' | 'components';
/** The most assets the server lists (inventoryAssetLimit). */
const ASSET_LIMIT = 1000;

/** What Rampart knows of: the targets that were scanned, and the packages their SBOMs list. */
export function InventoryRoute() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<Tab>('assets');
  const [search, setSearch] = useState('');
  useEffect(() => {
    document.title = `${t('nav.inventory')} · Rampart`;
  }, [t]);

  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto px-6 py-5 max-sm:px-4">
      <PageTitle nav="inventory">{t('nav.inventory')}</PageTitle>
      <p className="m-0 mt-1 text-15 text-ink-2">{t('inventory.subtitle')}</p>
      <Tabs value={tab} onValueChange={(v) => { setTab(v as Tab); setSearch(''); }} className="mt-3">
        <TabsList label={t('nav.inventory')}>
          <TabsTrigger value="assets" icon={IconServer}>{t('inventory.assetsTab')}</TabsTrigger>
          <TabsTrigger value="components" icon={IconPackage}>{t('inventory.componentsTab')}</TabsTrigger>
        </TabsList>
        <Input
          className="mt-4 w-72 max-sm:w-full"
          aria-label={t(tab === 'assets' ? 'inventory.filterAssets' : 'inventory.filterComponents')}
          placeholder={t(tab === 'assets' ? 'inventory.filterAssets' : 'inventory.filterComponents')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <TabsContent value="assets" className="mt-3 focus-visible:outline-none"><Assets needle={search.trim().toLowerCase()} /></TabsContent>
        <TabsContent value="components" className="mt-3 focus-visible:outline-none"><Components search={search.trim()} /></TabsContent>
      </Tabs>
    </div>
  );
}

const Loading = () => <div className="flex h-48 items-center justify-center"><Spinner /></div>;

function Assets({ needle }: { needle: string }) {
  const { t } = useTranslation();
  const [picked, setPicked] = useState<string | null>(null);
  const q = useQuery({
    queryKey: qk.inventory.all(),
    // A failed load is an error here, never an empty list: a missing endpoint once looked like "no assets yet".
    queryFn: async ({ signal }) => (await get<{ assets: InventoryAsset[] | null }>('/api/v1/inventory', { signal })).assets ?? [],
  });
  if (q.isPending) return <Loading />;
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('inventory.loadFailed')} onRetry={() => void q.refetch()} />;
  if (q.data.length === 0) return <EmptyState title={t('inventory.noAssets')}>{t('inventory.noAssetsBody')}</EmptyState>;

  const rows = q.data.filter((a) => !needle || a.name.toLowerCase().includes(needle) || (a.application_name ?? '').toLowerCase().includes(needle));
  const selected = q.data.find((a) => a.id === picked);
  return (
    <>
      {q.data.length >= ASSET_LIMIT && <p className="m-0 mb-2 text-15">{t('inventory.assetsCut', { count: ASSET_LIMIT })}</p>}
      {rows.length === 0 ? (
        <EmptyState title={t('inventory.noAssets')}>{t('inventory.noMatch')}</EmptyState>
      ) : (
        <div className={cn('grid grid-cols-1', selected && 'lg:grid-cols-[minmax(0,1fr)_22rem]')}>
          <div className="@container/list min-w-0">
            <Table aria-label={t('inventory.assetsTable')}>
              <colgroup>
                <col /><col className="w-[120px] @max-[594px]/list:hidden" /><col className="w-[190px] @max-[731px]/list:hidden" />
                <col className="w-[84px] @max-[420px]/list:hidden" /><col className="w-[68px] @max-[420px]/list:hidden" /><col className="w-[72px]" />
              </colgroup>
              <THead>
                <tr>
                  <Th>{t('inventory.colAsset')}</Th>
                  <Th className="@max-[594px]/list:hidden">{t('inventory.colKind')}</Th>
                  <Th className="@max-[731px]/list:hidden">{t('inventory.colApplication')}</Th>
                  <Th align="end" className="@max-[420px]/list:hidden">{t('apps.graph.band.critical')}</Th>
                  <Th align="end" className="@max-[420px]/list:hidden">{t('apps.graph.band.high')}</Th>
                  <Th align="end">{t('inventory.colAll')}</Th>
                </tr>
              </THead>
              <TBody>
                {rows.map((a) => (
                  <Tr key={a.id} selected={a.id === picked} className="h-11">
                    <Td>
                      <button type="button" data-row-id={a.id} aria-pressed={a.id === picked} onClick={() => setPicked(a.id)} title={a.name} className="block max-w-full truncate text-start font-medium hover:text-accent">{a.name}</button>
                    </Td>
                    <Td className="text-ink-2 @max-[594px]/list:hidden">{t(`inventory.kind.${a.kind}`, { defaultValue: a.kind })}</Td>
                    <Td className="@max-[731px]/list:hidden" title={a.application_name}>{a.application_name || <span className="text-ink-2">{t('inventory.noApplication')}</span>}</Td>
                    <Td align="end" className={cn('@max-[420px]/list:hidden', a.critical_findings > 0 ? 'font-semibold text-critical' : 'text-ink-2')}>{a.critical_findings}</Td>
                    <Td align="end" className={cn('@max-[420px]/list:hidden', a.high_findings > 0 ? 'font-semibold' : 'text-ink-2')}>{a.high_findings}</Td>
                    <Td align="end" className={a.total_findings > 0 ? 'font-medium' : 'text-ink-2'}>{a.total_findings}</Td>
                  </Tr>
                ))}
              </TBody>
            </Table>
          </div>
          {selected && (
            <SidePane flow label={t('inventory.assetDetail')} rowId={selected.id} onClose={() => setPicked(null)}>
              <AssetDetail key={selected.id} asset={selected} />
            </SidePane>
          )}
        </div>
      )}
    </>
  );
}

interface ComponentsAnswer { components: PackageRow[] | null; total?: number; truncated?: boolean }

const holds = (c: PackageRow, needle: string) =>
  [c.name, c.purl, c.version, c.application_name, c.asset_name, c.track].some((v) => (v ?? '').toLowerCase().includes(needle));

function Components({ search }: { search: string }) {
  const { t } = useTranslation();
  const asked = useDeferredValue(search);
  const load = (q: string) => async ({ signal }: { signal: AbortSignal }) => {
    const res = await get<ComponentsAnswer>('/api/v1/inventory/components', { signal, query: q ? { q } : {} });
    const rows = res.components ?? [];
    return { rows, total: res.total ?? rows.length, truncated: res.truncated ?? false };
  };
  const all = useQuery({ queryKey: qk.inventory.components(''), queryFn: load('') });
  // The server sends the first packages only. Past them the words are searched on the server: a filter over what was
  // sent would say "none" of a package that is there.
  const onServer = Boolean(all.data?.truncated) && asked !== '';
  const found = useQuery({ queryKey: qk.inventory.components(asked), queryFn: load(asked), enabled: onServer, placeholderData: keepPreviousData });
  const q = onServer ? found : all;

  if (q.isPending) return <Loading />;
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('inventory.loadFailed')} onRetry={() => void q.refetch()} />;
  if (!asked && q.data.rows.length === 0) return <EmptyState title={t('inventory.noComponents')}>{t('inventory.noComponentsBody')}</EmptyState>;
  const needle = asked.toLowerCase();
  const rows = onServer || !needle ? q.data.rows : q.data.rows.filter((c) => holds(c, needle));
  if (rows.length === 0) return <EmptyState title={t('inventory.noComponents')}>{t('inventory.noMatch')}</EmptyState>;
  return (
    <div className="@container/list">
      {q.data.truncated && <p className="m-0 mb-2 text-15">{t('inventory.truncated', { shown: q.data.rows.length, total: q.data.total })}</p>}
      <Table aria-label={t('inventory.componentsTable')}>
        <colgroup>
          <col /><col className="w-[124px] @max-[420px]/list:hidden" /><col className="w-[178px] @max-[594px]/list:hidden" />
          <col className="w-[210px] @max-[731px]/list:hidden" /><col className="w-[150px] @max-[960px]/list:hidden" /><col className="w-[128px]" />
        </colgroup>
        <THead>
          <tr>
            <Th>{t('appSbom.colPackage')}</Th>
            <Th className="@max-[420px]/list:hidden">{t('appSbom.colInstalled')}</Th>
            <Th className="@max-[594px]/list:hidden">{t('appSbom.colLatest')}</Th>
            <Th className="@max-[731px]/list:hidden">{t('inventory.colWhere')}</Th>
            <Th className="@max-[960px]/list:hidden">{t('appSbom.colLicense')}</Th>
            <Th align="end">{t('appSbom.colVulns')}</Th>
          </tr>
        </THead>
        <TBody>
          {rows.map((c) => {
            const where = [c.asset_name, c.track].filter(Boolean).join(', ');
            return (
              <Tr key={`${c.asset_id ?? ''}|${c.track ?? ''}|${c.purl}`} className="h-12">
                <Td>
                  <span className="block truncate font-medium" title={c.name}>{c.name}</span>
                  <span className="block truncate font-mono text-14 text-ink-2" title={c.purl}>{c.purl}</span>
                </Td>
                <Td className="@max-[420px]/list:hidden"><InstalledVersion p={c} /></Td>
                <Td className="@max-[594px]/list:hidden"><LatestVersion p={c} /></Td>
                <Td className="@max-[731px]/list:hidden">
                  <span className="block truncate" title={c.application_name}>{c.application_name || <span className="text-ink-2">{t('inventory.noApplication')}</span>}</span>
                  <span className="block truncate text-14 text-ink-2" title={where}>{where}</span>
                </Td>
                <Td className="@max-[960px]/list:hidden" title={licenceLabel(c)}>{licenceLabel(c)}</Td>
                <Td align="end">
                  {c.vulnerabilities > 0
                    ? <Link to="/findings" search={{ q: `purl:"${purlBase(c.purl)}" state:open,under_investigation,affected` }}>{t('appSbom.open', { count: c.vulnerabilities })}</Link>
                    : <span className="text-ink-2">{t('appSbom.none')}</span>}
                </Td>
              </Tr>
            );
          })}
        </TBody>
      </Table>
    </div>
  );
}
