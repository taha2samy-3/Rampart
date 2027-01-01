import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from '@tanstack/react-router';
import { toProblem } from '@/api';
import type { ApplicationFreshness, FreshnessAnalyzer } from '@/api/types';
import { IconWarning, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { NotCompared } from '@/features/packages/NotCompared';
import { useApplicationPackages } from '@/features/packages/packages';
import { absoluteDateTime, sinceShort } from '@/lib/format';
import { analyzerFailed, useApplicationFreshness } from './ApplicationFreshnessSection';

export type CheckState = 'done' | 'noSbom' | 'noAnalyzer' | 'running' | 'waiting' | 'noData' | 'failed' | 'notApplicable';

/** Whether the packages of the application were compared with known vulnerabilities, and if not, what is missing. */
export function checkState({ sbom, analyzers }: Pick<ApplicationFreshness, 'sbom' | 'analyzers'>): CheckState {
  const any = (...states: FreshnessAnalyzer['state'][]) => analyzers.some((a) => states.includes(a.state));
  if (any('completed')) return 'done'; // one that finished is an answer, whatever the others did
  if (!sbom) return 'noSbom';
  if (analyzers.length === 0) return 'noAnalyzer';
  if (any('running', 'pending')) return 'running';
  if (any('no_data')) return 'noData';
  if (analyzers.some(analyzerFailed)) return 'failed';
  if (any('not_analysed')) return 'waiting';
  return 'notApplicable';
}

/**
 * Why there are vulnerabilities below, or none. A package has a CVE here only when three things are there: a list of
 * packages, a database of vulnerabilities, and something that compares the two. The table has a row for each, so an empty
 * list is never taken for "nothing is wrong" when nothing was compared.
 */
export function PackageCheck({ appId }: { appId: string }) {
  const { t } = useTranslation();
  const q = useApplicationFreshness(appId);
  const packages = useApplicationPackages(appId);
  if (q.isPending) return <Skeleton className="h-36 w-full" />;
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('check.loadFailed')} onRetry={() => void q.refetch()} />;

  const { sbom, analyzers, feeds } = q.data;
  const state = checkState(q.data);
  const done = analyzers.filter((a) => a.state === 'completed');
  // Two analyzers may find the same vulnerability, so their counts are not added up: each row has its own.
  const found = done.every((a) => a.findings === 0) ? 0 : done.length === 1 ? done[0]?.findings : undefined;
  const bad = state === 'noAnalyzer' || state === 'failed' || state === 'noData' || state === 'noSbom';
  // Only the built-in matcher reads the database of the feeds; an external analyzer has its own.
  const osv = analyzers.length === 0 || analyzers.some((a) => a.kind === 'sbom') ? feeds.find((f) => f.name === 'osv') : undefined;
  const loaded = Boolean(osv?.last_sync);
  const packagesReady = state === 'done' && packages.isSuccess;
  const packagesTruncated = Boolean(packagesReady && packages.data.truncated);
  const left = packagesReady ? packages.data.rows.filter((p) => p.not_compared) : [];
  const summaryText = (() => {
    if (state !== 'done') return t(`check.${state}`);
    const foundSuffix = found === undefined ? '' : ` ${t('check.found', { count: found })}`;
    if (packages.isPending) return `Checking package comparison coverage…${foundSuffix}`;
    if (packages.isError) return `Analysis finished, but package comparison coverage could not be verified.${foundSuffix}`;
    if (packagesTruncated) {
      return left.length > 0
        ? `At least ${left.length} package(s) in the first ${packages.data.rows.length} of ${packages.data.total} loaded could not be compared (partial check).${foundSuffix}`
        : `Checked the first ${packages.data.rows.length} of ${packages.data.total} packages; remaining packages were not verified in this view.${foundSuffix}`;
    }
    return `${left.length > 0 ? t('check.doneExcept', { count: left.length }) : t('check.done', { count: sbom?.components ?? 0 })}${foundSuffix}`;
  })();

  return (
    <section aria-labelledby="app-check">
      <h2 id="app-check" className="m-0 text-16 font-semibold">{t('check.title')}</h2>
      <p className="m-0 mt-1 flex max-w-[80ch] items-start gap-2 text-15">
        {(bad || (state === 'done' && packages.isError)) && <IconWarning className="mt-0.5 size-4 shrink-0 text-critical" aria-hidden />}
        <span>
          {summaryText}
          {bad && state !== 'noSbom' && ` ${t('check.below')}`}
        </span>
      </p>
      {state === 'done' && packages.isError && (
        <ProblemMessage
          className="mt-2"
          problem={toProblem(packages.error)}
          title="Could not verify package comparison coverage"
          onRetry={() => void packages.refetch()}
        />
      )}
      <Table aria-labelledby="app-check" className="mt-2">
        <colgroup><col className="w-[34%] max-sm:w-[44%]" /><col /><col className="w-[118px] max-sm:hidden" /></colgroup>
        <THead>
          <tr>
            <Th>{t('check.colNeeds')}</Th>
            <Th>{t('check.colState')}</Th>
            <Th className="max-sm:hidden">{t('check.colWhen')}</Th>
          </tr>
        </THead>
        <TBody>
          <Row what={t('check.packages')} missing={!sbom} state={sbom ? t('check.packagesRead', { count: sbom.components }) : t('check.packagesNone')} at={sbom?.at} />
          {osv && (
            <Row
              what={t('check.database')}
              missing={!loaded}
              state={t(`check.db_${loaded ? 'loaded' : osv.status}`, { defaultValue: t('check.db_idle') })}
              why={loaded ? undefined : osv.error}
              link={<Link to="/feeds">{t('check.openFeeds')}</Link>}
              at={osv.last_sync}
            />
          )}
          {analyzers.map((a) => (
            <Row
              key={`${a.kind}-${a.name}`}
              what={t('check.comparedBy', { name: a.name })}
              missing={analyzerFailed(a) || a.state === 'no_data'}
              state={a.state === 'completed' ? t('check.analyzerFound', { count: a.findings }) : t(`freshness.state.${a.state}`, { defaultValue: a.state })}
              why={a.state === 'completed' ? undefined : a.error}
              at={a.last_analysed_at}
            />
          ))}
          {left.length > 0 && (
            <Row
              what={t('check.left')}
              missing
              state={packagesTruncated ? `At least ${left.length} (partial: first ${packages.data!.rows.length} of ${packages.data!.total})` : t('check.leftCount', { count: left.length })}
              why={<NotCompared rows={left} />}
              at={null}
            />
          )}
          {analyzers.length === 0 && (
            <Row what={t('check.comparison')} missing state={t('check.noneInstalled')} link={<Link to="/parsers" search={{ tab: 'analyzers' }}>{t('check.openAnalyzers')}</Link>} />
          )}
        </TBody>
      </Table>
    </section>
  );
}

function Row({ what, state, why, at, link, missing }: { what: string; state: string; why?: ReactNode; at?: string | null; link?: ReactNode; missing?: boolean }) {
  const { t } = useTranslation();
  return (
    <Tr className="h-10 align-top [&>td]:py-2">
      <Td className="whitespace-normal font-medium [overflow-wrap:anywhere]">{what}</Td>
      <Td className="whitespace-normal">
        <span className={missing ? 'font-medium text-critical' : undefined}>{state}</span>
        {link && <> {link}</>}
        {at && <span className="block text-14 text-ink-2 sm:hidden">{sinceShort(at)}</span>}
        {why && <span className="block text-14 text-ink-2 [overflow-wrap:anywhere]">{why}</span>}
      </Td>
      <Td className="text-ink-2 max-sm:hidden" title={at ? absoluteDateTime(at) : undefined}>{at ? sinceShort(at) : at === null ? '' : t('freshness.never')}</Td>
    </Tr>
  );
}
