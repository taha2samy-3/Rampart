import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getFinding, getFindingControls, qk, toProblem } from '@/api';
import type { FindingDetail } from '@/api/types';
import { BAND_LABEL, BAND_TEXT_CLASS, BandShape, ProblemMessage, RawJson, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components';
import { IconCompliance, IconFile, IconHistory, IconOverview, IconParsers, IconSearch, IconVulnerabilities } from '@/components/icons';
import { useAccess } from '@/app/useAccess';
import { AcceptanceDialog } from '@/features/acceptance/AcceptanceDialog';
import { CampaignsOfFinding } from '@/features/campaigns/CampaignsOfFinding';
import { TicketsOfFinding } from '@/features/tickets/TicketsOfFinding';
import { ComplianceSection } from '@/features/finding-inspector/ComplianceSection';
import { DecisionLine } from '@/features/finding-inspector/DecisionLine';
import { DuplicateLine } from '@/features/finding-inspector/DuplicateLine';
import { EvidenceSection } from '@/features/finding-inspector/EvidenceSection';
import { FindingActions, FindingFacts, ReportedBy, Timeline, WhatWasDecided, WhyScore } from '@/features/finding-inspector/parts';
import { ScannerEvidenceSection } from '@/features/finding-inspector/ScannerEvidenceSection';
import { AffectedPackage, VulnerabilitySection } from '@/features/finding-inspector/VulnerabilitySection';
import { RunsIn } from '@/features/running/RunsIn';
import { EditDialog } from '@/features/triage/EditDialog';
import { TriageDialog } from '@/features/triage/TriageDialog';
import { cn } from '@/lib/cn';
import { deadline, isOpen } from '@/lib/deadline';
import { locationOf } from '@/lib/location';
import { toBand } from '@/lib/band';
import type { FindingTab } from './tabs';

/** One finding on a page of its own: the parts of the details pane, in tabs (D252). */
export function FindingDetailRoute({ id, tab }: { id: string; tab?: FindingTab }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.findings.one(id), queryFn: ({ signal }) => getFinding(id, signal), retry: false });
  const title = q.data?.finding.title;
  useEffect(() => {
    document.title = `${title ?? t('nav.findings')} - Rampart`;
  }, [title, t]);

  const problem = q.isError ? toProblem(q.error) : undefined;
  return (
    <div className="h-full overflow-y-auto">
      <article className="mx-auto max-w-[1234px] px-6 py-5">
        <Link to="/findings" className="text-15">{t('findingDetail.back')}</Link>
        {q.isPending && (
          <div className="mt-3" aria-busy="true" aria-label={t('common.loading')}>
            <Skeleton className="mb-3 h-6 w-2/3" />
            <Skeleton className="h-3 w-1/2" />
          </div>
        )}
        {problem && (
          <div className="mt-4"><ProblemMessage problem={problem} title={t('findingDetail.loadFailed')} onRetry={problem.status === 404 ? undefined : () => void q.refetch()} /></div>
        )}
        {q.data && <Page row={q.data} tab={tab ?? 'summary'} />}
      </article>
    </div>
  );
}

function Page({ row, tab }: { row: FindingDetail; tab: FindingTab }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { can } = useAccess();
  const [dialog, setDialog] = useState<'triage' | 'edit' | 'accept' | null>(null);
  const f = row.finding;
  const open = isOpen(f.state);
  const controls = useQuery({ queryKey: [...qk.findings.controls(f.id), f.version], queryFn: ({ signal }) => getFindingControls(f.id, signal), enabled: open, retry: false });
  const band = toBand(row.risk?.band ?? f.severity);
  const mayTriage = can(f.application_id, 'findings.triage');
  // A finding about a package has a vulnerability or a package to show; the tab is not there for any other.
  const hasVulnerability = !!f.vulnerability_id || !!locationOf(f.location).purl;
  const shown = tab === 'vulnerability' && !hasVulnerability ? 'summary' : tab;
  const close = (o: boolean) => setDialog((d) => (o ? d : null));

  return (
    <>
      <h1 className="display mt-2 text-22 leading-snug [overflow-wrap:anywhere]">{f.title}</h1>
      <p data-testid="finding-status-line" className="m-0 mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-15 text-ink-2">
        <span className="inline-flex items-center gap-1.5">
          <BandShape band={band} size={15} />
          <span className={cn('font-semibold tnum', BAND_TEXT_CLASS[band])}>{row.risk?.total_score ?? f.risk_score}</span>
          <span className="text-ink">{BAND_LABEL[band]}</span>
        </span>
        <span>
          {[
            t(`state.${f.state}`, { defaultValue: f.state }),
            `${t('findingDetail.severity')} ${f.severity}`,
            deadline(row, t).long,
            f.reopened_count ? t('findingDetail.reopened', { count: f.reopened_count }) : '',
          ].filter(Boolean).join(', ')}.
        </span>
      </p>
      {mayTriage && <FindingActions row={row} onTriage={() => setDialog('triage')} onEdit={() => setDialog('edit')} onAccept={() => setDialog('accept')} />}
      <DecisionLine decision={row.risk?.decision} />
      <DuplicateLine finding={f} />
      <WhatWasDecided finding={f} />

      <Tabs
        className="mt-6"
        value={shown}
        onValueChange={(v) => void navigate({ to: '/findings/$id', params: { id: f.id }, search: { tab: v === 'summary' ? undefined : (v as FindingTab) }, replace: true })}
      >
        <TabsList label={t('findingDetail.tabs')}>
          <TabsTrigger value="summary" icon={IconFile}>{t('findingDetail.summary')}</TabsTrigger>
          <TabsTrigger value="evidence" icon={IconSearch}>{t('findingDetail.evidence')}</TabsTrigger>
          <TabsTrigger value="risk" icon={IconOverview}>{t('findingDetail.risk')}</TabsTrigger>
          {hasVulnerability && <TabsTrigger value="vulnerability" icon={IconVulnerabilities}>{t('findingDetail.vulnerability')}</TabsTrigger>}
          <TabsTrigger value="compliance" icon={IconCompliance}>{t('findingDetail.compliance')}{controls.data?.length ? ` (${controls.data.length})` : ''}</TabsTrigger>
          <TabsTrigger value="timeline" icon={IconHistory}>{t('findingDetail.timeline')}</TabsTrigger>
          <TabsTrigger value="raw" icon={IconParsers}>{t('findingDetail.raw')}</TabsTrigger>
        </TabsList>
        <h2 className="sr-only">{t(`findingDetail.${shown}`)}</h2>

        <TabsContent value="summary" className="grid gap-x-10 xl:grid-cols-2">
          <div className="min-w-0">
            <FindingFacts row={row} />
            {hasVulnerability && <AffectedPackage finding={f} />}
            {f.description && (
              <section className="mt-5" aria-labelledby="says">
                <h3 id="says" className="mb-1 text-15 font-semibold">{t('findingDetail.description')}</h3>
                <p className="m-0 max-w-[80ch] whitespace-pre-wrap text-15 [overflow-wrap:anywhere]">{f.description}</p>
              </section>
            )}
          </div>
          <div className="min-w-0">
            <TicketsOfFinding findingId={f.id} version={f.version} owner={f.owner} canAsk={open && mayTriage} canWork={mayTriage} />
            <CampaignsOfFinding findingId={f.id} />
            <RunsIn findingId={f.id} />
            <ReportedBy findingId={f.id} version={f.version} />
          </div>
        </TabsContent>
        <TabsContent value="evidence">
          <EvidenceSection finding={f} />
          <ScannerEvidenceSection finding={f} occurrences={row.occurrences} />
        </TabsContent>
        <TabsContent value="risk"><WhyScore row={row} className="mt-5" /></TabsContent>
        {hasVulnerability && <TabsContent value="vulnerability"><VulnerabilitySection finding={f} /></TabsContent>}
        <TabsContent value="compliance">
          {open && !(controls.isSuccess && controls.data.length === 0)
            ? <ComplianceSection finding={f} />
            : <p className="mt-5 text-15 text-ink-2">{open ? t('findingDetail.controlsNone') : t('findingDetail.controlsClosed')}</p>}
        </TabsContent>
        <TabsContent value="timeline"><Timeline findingId={f.id} version={f.version} /></TabsContent>
        <TabsContent value="raw" className="pt-5"><RawJson value={row} help={t('findingDetail.rawHelp')} /></TabsContent>
      </Tabs>

      {mayTriage && (
        <>
          <TriageDialog open={dialog === 'triage'} onOpenChange={close} row={row} />
          <EditDialog open={dialog === 'edit'} onOpenChange={close} row={row} />
          <AcceptanceDialog open={dialog === 'accept'} onOpenChange={close} row={row} />
        </>
      )}
    </>
  );
}
