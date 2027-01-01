import { useTranslation } from 'react-i18next';
import { Link } from '@tanstack/react-router';
import { toProblem } from '@/api';
import type { FindingRow } from '@/api/types';
import { BAND_LABEL, EmptyState, PaneLoading, ProblemMessage } from '@/components';
import { toBand } from '@/lib/band';
import { deadline, isOpen } from '@/lib/deadline';
import { RunsIn } from '@/features/running/RunsIn';
import { CampaignsOfFinding } from '@/features/campaigns/CampaignsOfFinding';
import { TicketsOfFinding } from '@/features/tickets/TicketsOfFinding';
import { ComplianceSection } from './ComplianceSection';
import { DecisionLine } from './DecisionLine';
import { DuplicateLine } from './DuplicateLine';
import { EvidenceSection } from './EvidenceSection';
import { ScannerEvidenceSection } from './ScannerEvidenceSection';
import { VulnerabilitySection } from './VulnerabilitySection';
import { FindingActions, FindingFacts, ReportedBy, Timeline, WhatWasDecided, WhyScore } from './parts';

/** Docked inspector: the same score bar at full width, then the ledger of factors. */
export function Inspector({ row, loading, error, onRetry, onTriage, onAccept, onEdit }: { row: FindingRow | undefined; loading?: boolean; error?: unknown; onRetry?: () => void; onTriage?: () => void; onAccept?: () => void; onEdit?: () => void }) {
  const { t } = useTranslation();
  if (!row && loading) return <PaneLoading />;
  if (!row && error) {
    const problem = toProblem(error);
    if (problem.status !== 404) {
      return (
        <div className="p-4">
          <ProblemMessage problem={problem} title={t('findings.loadFailed')} onRetry={onRetry} />
        </div>
      );
    }
  }
  if (!row) return <EmptyState title={t('findings.inspectorMissingTitle')}>{t('findings.inspectorMissing')}</EmptyState>;

  const f = row.finding;
  const band = toBand(row.risk?.band ?? f.severity);
  const status = `${[t(`state.${f.state}`, { defaultValue: f.state }), BAND_LABEL[band].toLowerCase(), deadline(row, t).long].filter(Boolean).join(', ')}.`;

  return (
    <article aria-label={t('findings.inspector')} className="px-4 py-3">
      <div className="flex items-start justify-between gap-2">
        <h2 className="display text-18 leading-snug [overflow-wrap:anywhere]">{f.title}</h2>
        <Link to="/findings/$id" params={{ id: f.id }} className="shrink-0 text-15">
          {t('findingDetail.fullPage')}
        </Link>
      </div>
      <p className="mt-1 text-15 text-ink-2">{status}</p>
      <FindingActions row={row} onTriage={onTriage} onAccept={onAccept} onEdit={onEdit} keys />
      <DecisionLine decision={row.risk?.decision} />
      <DuplicateLine finding={f} />
      <WhatWasDecided finding={f} />
      <WhyScore row={row} className="mt-4" />

      <FindingFacts row={row} />

      <TicketsOfFinding findingId={f.id} version={f.version} owner={f.owner} canAsk={!!onTriage && isOpen(f.state)} canWork={!!onTriage} />
      <CampaignsOfFinding findingId={f.id} />
      <RunsIn findingId={f.id} />

      <EvidenceSection finding={f} />

      <ScannerEvidenceSection finding={f} />

      <ComplianceSection finding={f} />

      <VulnerabilitySection finding={f} />

      <ReportedBy findingId={f.id} version={f.version} />

      <Timeline findingId={f.id} version={f.version} />
    </article>
  );
}
