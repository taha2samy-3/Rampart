import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Link } from '@tanstack/react-router';
import { getAcceptance, getFindingEvents, getFindingSources, qk, toProblem } from '@/api';
import type { Finding, FindingEvent, FindingRow } from '@/api/types';
import { BandShape, Button, Kbd, ProblemMessage, ScoreBar } from '@/components';
import { toolName } from '@/lib/tools';
import { toBand } from '@/lib/band';
import { locationOf, whereText } from '@/lib/location';
import { isOpen } from '@/lib/deadline';
import { actorName, absoluteDate, shortAge } from '@/lib/format';
import { factorKind, factorLabel, type SegmentKind } from '@/lib/score';
import { ScoreErrors } from './ScoreErrors';

// The parts of a finding, as the pane beside a list and the page of one finding both show them.

const SWATCH: Record<SegmentKind, string> = {
  severity: 'bg-[var(--seg-severity)]',
  threat: 'bg-[var(--seg-threat)]',
  context: 'bg-[var(--seg-context)]',
  reduction: 'border-[1.5px] border-[var(--seg-reduction)]',
};

/** What a person may do about it. `keys` names the shortcuts, which work in the list only. */
export function FindingActions({ row, onTriage, onAccept, onEdit, keys }: { row: FindingRow; onTriage?: () => void; onAccept?: () => void; onEdit?: () => void; keys?: boolean }) {
  const { t } = useTranslation();
  if (!onTriage) return null;
  const key = (k: string) => keys && <span className="text-14 text-ink-2" aria-hidden="true"><Kbd>{k}</Kbd></span>;
  return (
    <div className="mt-3 flex flex-wrap items-center gap-2">
      <Button onClick={onTriage}>{t('triage.action')}{key('s')}</Button>
      {onEdit && <Button onClick={onEdit}>{t('edit.action')}{key('a')}</Button>}
      {onAccept && isOpen(row.finding.state) && <Button onClick={onAccept}>{t('acceptance.action')}{key('e')}</Button>}
    </div>
  );
}

/** What people decided about it: until when its risk is accepted, who owns it, and why its state is what it is. */
export function WhatWasDecided({ finding: f }: { finding: Finding }) {
  const { t } = useTranslation();
  const reason = f.cross_tool === 'aside' || (f.state === 'risk_accepted' && f.risk_acceptance_id) ? undefined : f.state_reason; // DuplicateLine or AcceptedLine says it
  const any = f.justification || f.impact_statement || reason || f.owner || f.team || f.team_source || f.codeowners?.length || f.tags?.length || f.severity_override_reason;
  return (
    <>
      {f.risk_acceptance_id && <AcceptedLine id={f.risk_acceptance_id} />}
      {any && (
        <dl className="m-0 mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-15">
          <Fact label={t('triage.ownerLabel')} value={f.owner && f.owner_source === 'codeowners' ? t('triage.ownerFromCodeowners', { owner: f.owner }) : f.owner} />
          <Fact label={t('triage.teamLabel')} value={f.team ? (f.team_source && f.team_source !== 'manual' ? t(`triage.teamFrom.${f.team_source}`, { team: f.team }) : f.team) : f.team_source === 'manual' ? t('triage.teamNobody') : undefined} />
          <Fact label={t('triage.codeownersLabel')} value={f.codeowners?.join(', ')} />
          <Fact label={t('triage.tagsLabel')} value={f.tags?.join(', ')} />
          <Fact label={t('triage.severityOverridden')} value={f.severity_override_reason} />
          <Fact label={t('triage.justifiedAs')} value={f.justification && t(`triage.justifications.${f.justification}`, { defaultValue: f.justification.replace(/_/g, ' ') })} />
          <Fact label={t('triage.impactLabel')} value={f.impact_statement} />
          <Fact label={t('triage.reasonLabel')} value={reason} />
        </dl>
      )}
    </>
  );
}

/** The score, as a bar and then as the ledger of what added to it. */
export function WhyScore({ row, className }: { row: FindingRow; className?: string }) {
  const { t } = useTranslation();
  const score = row.risk?.total_score ?? row.finding.risk_score;
  const band = toBand(row.risk?.band ?? row.finding.severity);
  const factors = row.risk?.factors ?? [];
  return (
    <section className={className} aria-labelledby="why-score">
      <div className="mb-1.5 flex items-baseline gap-2">
        <BandShape band={band} size={16} />
        <span className="text-32 font-semibold leading-none tnum">{score}</span>
        <h3 id="why-score" className="text-15 font-semibold">{t('findings.whyScore')}</h3>
      </div>
      <ScoreBar breakdown={row.risk} score={score} size="full" />
      <ul className="m-0 mt-3 list-none p-0 text-15">
        <li className="flex items-center gap-2 border-b border-rule py-1.5">
          <span className={`size-2.5 shrink-0 ${SWATCH.severity}`} aria-hidden="true" />
          <span className="flex-1">{t('findings.legendSeverity')}</span>
          <span className="tnum text-ink-2">{t('findings.points', { points: row.risk?.base_points ?? 0 })}</span>
        </li>
        {factors.map((fa) => {
          const kind = factorKind(fa.name, fa.points, fa.group);
          return (
            <li key={fa.name} className="border-b border-rule py-1.5">
              <div className="flex items-center gap-2">
                <span className={`size-2.5 shrink-0 ${SWATCH[kind]}`} aria-hidden="true" />
                <span className="flex-1 font-medium">{factorLabel(fa.name)}</span>
                <span className="tnum text-ink-2">
                  {fa.points < 0 ? t('findings.pointsRemoved', { points: -fa.points }) : t('findings.points', { points: fa.points })}
                </span>
              </div>
              {fa.reason && <p className="ms-[18px] text-14 text-ink-2">{fa.reason}</p>}
            </li>
          );
        })}
      </ul>
      <ScoreErrors errors={row.risk?.errors} />
      {factors.length === 0 && <p className="mt-2 text-14 text-ink-2">{t('findings.noFactors')}</p>}
    </section>
  );
}

/** What found it, where, and since when. */
export function FindingFacts({ row }: { row: FindingRow }) {
  const { t } = useTranslation();
  const f = row.finding;
  const where = whereText(locationOf(f.location));
  return (
    <section className="mt-5" aria-labelledby="facts">
      <h3 id="facts" className="mb-1 text-15 font-semibold">{t('findings.facts')}</h3>
      <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-15">
        <Fact label={t('findings.detectedBy')} value={f.rule_scanner_family} />
        <Fact label={t('findings.rule')} value={f.rule_id} mono />
        <Fact label={t('findings.location')} value={where} mono />
        <Fact label={t('findings.firstSeen')} value={absoluteDate(f.first_seen)} />
        <Fact label={t('findings.lastSeen')} value={absoluteDate(f.last_seen)} />
        {row.sla_due_date && (
          <Fact label={t('deadline.label')} value={f.sla_paused_at ? t('deadline.pausedFact', { due: absoluteDate(row.sla_due_date), date: absoluteDate(f.sla_paused_at) }) : absoluteDate(row.sla_due_date)} />
        )}
        {!!f.reopened_count && <Fact label={t('deadline.reopened')} value={t('deadline.reopenedTimes', { count: f.reopened_count })} />}
      </dl>
    </section>
  );
}

/** While a finding is risk_accepted: until when, and who owns the decision. */
function AcceptedLine({ id }: { id: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.acceptances.one(id), queryFn: ({ signal }) => getAcceptance(id, signal), retry: false });
  if (!q.data) return null;
  return (
    <p className="m-0 mt-3 text-15">
      <span className="font-semibold">{t('acceptance.accepted', { date: absoluteDate(q.data.expires_at) })}.</span>{' '}
      {t('acceptance.acceptedBy', { owner: actorName(q.data.owner), why: q.data.justification })}
    </p>
  );
}

/** Who did what to this finding, oldest first. Reloads when the finding's version changes. */
export function Timeline({ findingId, version }: { findingId: string; version?: number }) {
  const { t } = useTranslation();
  const q = useQuery({
    queryKey: [...qk.findings.events(findingId), version],
    queryFn: ({ signal }) => getFindingEvents(findingId, signal),
    retry: false,
  });
  return (
    <section className="mt-5" aria-labelledby="timeline">
      <h3 id="timeline" className="mb-1 text-15 font-semibold">{t('triage.timeline')}</h3>
      {q.isPending && <p className="m-0 text-14 text-ink-2">{t('common.loading')}</p>}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('triage.timelineFailed')} onRetry={() => void q.refetch()} />}
      {q.data && q.data.length === 0 && <p className="m-0 text-14 text-ink-2">{t('triage.timelineEmpty')}</p>}
      {q.data && q.data.length > 0 && (
        <ol className="m-0 list-none p-0 text-15">
          {q.data.map((e) => (
            <li key={e.id} className="border-b border-rule py-1.5">
              <p className="m-0">{describe(e, t)}</p>
              <p className="m-0 text-14 text-ink-2">
                <time dateTime={e.at} title={absoluteDate(e.at)}>{shortAge(e.at)}</time>
                {e.note ? ` - ${e.note}` : ''}
              </p>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/** An event in words. One that has none yet is shown by its type, so nothing that happened is left out. */
function describe(e: FindingEvent, t: TFunction): string {
  const actor = e.actor.startsWith('user:') ? e.actor.slice(5) : e.actor === 'system:dedup-policy' ? t('triage.dedupActor') : e.actor.startsWith('system') ? t('triage.scanActor') : e.actor;
  const str = (v: unknown) => (typeof v === 'string' ? v : Array.isArray(v) ? v.join(', ') : '');
  const from = e.type === 'state_changed' ? t(`state.${str(e.from)}`, { defaultValue: str(e.from) }) : str(e.from);
  const to = e.type === 'state_changed' ? t(`state.${str(e.to)}`, { defaultValue: str(e.to) }) : str(e.to);
  if (!to && (e.type === 'owner_changed' || e.type === 'team_changed')) return t(`triage.events.${e.type}_none`, { actor });
  return t(`triage.events.${e.type}`, { actor, from, to, defaultValue: t('triage.events.default', { actor, type: e.type.replace(/_/g, ' ') }) });
}

function Fact({ label, value, mono }: { label: string; value: string | undefined; mono?: boolean }) {
  if (!value) return null;
  return (
    <>
      <dt className="text-ink-2">{label}</dt>
      <dd className={`m-0 min-w-0 [overflow-wrap:anywhere] ${mono ? 'font-mono text-14' : ''}`}>{value}</dd>
    </>
  );
}

/**
 * Which tools reported this finding, when each first and last did, and whether each still does; then the same
 * issue as found by other tools. Written as sentences, oldest report first: "found by Trivy, later by Grype".
 */
export function ReportedBy({ findingId, version }: { findingId: string; version?: number }) {
  const { t } = useTranslation();
  const q = useQuery({
    queryKey: [...qk.findings.sources(findingId), version],
    queryFn: ({ signal }) => getFindingSources(findingId, signal),
    retry: false,
  });
  const own = q.data?.reported_by ?? [];
  const others = q.data?.also_reported_by ?? [];
  return (
    <section className="mt-5" aria-labelledby="reported-by">
      <h3 id="reported-by" className="mb-1 text-15 font-semibold">{t('reportedBy.title')}</h3>
      {q.isPending && <p className="m-0 text-14 text-ink-2">{t('common.loading')}</p>}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('reportedBy.failed')} onRetry={() => void q.refetch()} />}
      {q.data && own.length === 0 && others.length === 0 && <p className="m-0 text-14 text-ink-2">{t('reportedBy.none')}</p>}
      {(own.length > 0 || others.length > 0) && (
        <ul className="m-0 list-none p-0 text-15">
          {own.map((r) => (
            <li key={r.scanner} className="border-b border-rule py-1.5">
              <p className="m-0">
                <span className="font-semibold">{toolName(r.scanner)}</span>
                {r.version ? <span className="text-ink-2"> {r.version}</span> : null}
                {' '}{r.present ? t('reportedBy.stillReports') : t('reportedBy.stopped')}
              </p>
              <p className="m-0 text-14 text-ink-2">
                {t('reportedBy.span', { first: absoluteDate(r.first_seen), last: absoluteDate(r.last_seen), count: r.reports })}
                {r.tool_severity ? ` ${t('reportedBy.toolSaid', { severity: r.tool_severity })}` : ''}
              </p>
            </li>
          ))}
          {others.map((o) => (
            <li key={o.id} className="border-b border-rule py-1.5">
              <p className="m-0">
                <span className="font-semibold">{toolName(o.scanner)}</span>{' '}
                {t('reportedBy.alsoFound', { state: t(`state.${o.state}`, { defaultValue: o.state }).toLowerCase() })}{' '}
                <Link to="/findings/$id" params={{ id: o.id }} className="text-15">{t('reportedBy.open')}</Link>
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
