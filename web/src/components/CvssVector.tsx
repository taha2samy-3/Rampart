import type { ReactElement } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/cn';
import { cvssRating, readCvss, shortCvss } from '@/lib/cvss';
import { HoverBox } from './HoverBox';

/** The metrics of a vector in words, each with its code. Nothing when the version of the vector is not known. */
export function CvssMetrics({ vector, className }: { vector: string | undefined; className?: string }) {
  const { t } = useTranslation();
  const { metrics, others, impact, exploitability } = readCvss(vector);
  if (metrics.length === 0) return null;
  return (
    <div className={className}>
      <dl className="m-0 grid grid-cols-[minmax(0,1fr)_auto] gap-x-6">
        {impact !== undefined && <Line name={t('vuln.cvssImpact')} value={impact.toFixed(1)} strong />}
        {exploitability !== undefined && <Line name={t('vuln.cvssExploitability')} value={exploitability.toFixed(1)} strong />}
        {metrics.map((m) => <Line key={m.code} name={m.name} code={m.code} value={m.value} />)}
      </dl>
      {others.length > 0 && <p className="m-0 mt-2 text-14 text-ink-2 [overflow-wrap:anywhere]">{t('vuln.cvssOthers', { codes: others.join(', ') })}</p>}
    </div>
  );
}

function Line({ name, code, value, strong }: { name: string; code?: string; value: string; strong?: boolean }) {
  return (
    <div className="col-span-2 grid grid-cols-subgrid border-b border-rule py-0.5 last:border-b-0">
      <dt className="text-ink-2">{name}{code && <> (<span className="font-mono">{code}</span>)</>}</dt>
      <dd className={cn('m-0', strong && 'tnum font-semibold')}>{value}</dd>
    </div>
  );
}

const TRIGGER = 'cursor-help border-0 bg-transparent p-0 text-start text-ink underline decoration-dotted decoration-ink-2 underline-offset-4';

/** A vector that says what its codes mean when it is pointed at, focused or tapped. */
export function CvssVector({ vector, score }: { vector: string; score?: number }) {
  const short = shortCvss(vector);
  const text = 'font-mono text-14 [overflow-wrap:anywhere]';
  if (readCvss(vector).metrics.length === 0) return <span className={text}>{short}</span>;
  return (
    <Explained vector={vector} score={score} beside>
      <button type="button" className={cn(TRIGGER, text)}>{short}</button>
    </Explained>
  );
}

/** A score in a table, with the same box. Without a readable vector it is a plain number. */
export function CvssScore({ score, vector }: { score: number; vector?: string }) {
  const { t } = useTranslation();
  const text = score.toFixed(1);
  if (readCvss(vector).metrics.length === 0) return <>{text}</>;
  return (
    <Explained vector={vector ?? ''} score={score} showVector>
      <button type="button" aria-label={t('vuln.cvssExplain', { score: text })} className={cn(TRIGGER, 'tnum min-h-6')}>{text}</button>
    </Explained>
  );
}

function Explained({ vector, score, showVector, beside, children }: { vector: string; score?: number; showVector?: boolean; beside?: boolean; children: ReactElement }) {
  const { t } = useTranslation();
  const { version = '', metrics, impact, exploitability } = readCvss(vector);
  const title = score !== undefined && t('vuln.cvssScore', { score: score.toFixed(1), rating: t(`vuln.rating.${cvssRating(score, vector)}`) });
  // What a screen reader says of the box, as one text.
  const spoken = [
    title,
    impact !== undefined && `${t('vuln.cvssImpact')}: ${impact.toFixed(1)}`,
    exploitability !== undefined && `${t('vuln.cvssExploitability')}: ${exploitability.toFixed(1)}`,
    ...metrics.map((m) => `${m.name}: ${m.value}`),
  ].filter(Boolean).join('. ');
  return (
    <HoverBox
      spoken={spoken}
      side={beside ? 'left' : undefined} // beside the codes, so that the score above them stays in sight
      opensOnPress
      className="w-[380px]"
      content={
        <>
          <p className="m-0 mb-2 flex items-baseline justify-between gap-4">
            {title && <span className="tnum text-16 font-semibold">{title}</span>}
            <span className="text-ink-2">CVSS {version}</span>
          </p>
          {showVector && <p className="m-0 mb-2 font-mono text-13 [overflow-wrap:anywhere]">{shortCvss(vector)}</p>}
          <CvssMetrics vector={vector} />
        </>
      }
    >
      {children}
    </HoverBox>
  );
}
