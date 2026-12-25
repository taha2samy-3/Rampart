import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { Link } from '@tanstack/react-router';
import type { Gap, PackageRow } from './packages';

/** "Debian 12", as OSV names it. */
const missing = (g: Gap) => [g.ecosystem, g.release].filter(Boolean).join(' ');
const typeOf = (purl: string) => /^pkg:([^/]+)\//.exec(purl)?.[1] ?? '';

/** Why the packages that were not compared were not, one line for each reason, the most packages first. */
export function gapLines(rows: PackageRow[], t: TFunction): { key: string; text: string; reason: Gap['reason'] }[] {
  const groups = new Map<string, { gap: Gap; count: number; types: Set<string> }>();
  for (const p of rows) {
    if (!p.not_compared) continue;
    const key = `${p.not_compared.reason} ${missing(p.not_compared)}`;
    const g = groups.get(key) ?? { gap: p.not_compared, count: 0, types: new Set<string>() };
    g.count += 1;
    if (typeOf(p.purl)) g.types.add(typeOf(p.purl));
    groups.set(key, g);
  }
  return [...groups].sort(([, a], [, b]) => b.count - a.count).map(([key, { gap, count, types }]) => ({
    key,
    reason: gap.reason,
    text: t(`gap.${gap.reason === 'unsupported' && types.size > 0 ? 'unsupportedTypes' : gap.reason}`, { count, name: missing(gap), types: [...types].sort().join(', ') }),
  }));
}

/** The packages that were left out of the comparison, and what to do about it where something can be done (D259). */
export function NotCompared({ rows }: { rows: PackageRow[] }) {
  const { t } = useTranslation();
  const lines = gapLines(rows, t);
  if (lines.length === 0) return null;
  return (
    <>
      {lines.map((l) => <span key={l.key} className="block">{l.text}</span>)}
      {lines.some((l) => l.reason === 'no_data') && <Link to="/feeds">{t('gap.openFeeds')}</Link>}
    </>
  );
}

/** The same for one package. */
export function NotComparedWhy({ gap }: { gap: Gap }) {
  const { t } = useTranslation();
  return <>{t(`gap.why_${gap.reason}`, { name: missing(gap) })}{gap.reason === 'no_data' && <> <Link to="/feeds">{t('gap.openFeeds')}</Link></>}</>;
}
