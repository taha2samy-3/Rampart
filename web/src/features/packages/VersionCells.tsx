import { useTranslation } from 'react-i18next';
import { absoluteDate, ageInWords } from '@/lib/format';
import { isBehind, type PackageRow } from './packages';

/** The installed version, and how old it is when a registry has said. */
export function InstalledVersion({ p }: { p: PackageRow }) {
  const { t } = useTranslation();
  return (
    <span className="flex flex-col" title={p.published_at ? t('packages.publishedOn', { date: absoluteDate(p.published_at) }) : undefined}>
      <span className="truncate font-mono text-14 text-ink">{p.version || t('packages.noVersion')}</span>
      {p.published_at && <span className="text-14 text-ink-2">{ageInWords(p.published_at)}</span>}
    </span>
  );
}

const BEHIND = ['major', 'minor', 'patch'];

/** The newest version a registry reports and how far behind the installed one is, or why there is none. */
export function LatestVersion({ p }: { p: PackageRow }) {
  const { t } = useTranslation();
  if (!p.latest_version) {
    return (
      <span className="text-14 text-ink-2" title={p.latest_error || t('packages.notCheckedWhy')}>
        {t(p.latest_error ? 'packages.notFound' : 'packages.notChecked')}
      </span>
    );
  }
  const detail = [
    p.latest_registry && t('packages.fromRegistry', { registry: p.latest_registry }),
    p.latest_published_at && t('packages.published', { date: absoluteDate(p.latest_published_at) }),
    p.latest_error && t('packages.lastCheckFailed', { error: p.latest_error }),
  ].filter(Boolean).join(', ');
  const behind = isBehind(p);
  return (
    <span className="flex flex-col" title={detail || undefined}>
      <span className="truncate font-mono text-14 text-ink">{p.latest_version}</span>
      <span className="text-14 text-ink-2">
        {behind
          ? t(BEHIND.includes(p.outdated ?? '') ? `packages.behind_by.${p.outdated}` : 'packages.behind')
          : t(p.outdated === 'current' ? 'packages.current' : 'packages.notComparable')}
      </span>
    </span>
  );
}
