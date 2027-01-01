import { useTranslation } from 'react-i18next';
import { absoluteDate, ageInWords } from '@/lib/format';
import { behindText, formatRefVersion } from './NewestVersion';
import type { PackageRow } from './packages';

/** The installed version, and how old it is when a registry has said. */
export function InstalledVersion({ p }: { p: PackageRow }) {
  const { t } = useTranslation();
  const shown = p.version ? formatRefVersion(p.version, p.installed_tag) : t('packages.noVersion');
  const detail = [
    p.installed_tag && p.version && p.installed_tag !== p.version ? p.version : undefined,
    p.published_at ? t('packages.publishedOn', { date: absoluteDate(p.published_at) }) : undefined,
  ].filter(Boolean).join(' · ');
  return (
    <span className="flex flex-col" title={detail || undefined}>
      <span className="truncate font-mono text-14 text-ink">{shown}</span>
      {p.published_at && <span className="text-14 text-ink-2">{ageInWords(p.published_at)}</span>}
    </span>
  );
}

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
    p.latest_commit && t('packages.atCommit', { sha: p.latest_commit.slice(0, 7) }),
    p.latest_published_at && t('packages.published', { date: absoluteDate(p.latest_published_at) }),
    typeof p.behind_by === 'number' && p.behind_by > 0 && p.compare_status === 'behind' ? t('packages.commitsBehind', { count: p.behind_by }) : undefined,
    p.latest_error && t('packages.lastCheckFailed', { error: p.latest_error }),
  ].filter(Boolean).join(', ');
  return (
    <span className="flex flex-col" title={detail || undefined}>
      <span className="truncate font-mono text-14 text-ink">{p.latest_version}</span>
      <span className="text-14 text-ink-2">
        {behindText(p.outdated, t, { compareStatus: p.compare_status, behindBy: p.behind_by })}
      </span>
      {p.latest_error && (
        <span className="truncate text-13 text-critical">
          {t('packages.lastCheckFailed', { error: p.latest_error })}
        </span>
      )}
    </span>
  );
}
