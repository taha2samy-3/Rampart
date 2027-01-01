import { useTranslation } from 'react-i18next';
import { Link } from '@tanstack/react-router';
import type { TFunction } from 'i18next';
import type { PackageVersions } from '@/api/types';
import { absoluteDate } from '@/lib/format';

const STEPS = ['major', 'minor', 'patch'];
// Digits alone are a version, such as a date, unless they are 40 (IsGitSHA of the server).
const GIT_SHA = /^(?=.*[a-f]|.{40}$)[0-9a-f]{7,40}$/i;

/** Shortens a long Git commit hash for compact display while preserving the full value in title attributes. */
export const formatRefVersion = (version: string, tag?: string) => {
  const shown = GIT_SHA.test(version) && version.length > 12 ? version.slice(0, 7) : version;
  return tag && tag !== version ? `${shown} (${tag})` : shown;
};

/** How far the installed version is behind the newest one, in words. */
export const behindText = (outdated: string | undefined, t: TFunction, meta?: { compareStatus?: string; behindBy?: number }) => {
  if (meta?.compareStatus === 'diverged') return t('packages.diverged');
  if (meta?.compareStatus === 'ahead') return t('packages.ahead');
  if (outdated === 'current') return t('packages.current');
  if (outdated && STEPS.includes(outdated)) return t(`packages.behind_by.${outdated}`);
  if (meta?.compareStatus === 'behind' && typeof meta.behindBy === 'number' && meta.behindBy > 0) {
    return t('packages.commitsBehind', { count: meta.behindBy });
  }
  return t(!outdated ? 'packages.notComparable' : 'packages.behind');
};

/** Why the newest version is not known: nobody can be asked, nobody was, or who was asked did not say. */
export function unknownText(p: PackageVersions, t: TFunction): string {
  if (p.latest_error) return t('packages.newestFailed', { error: p.latest_error });
  return p.ecosystem ? t('packages.newestNotAsked', { ecosystem: p.ecosystem }) : t('packages.newestNoRegistry');
}

/** The newest version of a finding's package, in a line of facts: which, how far behind the installed one is, and since when it is out. */
export function NewestVersion({ p }: { p: PackageVersions }) {
  const { t } = useTranslation();
  if (!p.latest_version) {
    return (
      <span className="text-ink-2">
        {unknownText(p, t)}
        {p.ecosystem && !p.latest_error && <> <Link to="/feeds" search={{ tab: 'registries' }}>{t('packages.seeRegistries')}</Link></>}
      </span>
    );
  }
  const detail = [
    p.latest_registry && t('packages.fromRegistry', { registry: p.latest_registry }),
    p.latest_commit && t('packages.atCommit', { sha: p.latest_commit.slice(0, 7) }),
    p.latest_error && t('packages.lastCheckFailed', { error: p.latest_error }),
  ].filter(Boolean).join(', ');
  const behind = behindText(p.outdated, t, { compareStatus: p.compare_status, behindBy: p.behind_by });
  return (
    <span title={detail || undefined}>
      <span className="font-mono text-14 font-semibold">{p.latest_version}</span>
      <span className="text-ink-2">
        {`, ${behind.toLowerCase()}`}
        {p.latest_published_at ? `, ${t('packages.published', { date: absoluteDate(p.latest_published_at) })}` : ''}
      </span>
      {p.latest_error && (
        <span className="text-critical">{` (${t('packages.lastCheckFailed', { error: p.latest_error })})`}</span>
      )}
    </span>
  );
}

/** The same in a cell of the findings table: the newest version, and under it the version that has the fix. */
export function UpgradeCell({ p, fixed, compact }: { p: PackageVersions; fixed?: string; compact?: boolean }) {
  const { t } = useTranslation();
  const fix = fixed ? t('packages.fixedIn', { version: fixed }) : t('packages.noFix');
  const newest = p.latest_version;
  const behind = behindText(p.outdated, t, { compareStatus: p.compare_status, behindBy: p.behind_by });
  const failed = p.latest_error ? t('packages.lastCheckFailed', { error: p.latest_error }) : undefined;
  const title = [newest ? `${newest}, ${behind.toLowerCase()}` : unknownText(p, t), failed, fix].filter(Boolean).join('. ');
  const current = p.outdated === 'current' && !p.latest_error;
  return (
    <span className="block" title={title}>
      {newest ? (
        <span className={current ? 'block truncate text-ink-2' : 'block truncate font-mono text-14 font-medium'}>
          {p.outdated === 'current' ? t('packages.current') : newest}
          {p.latest_error ? ` (${t('packages.lastCheckFailed', { error: p.latest_error })})` : ''}
        </span>
      ) : (
        <span className="block truncate text-ink-2">{compact && fixed ? fix : t('packages.newestUnknown')}</span>
      )}
      {!compact && <span className="block truncate text-13 leading-4 text-ink-2">{fix}</span>}
    </span>
  );
}
