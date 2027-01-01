import { useTranslation } from 'react-i18next';
import type { ImageBuild } from '@/api/types';
import { commitUrl, repositoryLabel, shortCommit } from './build';

/** The commit an image was built from, and who says so: a verified signature, or only the upload of the build (D238). */
export function BuiltFrom({ build: b }: { build?: ImageBuild }) {
  const { t } = useTranslation();
  if (!b) return <span className="text-ink-2">{t('running.unknownBuild')}</span>;
  const href = commitUrl(b);
  const commit = b.commit ? shortCommit(b.commit) : '';
  return (
    <>
      <span className="block [overflow-wrap:anywhere]">
        {b.repository ? repositoryLabel(b.repository) : t('running.unnamedRepository')}
        {commit && <> {href ? <a className="font-mono text-14" href={href} title={b.commit} target="_blank" rel="noreferrer">{commit}</a> : <span className="font-mono text-14" title={b.commit}>{commit}</span>}</>}
      </span>
      <span className="block text-14 text-ink-2">{b.verified ? t('running.verified', { level: b.level }) : t('running.claimed')}</span>
    </>
  );
}
