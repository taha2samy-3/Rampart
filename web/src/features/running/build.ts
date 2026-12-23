import type { ImageBuild, RunningImage } from '@/api/types';

/** cluster/namespace/Kind/name, as the key of the workload's asset. */
export function workloadKey(w: RunningImage['workload']): string {
  return [w.cluster, w.namespace, w.kind, w.name].filter(Boolean).join('/');
}

/** "https://github.com/acme/shop.git" and "git@github.com:acme/shop.git" read "acme/shop"; another host keeps its name. */
export function repositoryLabel(repository: string): string {
  const m = /^(?:[a-z+]+:\/\/)?(?:[^/@]*@)?([^/:]+)(?::\d+\/|[/:])(.+?)(?:\.git)?\/*$/i.exec(repository);
  if (!m) return repository;
  return m[1]!.toLowerCase() === 'github.com' ? m[2]! : `${m[1]}/${m[2]}`;
}

/** The commit on GitHub. The name of a repository may come from an upload, so nothing but a plain owner/name and a hexadecimal commit makes an address. */
export function commitUrl(b: ImageBuild): string | undefined {
  const m = /^(?:https:\/\/|ssh:\/\/git@|git@)?github\.com[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/i.exec(b.repository ?? '');
  return m && /^[0-9a-f]{7,64}$/i.test(b.commit ?? '') ? `https://github.com/${m[1]}/commit/${b.commit}` : undefined;
}

export const shortCommit = (commit: string) => commit.slice(0, 7);
export const shortDigest = (digest: string) => digest.slice(0, 'sha256:'.length + 12);
