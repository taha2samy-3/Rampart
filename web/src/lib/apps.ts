import type { TFunction } from 'i18next';
import type { AppSummary, OpenBand } from '@/api/types';

const ORDER: OpenBand[] = ['critical', 'high', 'medium', 'low'];

/** "2 critical, 5 high" for the bands that have findings, worst first; "" when none. */
export function openText(open: Record<OpenBand, number>, t: TFunction): string {
  return ORDER.filter((b) => (open[b] ?? 0) > 0)
    .map((b) => t(`apps.band_${b}`, { count: open[b] }))
    .join(', ');
}

/**
 * The worst band with an open finding, for the shape next to a name. The bands are the server's own (each finding's
 * `risk_band`), so this is also the band of an application's score: that score is the highest of its open findings
 * (D43). Undefined when nothing is open.
 */
export function worstBand(open: Record<OpenBand, number>): OpenBand | undefined {
  return ORDER.find((b) => (open[b] ?? 0) > 0);
}

/** "main of github.com/acme/shop, production" or "machine db-01.acme.internal": what the application is and where it runs; "" when nobody said. */
export function whereText(app: AppSummary, t: TFunction): string {
  const parts: string[] = [];
  if (app.repository) parts.push(app.branch ? t('apps.whereRepo', { branch: app.branch, repository: app.repository }) : app.repository);
  if (app.hostname) parts.push(t('apps.whereMachine', { hostname: app.hostname }));
  if (app.environment) parts.push(t(`appSettings.env_${app.environment}`, { defaultValue: app.environment }));
  return parts.join(', ');
}

export interface RepoGroup {
  /** "" for the applications that are not one branch of a repository */
  repository: string;
  apps: AppSummary[];
  open: Record<OpenBand, number>;
}

/** Groups applications by repository in the order given (the riskiest first), with those of no repository last. */
export function groupByRepository(apps: AppSummary[]): RepoGroup[] {
  const groups = new Map<string, RepoGroup>();
  for (const app of apps) {
    const repository = app.repository ?? '';
    const g = groups.get(repository) ?? { repository, apps: [], open: { critical: 0, high: 0, medium: 0, low: 0 } };
    g.apps.push(app);
    for (const b of ORDER) g.open[b] += app.open[b] ?? 0;
    groups.set(repository, g);
  }
  return [...groups.values()].sort((a, b) => Number(a.repository === '') - Number(b.repository === ''));
}
