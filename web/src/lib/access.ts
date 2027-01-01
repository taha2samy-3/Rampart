import type { MyAccess } from '@/api/types';

/** Every permission the server knows (docs/16 D234). A test compares it with the server's own catalogue. */
export const PERMISSIONS = [
  'read', 'findings.triage', 'acceptances.request', 'reports.upload', 'analysis.run', 'acceptances.decide', 'groups.manage', 'closes.decide', 'reports.download',
  'compliance.attest', 'applications.edit', 'applications.create', 'access.manage', 'audit.read', 'settings.edit', 'integrations.manage', 'feeds.sync', 'administer',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/** What the caller holds on an application, the role on the whole tenant included. Without an application: on the whole tenant. */
export const heldOn = (a: MyAccess, app: string | undefined): string[] => (app ? a.application_permissions[app] : undefined) ?? a.permissions;

/** What the caller holds on a node of the hierarchy: a role on a node holds for everything under it. */
export function heldUnder(a: MyAccess, path: string): string[] {
  const nodes = Object.entries(a.hierarchy_permissions).filter(([p]) => path === p || path.startsWith(`${p}.`));
  return [...new Set([...a.permissions, ...nodes.flatMap(([, held]) => held)])];
}

/** The caller holds it somewhere: it decides which screens are offered. */
export const heldAnywhere = (a: MyAccess, need: Permission): boolean =>
  [a.permissions, ...Object.values(a.application_permissions), ...Object.values(a.hierarchy_permissions)].some((held) => held.includes(need));
