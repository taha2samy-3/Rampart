import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listRoles, qk, toProblem } from '@/api';
import type { PermissionInfo } from '@/api/types';
import { ProblemMessage, Skeleton } from '@/components';
import { roleRows, type RoleRow } from './roles';
import { useRoleName } from './useRoleName';

/** What each role allows: the built-in ones, and those the tenant made with CustomRole resources (docs/16 D234). They are changed in files, so nothing is edited here. */
export function RolesSection() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.roles(), queryFn: ({ signal }) => listRoles(signal), retry: false });
  const rows = roleRows(q.data?.items ?? []);
  return (
    <section className="mt-8" aria-labelledby="roles-h">
      <h2 id="roles-h" className="text-15 font-semibold">{t('admin.rolesTitle')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('admin.rolesIntro')}</p>
      {q.isPending && <div className="mt-3" aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-24 max-w-[731px]" /></div>}
      {q.isError && <div className="mt-3"><ProblemMessage problem={toProblem(q.error)} title={t('admin.rolesFailed')} onRetry={() => void q.refetch()} /></div>}
      {q.data && (
        <>
          <ul aria-label={t('admin.rolesList')} className="m-0 mt-3 list-none border-t border-rule p-0">
            {rows.map((r) => <Role key={r.item.resource ?? r.item.role} row={r} permissions={q.data.permissions} />)}
          </ul>
          {!rows.some((r) => r.item.custom) && <p className="m-0 mt-3 text-15 text-ink-2">{t('admin.rolesNone')}</p>}
        </>
      )}
    </section>
  );
}

function Role({ row: { item, base, adds }, permissions }: { row: RoleRow; permissions: PermissionInfo[] }) {
  const { t } = useTranslation();
  const name = useRoleName();
  const also = base && name(base);
  return (
    <li className="grid gap-x-6 gap-y-1 border-b border-rule py-3 text-15 tablet:grid-cols-[229px_minmax(0,1fr)]">
      <div className="min-w-0">
        <h3 className="m-0 text-15 font-semibold [overflow-wrap:anywhere]">{item.display_name || name(item.role)}</h3>
        {item.custom && <div className="font-mono text-14 text-ink-2 [overflow-wrap:anywhere]">{item.role}</div>}
        {item.resource && <div className="text-14 text-ink-2 [overflow-wrap:anywhere]">{t('admin.fromResource', { resource: item.resource })}</div>}
      </div>
      <div className="min-w-0">
        {item.description && <p className="m-0 mb-1 max-w-[72ch] text-ink-2">{item.description}</p>}
        {item.problem ? (
          <p className="m-0 max-w-[72ch] font-semibold">{t('admin.roleBroken', { problem: item.problem })}</p>
        ) : (
          <>
            {also && <p className="m-0">{t(adds.length > 0 ? 'admin.roleAlso' : 'admin.roleSame', { role: also })}</p>}
            {adds.length > 0 && (
              <ul className={also ? 'm-0 mt-1 list-disc ps-5' : 'm-0 list-none p-0'}>
                {permissions.filter((p) => adds.includes(p.name)).map((p) => (
                  <li key={p.name} title={p.name}>
                    {p.description}
                    {item.custom && p.tenant_wide && <span className="text-ink-2"> ({t('admin.roleTenantWide')})</span>}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
        {item.error && <p className="m-0 mt-1 max-w-[72ch] [overflow-wrap:anywhere]">{t('admin.roleRefused', { error: item.error })}</p>}
      </div>
    </li>
  );
}
