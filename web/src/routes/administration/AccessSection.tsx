import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { createBinding, deleteBinding, listApplications, listBindings, listHierarchy, listIdentityProviders, qk, toProblem } from '@/api';
import type { BindingPlace } from '@/api';
import type { AccessBinding, Role } from '@/api/types';
import { Button, EmptyState, Input, ProblemMessage, Select, Table, TBody, Td, Th, THead, Tr, useToast } from '@/components';
import { useAccess } from '@/app/useAccess';
import { atLeast, ROLES_FOR_BINDING } from '@/lib/access';

const TENANT = 'tenant';
/** The value of an option: what kind of place it is, then which one. */
function placeOf(value: string): BindingPlace {
  if (value === TENANT) return { tenantScope: true };
  return value.startsWith('h:') ? { hierarchyPath: value.slice(2) } : { applicationId: value.slice(2) };
}

/** Roles beyond the tenant role. An owner manages the applications and the nodes they own; an administrator, all. */
export function AccessSection() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { access, can } = useAccess();
  const admin = access.role === 'admin';
  const bindings = useQuery({ queryKey: qk.bindings(), queryFn: ({ signal }) => listBindings(signal), retry: false });
  const apps = useQuery({ queryKey: qk.applications.list(), queryFn: ({ signal }) => listApplications(signal), staleTime: 60_000 });
  const nodes = useQuery({ queryKey: qk.hierarchy(), queryFn: ({ signal }) => listHierarchy(signal), staleTime: 60_000, retry: false });
  const idps = useQuery({ queryKey: qk.identityProviders.list(), queryFn: ({ signal }) => listIdentityProviders(signal), enabled: admin, staleTime: 60_000, retry: false });

  const ownedNodes = Object.entries(access.hierarchies ?? {}).filter(([, r]) => atLeast(r, 'owner')).map(([path]) => path);
  const myNodes = (nodes.data ?? []).filter((n) => atLeast(access.role, 'owner') || ownedNodes.some((o) => n.path === o || n.path.startsWith(`${o}.`)));
  const places = [
    { value: '', label: t('admin.choosePlace') },
    ...(admin ? [{ value: TENANT, label: t('admin.wholeTenant') }] : []),
    ...myNodes.map((n) => ({ value: `h:${n.path}`, label: t('admin.hierarchyNode', { path: n.path }) })),
    ...(apps.data ?? []).filter((a) => can(a.id, 'owner')).map((a) => ({ value: `a:${a.id}`, label: a.name })),
  ];

  const [kind, setKind] = useState<'user' | 'group'>('user');
  const [subject, setSubject] = useState('');
  const [idp, setIdp] = useState('');
  const [role, setRole] = useState<Role>('triager');
  const [place, setPlace] = useState('');
  const roles: Role[] = place === TENANT ? [...ROLES_FOR_BINDING, 'admin'] : ROLES_FOR_BINDING;
  const choosePlace = (v: string) => {
    setPlace(v);
    if (v !== TENANT && role === 'admin') setRole('owner'); // admin belongs to the whole tenant
  };

  const refresh = () => qc.invalidateQueries({ queryKey: qk.bindings() });
  const add = useMutation({
    mutationFn: () => createBinding({ subject: subject.trim(), subjectKind: kind, ...(idp ? { idp } : {}), role, ...placeOf(place) }),
    onSuccess: () => { setSubject(''); toast.info(t('admin.given')); return refresh(); },
    onError: (e) => toast.problem(toProblem(e)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => deleteBinding(id),
    onSuccess: () => { toast.info(t('admin.removed')); return refresh(); },
    onError: (e) => toast.problem(toProblem(e)),
  });
  const where = (b: AccessBinding) => {
    if (b.tenant_scope) return t('admin.wholeTenant');
    if (b.hierarchy_path) return t('admin.hierarchyNode', { path: b.hierarchy_path });
    if (b.resource && !b.application_id) return t('admin.notThereYet', { app: b.application_name });
    return b.application_name ?? b.application_id ?? '';
  };
  const subjectLabel = t(kind === 'group' ? 'admin.subjectGroup' : 'admin.subject');
  const rows = bindings.data ?? [];
  return (
    <section className="mt-8" aria-labelledby="access-h">
      <h2 id="access-h" className="text-13 font-semibold">{t('admin.accessTitle')}</h2>
      <p className="m-0 mt-1 text-13 text-ink-2">{t('admin.accessIntro')}</p>
      <form
        className="mt-3 flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (subject.trim() && place) add.mutate();
        }}
      >
        <Select label={t('admin.accessKind')} value={kind} onValueChange={(v) => setKind(v as 'user' | 'group')} options={(['user', 'group'] as const).map((k) => ({ value: k, label: t(`admin.kinds.${k}`) }))} />
        <Input aria-label={subjectLabel} aria-describedby={kind === 'group' ? 'access-group-note' : undefined} placeholder={subjectLabel} value={subject} onChange={(e) => setSubject(e.target.value)} className="w-[240px]" />
        {(idps.data?.items.length ?? 0) > 0 && (
          <Select label={t('admin.accessIdp')} value={idp} onValueChange={setIdp} options={[{ value: '', label: t('admin.anyIdp') }, ...(idps.data?.items ?? []).map((p) => ({ value: p.name, label: p.display_name || p.name }))]} />
        )}
        <Select label={t('admin.accessRole')} value={role} onValueChange={(v) => setRole(v as Role)} options={roles.map((r) => ({ value: r, label: t(`admin.roles.${r}`) }))} />
        <Select label={t('admin.accessWhere')} value={place} onValueChange={choosePlace} options={places} />
        <Button type="submit" loading={add.isPending} disabled={!subject.trim() || !place}>{t('admin.giveAccess')}</Button>
      </form>
      {kind === 'group' && <p id="access-group-note" className="m-0 mt-2 text-13 text-ink-2">{t('admin.groupNote')}</p>}
      <div className="mt-3">
        {bindings.isError && <ProblemMessage problem={toProblem(bindings.error)} title={t('admin.accessFailed')} onRetry={() => void bindings.refetch()} />}
        {bindings.data && rows.length === 0 && <EmptyState className="p-0 text-left" title={t('admin.accessEmpty')} />}
        {rows.length > 0 && (
          <Table aria-label={t('admin.accessTable')}>
            <colgroup><col /><col className="w-[140px]" /><col className="w-[120px]" /><col className="w-[240px]" /><col className="w-[180px]" /></colgroup>
            <THead>
              <tr>
                <Th>{t('admin.accessWho')}</Th>
                <Th>{t('admin.accessKind')}</Th>
                <Th>{t('admin.accessRole')}</Th>
                <Th>{t('admin.accessWhere')}</Th>
                <Th align="end"><span className="sr-only">{t('admin.remove')}</span></Th>
              </tr>
            </THead>
            <TBody>
              {rows.map((b) => (
                <Tr key={b.id}>
                  <Td className="truncate" title={b.resource ? undefined : `${t('admin.accessBy')}: ${b.created_by.replace(/^user:/, '')}`}>
                    {b.subject}
                    {b.idp && <span className="text-ink-2"> {t('admin.viaIdp', { idp: b.idp })}</span>}
                  </Td>
                  <Td>{t(`admin.kinds.${b.subject_kind || 'user'}`)}</Td>
                  <Td>{t(`admin.roles.${b.role}`)}</Td>
                  <Td className="truncate" title={where(b)}>{where(b)}</Td>
                  <Td align="end" className="truncate">
                    {b.resource ? (
                      <span className="text-ink-2" title={t('admin.fromResourceHint', { resource: b.resource })}>{t('admin.fromResource', { resource: b.resource })}</span>
                    ) : (
                      <Button
                        variant="ghost"
                        aria-label={t('admin.removeLabel', { role: t(`admin.roles.${b.role}`).toLowerCase(), who: b.subject, app: where(b) })}
                        disabled={remove.isPending}
                        onClick={() => remove.mutate(b.id)}
                      >
                        {t('admin.remove')}
                      </Button>
                    )}
                  </Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        )}
      </div>
    </section>
  );
}
