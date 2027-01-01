import { useState } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listPeople, listRoles, qk, toProblem } from '@/api';
import type { Person, RoleItem } from '@/api/types';
import { Button, EmptyState, Input, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { formatDateTime } from '@/lib/format';
import { useRoleName } from './useRoleName';

/** Who is in the tenant: members, people the identity provider sent who have not come yet, and those it switched off (docs/16 D235). Nobody is edited here: people come from the provider, and roles from the access bindings below. */
export function PeopleSection() {
  const { t } = useTranslation();
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const roles = useQuery({ queryKey: qk.roles(), queryFn: ({ signal }) => listRoles(signal), staleTime: 5 * 60_000, retry: false });
  const roleItems = roles.data?.items ?? [];
  const q = useInfiniteQuery({
    queryKey: qk.people(search),
    queryFn: ({ pageParam, signal }) => listPeople({ q: search, cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
    retry: false,
  });
  const people = q.data?.pages.flatMap((p) => p.items) ?? [];
  const total = q.data?.pages[0]?.total ?? 0;
  return (
    <section className="mt-8" aria-labelledby="people-h">
      <h2 id="people-h" className="text-15 font-semibold">{t('admin.peopleTitle')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('admin.peopleIntro')}</p>
      <form
        role="search"
        aria-label={t('admin.peopleSearchForm')}
        className="mt-3 flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setSearch(draft.trim());
        }}
      >
        <Input type="search" aria-label={t('admin.peopleSearch')} placeholder={t('admin.peopleSearch')} maxLength={200} value={draft} onChange={(e) => setDraft(e.target.value)} className="w-[297px]" />
        <Button type="submit">{t('admin.peopleFind')}</Button>
        {q.data && <span role="status" className="text-15 text-ink-2">{t('admin.peopleCount', { count: total })}</span>}
      </form>
      <div className="mt-3 overflow-x-auto">
        {q.isPending && <div aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-24 max-w-[731px]" /></div>}
        {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('admin.peopleFailed')} onRetry={() => void q.refetch()} />}
        {q.data && people.length === 0 && <EmptyState className="p-0 text-left" title={t(search ? 'admin.peopleNoMatch' : 'admin.peopleEmpty', { search })} />}
        {people.length > 0 && (
          <Table stack aria-label={t('admin.peopleTitle')} className="min-w-[1006px]">
            <colgroup><col /><col className="w-[137px]" /><col className="w-[251px]" /><col className="w-[194px]" /><col className="w-[217px]" /></colgroup>
            <THead>
              <tr>
                <Th>{t('admin.personName')}</Th>
                <Th>{t('admin.accessRole')}</Th>
                <Th>{t('admin.personGroups')}</Th>
                <Th>{t('admin.personLast')}</Th>
                <Th>{t('admin.personState')}</Th>
              </tr>
            </THead>
            <TBody>{people.map((p) => <Row key={p.id} person={p} roles={roleItems} />)}</TBody>
          </Table>
        )}
        {q.hasNextPage && (
          <div className="mt-3">
            <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t('admin.peopleMore')}</Button>
          </div>
        )}
      </div>
    </section>
  );
}

function Row({ person: p, roles }: { person: Person; roles: RoleItem[] }) {
  const { t } = useTranslation();
  const roleName = useRoleName(roles);
  const groups = p.groups.join(', ');
  const away = p.state !== 'active';
  return (
    <Tr>
      <Td className="py-1.5" title={p.email}>
        <span className="block truncate">{p.name || p.email}</span>
        {p.name && p.name !== p.email && <span className="block truncate text-14 text-ink-2">{p.email}</span>}
      </Td>
      <Td>{p.role ? roleName(p.role) : <span className="text-ink-2">{t('admin.personNoRole')}</span>}</Td>
      <Td title={groups}>{groups || <span className="text-ink-2">{t('admin.personNoGroups')}</span>}</Td>
      <Td>{p.last_sign_in ? <time dateTime={p.last_sign_in}>{formatDateTime(p.last_sign_in)}</time> : <span className="text-ink-2">{t('admin.personNever')}</span>}</Td>
      <Td className="py-1.5">
        <span className={away ? 'block truncate font-semibold' : 'block truncate'}>{t(`admin.personStates.${p.state}`)}</span>
        {p.provider && <span className="block truncate text-14 text-ink-2">{t('admin.personVia', { idp: p.provider })}</span>}
      </Td>
    </Tr>
  );
}
