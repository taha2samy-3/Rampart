import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listGroupsOfFinding, qk } from '@/api';
import { Due } from './Due';

/** The open campaigns and groups that a finding is in. Nothing is shown when it is in none. */
export function CampaignsOfFinding({ findingId }: { findingId: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.groups.ofFinding(findingId), queryFn: ({ signal }) => listGroupsOfFinding(findingId, signal), retry: false });
  if (!q.data?.length) return null;
  return (
    <section className="mt-5" aria-labelledby="in-campaigns">
      <h3 id="in-campaigns" className="m-0 mb-1 text-13 font-semibold">{t('campaign.partOf')}</h3>
      <ul className="m-0 list-none p-0 text-13">
        {q.data.map((g) => (
          <li key={g.id} className="flex items-baseline justify-between gap-3 border-b border-rule py-1.5">
            <Link to="/workflow" search={{ tab: 'groups', sel: g.id }} className="[overflow-wrap:anywhere]">{g.name}</Link>
            {g.due_on && <Due group={g} className="shrink-0 text-12" />}
          </li>
        ))}
      </ul>
    </section>
  );
}
