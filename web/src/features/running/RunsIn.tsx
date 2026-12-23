import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listFindingRunning, qk } from '@/api';
import { BuiltFrom } from './BuiltFrom';
import { workloadKey } from './build';

const SHOWN = 5;

/**
 * Where the image of a finding runs, or what was built from its repository (D238). It shows nothing when nothing is known to run: another
 * cluster may run it, so an empty answer is not "it runs nowhere".
 */
export function RunsIn({ findingId }: { findingId: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.findings.running(findingId), queryFn: ({ signal }) => listFindingRunning(findingId, signal), retry: false });
  if (q.isError) return <p className="m-0 mt-3 text-12 text-ink-2">{t('running.findingFailed')}</p>;
  if (!q.data?.items.length) return null;
  const rest = q.data.items.length - SHOWN;
  return (
    <section className="mt-5" aria-labelledby="runs-in">
      <h3 id="runs-in" className="m-0 mb-1 text-13 font-semibold">{t('running.runsIn')}</h3>
      <ul className="m-0 list-none p-0 text-13">
        {q.data.items.slice(0, SHOWN).map((r) => (
          <li key={[r.source, workloadKey(r.workload), r.container, r.reference, r.digest].join(' ')} className="border-b border-rule py-1.5">
            <span className="block font-mono text-12 [overflow-wrap:anywhere]">{workloadKey(r.workload)}</span>
            <span className="block text-12 text-ink-2 [overflow-wrap:anywhere]">{r.reference}, {t('running.pods', { count: r.pods })}</span>
            <BuiltFrom build={r.build} />
          </li>
        ))}
      </ul>
      {rest > 0 && <p className="m-0 mt-1 text-12 text-ink-2">{q.data.more ? t('running.restMany') : t('running.rest', { count: rest })}</p>}
    </section>
  );
}
