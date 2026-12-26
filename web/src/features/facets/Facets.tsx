import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listTeams, qk } from '@/api';
import { BAND_LABEL, BandShape } from '@/components';
import { BANDS } from '@/lib/band';
import { fieldValues, quoteValue, toggleFieldValue } from '@/lib/grammar';

/** More than these are typed as team:<name>. */
const TEAMS_SHOWN = 8;

const STATES = ['open', 'under_investigation', 'affected', 'not_affected', 'fixed', 'risk_accepted'] as const;

/**
 * Facet rail. Risk, state, owner and team write into `q` through the grammar (`owner:me` is the caller, `owner:none` nobody). The other
 * facets need the groupBy endpoint for counts and arrive with it.
 */
export function Facets({ q, onQueryChange }: { q: string; onQueryChange: (q: string) => void }) {
  const { t } = useTranslation();
  const risk = fieldValues(q, 'risk');
  const state = fieldValues(q, 'state');
  const owner = fieldValues(q, 'owner');
  const team = fieldValues(q, 'team').map((x) => x.toLowerCase());
  const fix = fieldValues(q, 'fix');
  const known = useQuery({ queryKey: qk.teams(), queryFn: ({ signal }) => listTeams(signal), staleTime: 60_000, retry: false });
  // The teams with the most open findings, and always the ones the filter names.
  const teams = (known.data ?? []).filter((x, i) => i < TEAMS_SHOWN || team.includes(x.name.toLowerCase()));
  return (
    <div className="flex flex-col gap-4 px-3 py-3 text-15">
      <fieldset className="m-0 border-0 p-0">
        <legend className="mb-1 p-0 font-semibold">{t('findings.facetRisk')}</legend>
        {BANDS.map((b) => (
          <label key={b} className="flex h-7 cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              className="size-3.5 accent-[var(--accent)]"
              checked={risk.includes(b)}
              onChange={() => onQueryChange(toggleFieldValue(q, 'risk', b))}
            />
            <BandShape band={b} size={13} />
            <span>{BAND_LABEL[b]}</span>
          </label>
        ))}
      </fieldset>
      <fieldset className="m-0 border-0 p-0">
        <legend className="mb-1 p-0 font-semibold">{t('findings.facetState')}</legend>
        {STATES.map((s) => (
          <label key={s} className="flex h-7 cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              className="size-3.5 accent-[var(--accent)]"
              checked={state.includes(s)}
              onChange={() => onQueryChange(toggleFieldValue(q, 'state', s))}
            />
            <span>{s === 'under_investigation' ? t('findings.stateShort') : t(`state.${s}`)}</span>
          </label>
        ))}
      </fieldset>
      <fieldset className="m-0 border-0 p-0">
        <legend className="mb-1 p-0 font-semibold">{t('findings.facetOwner')}</legend>
        {(['me', 'none'] as const).map((o) => (
          <label key={o} className="flex h-7 cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              className="size-3.5 accent-[var(--accent)]"
              checked={owner.includes(o)}
              onChange={() => onQueryChange(toggleFieldValue(q, 'owner', o))}
            />
            <span>{t(`findings.owner_${o}`)}</span>
          </label>
        ))}
      </fieldset>
      {teams.length > 0 && (
        <fieldset className="m-0 min-w-0 border-0 p-0">
          <legend className="mb-1 p-0 font-semibold">{t('findings.facetTeam')}</legend>
          {teams.map((x) => (
            <label key={x.name} className="flex h-7 cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                className="size-3.5 accent-[var(--accent)]"
                checked={team.includes(x.name.toLowerCase())}
                onChange={() => onQueryChange(toggleFieldValue(q, 'team', quoteValue(x.name)))}
              />
              <span className="min-w-0 flex-1 truncate" title={x.name}>{x.name}</span>
              <span className="text-14 text-ink-2 tnum" title={t('findings.teamOpen', { count: x.open })}>{x.open}</span>
            </label>
          ))}
          <label className="flex h-7 cursor-pointer items-center gap-2">
            <input type="checkbox" className="size-3.5 accent-[var(--accent)]" checked={team.includes('none')} onChange={() => onQueryChange(toggleFieldValue(q, 'team', 'none'))} />
            <span>{t('findings.team_none')}</span>
          </label>
        </fieldset>
      )}
      <fieldset className="m-0 border-0 p-0">
        <legend className="mb-1 p-0 font-semibold">{t('findings.facetFix')}</legend>
        <label className="flex h-7 cursor-pointer items-center gap-2">
          <input type="checkbox" className="size-3.5 accent-[var(--accent)]" checked={fix.includes('true')} onChange={() => onQueryChange(toggleFieldValue(q, 'fix', 'true'))} />
          <span>{t('findings.fixKnown')}</span>
        </label>
      </fieldset>
      <p className="text-14 text-ink-2">{t('findings.facetsLater')}</p>
    </div>
  );
}
