import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getScoring, qk } from '@/api';
import type { ApplicationPage, ScoringResponse } from '@/api/types';
import { Table, TBody, Td, Th, THead, Tr } from '@/components';

/** The points a factor of the policy in force gives, so the page says what a fact is worth. */
function factorPoints(scoring: ScoringResponse | undefined, name: string | undefined): number | null {
  return (name && scoring?.risk.factors?.find((f) => f.name === name)?.points) || null;
}

interface Fact {
  key: string;
  label: string;
  help: string;
  value: string;
  /** The factor that reads the fact, when the fact is one it gives points for. */
  factor?: string;
  /** Which findings get the points, when it is not all of them. */
  only?: string;
}

/**
 * What the score knows about the application: how critical it is, whether the internet reaches it, what data it holds,
 * what stands in front of it and where it runs, each with the points the policy in force gives for it. The page only
 * shows them: the Application resource is where they are set.
 */
export function ApplicationSettingsSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const c = app.context;
  const scoring = useQuery({ queryKey: qk.scoring(), queryFn: ({ signal }) => getScoring(signal), staleTime: 60_000 });
  if (!c) return null;

  const named = (kind: string, values: string[] | null | undefined) =>
    (values ?? []).map((v) => t(`appSettings.${kind}_${v}`, { defaultValue: v })).join(', ') || t('appSettings.noneConfigured');
  const facts: Fact[] = [
    {
      key: 'environment', label: t('appSettings.environment'), help: t('appSettings.environmentHelp'),
      value: c.environment ? t(`appSettings.env_${c.environment}`, { defaultValue: c.environment }) : t('appSettings.env_none'),
      factor: c.environment === 'production' ? 'PRODUCTION_ENV' : undefined,
    },
    {
      key: 'criticality', label: t('appSettings.criticality'), help: t('appSettings.criticalityHelp'),
      value: t(`appSettings.crit_${c.business_criticality}`, { defaultValue: c.business_criticality }),
      factor: { critical: 'APP_CRITICAL', high: 'APP_HIGH' }[c.business_criticality as string],
    },
    {
      key: 'exposure', label: t('appSettings.exposure'), help: t('appSettings.internetHelp'),
      value: c.internet_facing ? t('appSettings.internet') : t('appSettings.exposureInternal'),
      factor: c.internet_facing ? 'INTERNET_FACING' : undefined,
    },
    {
      key: 'data', label: t('appSettings.data'), help: t('appSettings.dataHelp'), value: named('data', c.data_classification),
      factor: c.data_classification?.some((d) => ['pci', 'pii', 'phi'].includes(d)) ? 'SENSITIVE_DATA' : undefined,
    },
    {
      key: 'controls', label: t('appSettings.controls'), help: t('appSettings.controlsHelp'), value: named('control', c.compensating_controls),
      factor: c.compensating_controls?.some((x) => ['waf', 'api_gateway'].includes(x)) ? 'COMPENSATING_CONTROL' : undefined,
      only: t('appSettings.onlyDast'),
    },
    {
      key: 'lifecycle', label: t('appSettings.lifecycle'), help: t('appSettings.lifecycleHelp'),
      value: t(`appSettings.life_${c.lifecycle}`, { defaultValue: c.lifecycle }),
    },
  ];
  const identity =
    c.type === 'repo' && c.repository
      ? t('appSettings.identityRepo', { branch: c.branch, repository: c.repository })
      : c.type === 'machine' && c.hostname
        ? t('appSettings.identityMachine', { hostname: c.hostname })
        : '';
  const attributes = Object.entries(c.attributes ?? {});

  return (
    <section id="app-settings-section" data-testid="app-settings-section" aria-labelledby="app-settings">
      <h2 id="app-settings" className="text-16 font-semibold">{t('appSettings.title')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">
        {t(c.managed_by === 'crd' ? 'appSettings.introResource' : 'appSettings.introNoResource')}
      </p>
      {identity && <p className="m-0 mt-2 text-15 [overflow-wrap:anywhere]">{identity}</p>}

      <Table aria-label={t('appSettings.title')} className="mt-3">
        <colgroup><col className="w-[42%]" /><col /><col className="w-[24%] tablet:w-[160px]" /></colgroup>
        <THead>
          <tr><Th>{t('appSettings.colFact')}</Th><Th>{t('appSettings.colValue')}</Th><Th align="end">{t('appSettings.colPoints')}</Th></tr>
        </THead>
        <TBody>
          {facts.map((f) => {
            const p = factorPoints(scoring.data, f.factor);
            return (
              <Tr key={f.key} className="align-top">
                <Td className="whitespace-normal py-2">
                  <span className="block font-medium">{f.label}</span>
                  <span className="block text-14 text-ink-2">{f.help}</span>
                </Td>
                <Td className="whitespace-normal py-2 [overflow-wrap:anywhere]">{f.value}</Td>
                <Td align="end" className="whitespace-normal py-2 tnum">
                  {p === null ? (
                    <span className="text-ink-2">{t('appSettings.pointsNone')}</span>
                  ) : (
                    <>
                      {p > 0 ? `+${p}` : `−${Math.abs(p)}`}
                      {f.only && <span className="block text-14 text-ink-2">{f.only}</span>}
                    </>
                  )}
                </Td>
              </Tr>
            );
          })}
        </TBody>
      </Table>

      <h3 className="mt-8 text-16 font-semibold">{t('appSettings.customAttributes')}</h3>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('appSettings.customAttributesHelp')}</p>
      {attributes.length > 0 ? (
        <dl className="m-0 mt-2 grid max-w-[72ch] grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-15">
          {attributes.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-mono text-14 text-ink-2">{k}</dt>
              <dd className="m-0 [overflow-wrap:anywhere]">{typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v)}</dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="m-0 mt-2 text-15">{t('appSettings.noCustomAttributes')}</p>
      )}

      <p className="m-0 mt-8 text-15">
        <Link to="/about" className="text-accent underline">{t('appSettings.seeRules')}</Link>
      </p>
    </section>
  );
}
