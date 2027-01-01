import { useTranslation } from 'react-i18next';

/** The factors whose condition failed, with why: without them the score may be too low or too high (D62). */
export function ScoreErrors({ errors }: { errors?: string[] | null }) {
  const { t } = useTranslation();
  if (!errors?.length) return null;
  return (
    <div className="mt-3 text-15">
      <p className="m-0 font-semibold">{t('findings.scoreErrors')}</p>
      <ul className="m-0 mt-1 list-none p-0 font-mono text-14 text-ink-2">
        {errors.map((e) => <li key={e} className="py-0.5 [overflow-wrap:anywhere]">{e}</li>)}
      </ul>
    </div>
  );
}
