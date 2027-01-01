import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import type { Finding } from '@/api/types';

/** Why a duplicate is one, with the finding that stands for it. Of a finding that a person took out of a group it says that (D237). */
export function DuplicateLine({ finding: f }: { finding: Finding }) {
  const { t } = useTranslation();
  if (f.state !== 'duplicate') return f.cross_tool === 'apart' ? <p className="m-0 mt-3 text-14 text-ink-2">{t('duplicate.apart')}</p> : null;
  const aside = f.cross_tool === 'aside';
  return (
    <div className="mt-3 border-s-2 border-rule ps-2.5 text-15">
      <p className="m-0">
        {t(aside ? 'duplicate.aside' : 'duplicate.person')}{' '}
        {f.duplicate_of_id && <Link to="/findings/$id" params={{ id: f.duplicate_of_id }}>{t('duplicate.open')}</Link>}
      </p>
      {aside && <p className="m-0 mt-1 text-14 text-ink-2">{t('duplicate.asideHow')}</p>}
    </div>
  );
}
