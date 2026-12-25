import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from './Button';
import { IconCheck, IconCopy } from './icons';

/** What the API returned, with a button that copies it. */
export function RawJson({ value, help }: { value: unknown; help: string }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  const text = JSON.stringify(value, null, 2);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1500);
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  };
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="m-0 text-15 text-ink-2">{help}</p>
        <Button onClick={() => void copy()} aria-label={t('common.copy')}>
          {done ? <IconCheck /> : <IconCopy />}
          <span aria-live="polite">{done ? t('common.copied') : t('common.copy')}</span>
        </Button>
      </div>
      {/* It scrolls, so the keyboard must reach it. */}
      <pre tabIndex={0} className="m-0 mt-3 max-h-[70vh] overflow-auto bg-chrome p-3 font-mono text-14 leading-relaxed text-ink">{text}</pre>
    </>
  );
}
