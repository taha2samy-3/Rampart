import { useId, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { createFindingGroup, qk, toProblem, updateFindingGroup } from '@/api';
import type { FindingGroup } from '@/api/types';
import { Button, Input, ProblemMessage } from '@/components';
import { useSession } from '@/app/session';
import { utcDay } from './progress';

/** Which findings a new campaign starts with: those picked, or the open ones that match a filter. */
export type CampaignTarget = { finding_ids: string[] } | { q: string };

/** Starts a campaign, or changes one. */
export function CampaignForm({ group, target, onDone, onCancel }: {
  group?: FindingGroup;
  target?: CampaignTarget;
  onDone: (g: FindingGroup) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const me = useSession().session.user.email ?? '';
  const [name, setName] = useState(group?.name ?? '');
  const [description, setDescription] = useState(group?.description ?? '');
  const [due, setDue] = useState(group ? group.due_on ?? '' : utcDay(30));
  const [owner, setOwner] = useState((group?.owner ?? me).replace(/^user:/, ''));
  const [contact, setContact] = useState(group?.contact ?? '');
  const id = useId();
  const mutation = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), description: description.trim(), due_on: due, contact: contact.trim() };
      if (group) return updateFindingGroup(group.id, { ...body, owner: owner.trim() });
      return createFindingGroup({ ...body, ...(owner.trim() && owner.trim() !== me ? { owner: owner.trim() } : {}), ...target });
    },
    onSuccess: (g) => {
      void qc.invalidateQueries({ queryKey: qk.groups.all() });
      onDone(g);
    },
  });
  const problem = mutation.isError ? toProblem(mutation.error) : null;
  const field = (key: string, label: string, input: React.ReactNode, help?: string) => (
    <div className="flex flex-col gap-1">
      <label htmlFor={`${id}-${key}`} className="font-medium">{label}</label>
      {input}
      {help && <p id={`${id}-${key}-help`} className="m-0 text-12 text-ink-2">{help}</p>}
    </div>
  );
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (name.trim()) mutation.mutate();
      }}
      className="flex flex-col gap-3 text-13"
    >
      {field('name', t('campaign.name'), <Input id={`${id}-name`} required maxLength={255} value={name} onChange={(e) => setName(e.target.value)} />)}
      {field('why', t('campaign.why'), (
        <textarea id={`${id}-why`} rows={3} maxLength={2000} value={description} onChange={(e) => setDescription(e.target.value)} className="resize-y rounded-ctl border border-rule bg-surface px-2 py-1.5 text-13 text-ink" />
      ))}
      {field('due', t('campaign.due'), (
        <Input id={`${id}-due`} type="date" required={!group} min={group?.due_on && group.due_on < utcDay() ? group.due_on : utcDay()} max={utcDay(5 * 365)} value={due} onChange={(e) => setDue(e.target.value)} aria-describedby={`${id}-due-help`} className="w-fit" />
      ), t('campaign.dueHelp'))}
      {field('owner', t('campaign.owner'), <Input id={`${id}-owner`} autoComplete="off" value={owner} onChange={(e) => setOwner(e.target.value)} />)}
      {field('contact', t('campaign.contact'), <Input id={`${id}-contact`} autoComplete="off" value={contact} onChange={(e) => setContact(e.target.value)} aria-describedby={`${id}-contact-help`} />, t('campaign.contactHelp'))}
      {problem && <ProblemMessage problem={{ ...problem, detail: problem.detail ?? problem.title }} title={group ? t('campaign.changeFailed') : t('campaign.startFailed')} />}
      <div className="flex justify-end gap-2">
        <Button type="button" onClick={onCancel}>{t('campaign.cancel')}</Button>
        <Button type="submit" variant="primary" loading={mutation.isPending} disabled={!name.trim()}>{group ? t('campaign.save') : t('campaign.start')}</Button>
      </div>
    </form>
  );
}
