import { useId } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listTeams, qk } from '@/api';
import { Input } from '@/components';

/**
 * The name of a team. Rampart keeps no list of teams (D264), so any name is taken, and the ones in use are suggested. When they
 * cannot be read the field works without suggestions.
 */
export function TeamInput({ id, value, onChange, describedBy }: { id: string; value: string; onChange: (v: string) => void; describedBy?: string }) {
  const list = useId();
  const teams = useQuery({ queryKey: qk.teams(), queryFn: ({ signal }) => listTeams(signal), staleTime: 60_000, retry: false });
  return (
    <>
      <Input id={id} list={list} autoComplete="off" maxLength={128} aria-describedby={describedBy} value={value} onChange={(e) => onChange(e.target.value)} />
      <datalist id={list}>{(teams.data ?? []).map((x) => <option key={x.name} value={x.name} />)}</datalist>
    </>
  );
}
