import { useMutation, useQueryClient } from '@tanstack/react-query';
import { post, toProblem } from '@/api';
import { qk } from '@/api/keys';
import { Button } from '@/components';

/** A button that asks the server for work: a failed job again, or a scheduled task now. What the server says no with stands under it. */
export function AskButton({ path, label, about }: { path: string; label: string; about: string }) {
  const qc = useQueryClient();
  const ask = useMutation({ mutationFn: () => post<void>(path, {}), onSettled: () => qc.invalidateQueries({ queryKey: qk.jobs() }) });
  const problem = ask.isError ? toProblem(ask.error) : null;
  return (
    <>
      <Button loading={ask.isPending} aria-label={`${label}: ${about}`} className="h-7 px-2.5 text-14" onClick={() => ask.mutate()}>{label}</Button>
      {problem && <span role="alert" className="mt-1 block text-14 whitespace-normal text-critical">{problem.detail ?? problem.title}</span>}
    </>
  );
}
