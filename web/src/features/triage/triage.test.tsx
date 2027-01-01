import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { ToastProvider } from '@/components';
import type { FindingRow } from '@/api/types';
import { finding, mockFetch, renderApp } from '@/test/helpers';
import { EditDialog } from './EditDialog';
import { TriageDialog } from './TriageDialog';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

async function openDialog(sc: Parameters<typeof mockFetch>[0]) {
  const calls = mockFetch({ loggedIn: true, findings: [finding(1)], ...sc });
  renderApp('/findings?sel=f-1');
  const insp = await screen.findByRole('complementary', { name: 'Finding details' });
  await within(insp).findByRole('heading', { name: 'Finding 1' });
  return { calls, insp };
}
const patchCall = (calls: ReturnType<typeof mockFetch>) => calls.find((c) => c.method === 'PATCH');

describe('triage', () => {
  it('a viewer reads but is not offered a way to change anything', async () => {
    const { insp } = await openDialog({ role: 'viewer' });
    expect(within(insp).queryByRole('button', { name: 'Change state' })).toBeNull();
    await userEvent.keyboard('s');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('a triager changes the state: sends the version, the justification and the note, then confirms', async () => {
    const { calls, insp } = await openDialog({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change state' });
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'New state' }), 'not_affected');
    // A not_affected decision must carry a justification, and offers an impact statement.
    expect(within(dialog).getByRole('combobox', { name: 'Justification' })).toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'Justification' }), 'vulnerable_code_not_in_execute_path');
    await userEvent.type(within(dialog).getByLabelText('Impact statement'), 'never routed');
    await userEvent.type(within(dialog).getByLabelText('Note'), 'checked with the owner');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change state' }));
    await waitFor(() => expect(patchCall(calls)).toBeDefined());
    const call = patchCall(calls)!;
    expect(call.url).toBe('/api/v1/findings/f-1');
    expect(call.headers['If-Match']).toBe('"3"');
    expect(call.headers['X-CSRF-Token']).toBe('csrf-1');
    expect(JSON.parse(call.body!)).toEqual({ state: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', impactStatement: 'never routed', note: 'checked with the owner' });
    expect(await screen.findByText('State changed')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('says how to mention a member, and names who the note notified', async () => {
    const { calls, insp } = await openDialog({ patchMentioned: ['mona@acme.example', 'sara@acme.example'] });
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change state' });
    expect(within(dialog).getByText(/To notify a member, write @ and their e-mail/)).toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'New state' }), 'under_investigation');
    await userEvent.type(within(dialog).getByLabelText('Note'), 'is this reachable? @mona@acme.example @sara@acme.example');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change state' }));
    await waitFor(() => expect(patchCall(calls)).toBeDefined());
    // The note goes as written: the server finds the mentions, the browser does not.
    expect(JSON.parse(patchCall(calls)!.body!).note).toBe('is this reachable? @mona@acme.example @sara@acme.example');
    expect(await screen.findByText('State changed. Notified mona@acme.example, sara@acme.example.')).toBeInTheDocument();
  });

  it('a note that notified nobody says only that the state changed', async () => {
    const { insp } = await openDialog({ patchMentioned: [] });
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change state' });
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'New state' }), 'under_investigation');
    await userEvent.type(within(dialog).getByLabelText('Note'), '@stranger@elsewhere.example');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change state' }));
    expect(await screen.findByText('State changed')).toBeInTheDocument();
    expect(screen.queryByText(/Notified/)).toBeNull();
  });

  it('shows the code owners, and an owner the CODEOWNERS file set says so', async () => {
    const f = finding(1);
    Object.assign(f.finding, { owner: 'mona@acme.example', owner_source: 'codeowners', codeowners: ['mona@acme.example', '@acme/backend'] });
    const { insp } = await openDialog({ findings: [f] });
    expect(within(insp).getByText('mona@acme.example (from CODEOWNERS)')).toBeInTheDocument();
    expect(within(insp).getByText('Code owners')).toBeInTheDocument();
    expect(within(insp).getByText('mona@acme.example, @acme/backend')).toBeInTheDocument();
  });

  it('an owner a person chose is shown plainly, beside code owners that name only a team', async () => {
    const f = finding(1);
    Object.assign(f.finding, { owner: 'sara@acme.example', owner_source: 'manual', codeowners: ['@acme/docs'] });
    const { insp } = await openDialog({ findings: [f] });
    expect(within(insp).getByText('sara@acme.example')).toBeInTheDocument();
    expect(within(insp).queryByText(/from CODEOWNERS/)).toBeNull();
    expect(within(insp).getByText('@acme/docs')).toBeInTheDocument();
  });

  it('with no code owners there is no code owners line', async () => {
    const { insp } = await openDialog({});
    expect(within(insp).queryByText('Code owners')).toBeNull();
  });

  it('offers only the moves the server allows, and never accepts a risk', async () => {
    const fixed = finding(1);
    fixed.finding.state = 'fixed';
    const { insp } = await openDialog({ findings: [fixed] });
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const select = await screen.findByRole('combobox', { name: 'New state' });
    const values = within(select).getAllByRole('option').map((o) => (o as HTMLOptionElement).value);
    expect(values).toEqual(['open', 'under_investigation']);
  });

  it('from an open finding every disposition is offered except accepting a risk, which has its own flow', async () => {
    const { insp } = await openDialog({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const select = await screen.findByRole('combobox', { name: 'New state' });
    const values = within(select).getAllByRole('option').map((o) => (o as HTMLOptionElement).value);
    expect(values).toEqual(['under_investigation', 'affected', 'not_affected', 'out_of_scope', 'duplicate', 'fixed']);
    expect(values).not.toContain('risk_accepted');
  });

  it('a duplicate cannot be submitted without the finding it repeats', async () => {
    const { insp } = await openDialog({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'New state' }), 'duplicate');
    const submit = within(dialog).getByRole('button', { name: 'Change state' });
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText('Duplicate of'), 'f-9');
    expect(submit).toBeEnabled();
  });

  it('"s" opens the dialog for the selected finding, but not while typing in a field', async () => {
    await openDialog({});
    await userEvent.keyboard('s');
    expect(await screen.findByRole('dialog', { name: 'Change state' })).toBeInTheDocument();
    const note = screen.getByLabelText('Note');
    await userEvent.type(note, 'sss');
    expect(note).toHaveValue('sss'); // the keystrokes went to the field, not to the shortcut
  });

  it('a conflict says someone else changed it, and offers to reload', async () => {
    const { insp } = await openDialog({ patch: 409 });
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change state' }));
    expect(await within(dialog).findByText('Someone else changed this finding')).toBeInTheDocument();
    expect(within(dialog).getByText('Reload it to see their change, then decide again.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Reload the finding' })).toBeInTheDocument();
  });

  it('a refused decision shows the server reason in the dialog and keeps what was typed', async () => {
    const { insp } = await openDialog({ patch: 400 });
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText('Note'), 'my reasoning');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change state' }));
    expect(await within(dialog).findByText('The state was not changed')).toBeInTheDocument();
    expect(within(dialog).getByText(/needs the id of the finding it duplicates/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Note')).toHaveValue('my reasoning');
  });

  it('the dialog has no accessibility violations', async () => {
    const { insp } = await openDialog({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Change state' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'New state' }), 'not_affected');
    expect(await axe(dialog)).toHaveNoViolations();
  });

  it('the timeline says who did what, in words, oldest first', async () => {
    const { insp } = await openDialog({
      events: [
        { id: 'e1', at: '2026-10-01T00:00:00Z', actor: 'system:parser', type: 'created' },
        { id: 'e2', at: '2026-10-02T00:00:00Z', actor: 'user:sara@acme.example', type: 'state_changed', from: 'open', to: 'not_affected', note: 'never routed' },
        { id: 'e3', at: '2026-10-03T00:00:00Z', actor: 'user:sara@acme.example', type: 'severity_changed', from: 'high', to: 'low', note: 'internal tool' },
      ],
    });
    const section = (await within(insp).findByRole('heading', { name: 'Timeline' })).closest('section')!;
    const items = await within(section).findAllByRole('listitem');
    expect(items.map((li) => li.querySelector('p')?.textContent)).toEqual([
      'First reported',
      'sara@acme.example changed the state from Open to Not affected',
      'sara@acme.example changed the severity from high to low',
    ]);
    expect(within(items[1]!).getByText(/never routed/)).toBeInTheDocument();
  });

  it('an empty timeline says so', async () => {
    const { insp } = await openDialog({});
    expect(await within(insp).findByText('Nothing has happened to this finding yet.')).toBeInTheDocument();
  });

  it('snapshots initial version and fields in EditDialog and TriageDialog across live refetches (H45)', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [finding(1)] });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const base = finding(1);
    const initialRow: FindingRow = {
      ...base,
      finding: {
        ...base.finding,
        state: 'open',
        version: 3,
        owner: 'old@acme.example',
        team: 'alpha',
        severity: 'high',
        tags: ['one'],
      },
    };
    const refreshedRow: FindingRow = {
      ...base,
      finding: {
        ...base.finding,
        state: 'open',
        version: 4,
        owner: 'new@acme.example',
        team: 'beta',
        severity: 'critical',
        tags: ['two'],
      },
    };

    const { rerender, unmount } = render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <EditDialog row={initialRow} open onOpenChange={() => {}} />
        </ToastProvider>
      </QueryClientProvider>,
    );
    const editDialog = await screen.findByRole('dialog', { name: 'Edit finding' });
    await userEvent.clear(within(editDialog).getByLabelText('Owner'));
    await userEvent.type(within(editDialog).getByLabelText('Owner'), 'me@acme.example');
    rerender(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <EditDialog row={refreshedRow} open onOpenChange={() => {}} />
        </ToastProvider>
      </QueryClientProvider>,
    );
    await userEvent.click(within(editDialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1));
    const editPatch = calls.filter((c) => c.method === 'PATCH')[0]!;
    expect(editPatch.headers['If-Match']).toBe('"3"');
    expect(JSON.parse(editPatch.body!)).toEqual({ owner: 'me@acme.example' });
    unmount();

    const { rerender: rerenderTriage } = render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <TriageDialog row={initialRow} open onOpenChange={() => {}} />
        </ToastProvider>
      </QueryClientProvider>,
    );
    rerenderTriage(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <TriageDialog row={refreshedRow} open onOpenChange={() => {}} />
        </ToastProvider>
      </QueryClientProvider>,
    );
    const triageDialog = await screen.findByRole('dialog', { name: 'Change state' });
    await userEvent.click(within(triageDialog).getByRole('button', { name: 'Change state' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(2));
    expect(calls.filter((c) => c.method === 'PATCH')[1]!.headers['If-Match']).toBe('"3"');
  });
});
