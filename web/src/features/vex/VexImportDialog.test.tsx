import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { VEXImportReport } from '@/api/types';
import { appPage, mockFetch, renderApp, type Calls } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const APP = 'app-1';
const changes: VEXImportReport['changes'] = [
  { finding_id: 'f-1', vulnerability: 'CVE-2099-1', package: 'lodash', version: '4.17.20', from: 'open', to: 'not_affected', justification: 'vulnerable_code_not_present' },
  { finding_id: 'f-2', vulnerability: 'CVE-2099-2', package: '@babel/core', from: 'under_investigation', to: 'fixed' },
];
const file = (text = '{"statements":[]}', name = 'supplier.vex.json') => new File([text], name, { type: 'application/json' });
const sent = (calls: Calls) => calls.filter((c) => c.method === 'POST' && c.url.startsWith('/api/v1/vex'));
const text = (b: Blob) => new Promise<string>((resolve) => { const r = new FileReader(); r.onload = () => resolve(String(r.result)); r.readAsText(b); });

async function openDialog(sc: Partial<Parameters<typeof mockFetch>[0]> = {}) {
  const calls = mockFetch({ loggedIn: true, appPages: { [APP]: appPage(1) }, inventory: { components: [] }, ...sc });
  renderApp(`/applications/${APP}?tab=sbom`);
  await userEvent.click(await screen.findByRole('button', { name: 'Import VEX' }));
  const dialog = await screen.findByRole('dialog', { name: 'Import VEX' });
  return { calls, dialog, choose: (f: File) => userEvent.upload(within(dialog).getByLabelText('VEX file'), f, { applyAccept: false }) };
}

describe('importing a VEX file into an application', () => {
  it('says what would change, and changes it only when asked', async () => {
    const { calls, dialog, choose } = await openDialog({ vex: { preview: { statements: 3, matched: 2, applied: 2, changes }, applied: { statements: 3, matched: 2, applied: 2, changes } } });
    expect(within(dialog).queryByRole('button', { name: /^Change / })).toBeNull(); // nothing to apply yet
    await choose(file());

    expect(await within(dialog).findByText('2 findings would change')).toBeInTheDocument();
    expect(within(dialog).getByText('supplier.vex.json, OpenVEX, 3 statements')).toBeInTheDocument();
    const list = within(dialog).getByRole('list', { name: 'Findings that change' });
    expect(within(list).getByText('CVE-2099-1 in lodash 4.17.20')).toBeInTheDocument();
    expect(within(list).getByText('Open, becomes Not affected: The vulnerable code is not present')).toBeInTheDocument();
    expect(within(list).getByText('CVE-2099-2 in @babel/core')).toBeInTheDocument();
    expect(within(list).getByText('Under investigation, becomes Fixed')).toBeInTheDocument();
    expect(sent(calls).map((c) => c.url)).toEqual([`/api/v1/vex?application=${APP}&dryRun=true`]);
    expect(await axe(dialog)).toHaveNoViolations();

    await userEvent.click(within(dialog).getByRole('button', { name: 'Change 2 findings' }));
    expect(await within(dialog).findByText('2 findings changed')).toBeInTheDocument();
    expect(within(dialog).getByText('Was Under investigation, now Fixed')).toBeInTheDocument();
    expect(sent(calls)[1]!.url).toBe(`/api/v1/vex?application=${APP}`);
    expect(sent(calls)).toHaveLength(2);
    // The file goes as it is, both times, and not as JSON of an object.
    for (const c of sent(calls)) {
      expect(await text(c.file!)).toBe('{"statements":[]}');
      expect(c.headers['Content-Type']).toBe('application/json');
    }
    await waitFor(() => expect(calls.filter((c) => c.url === `/api/v1/applications/${APP}/summary`).length).toBeGreaterThan(1)); // the page counts again
    await userEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('gives the reason for everything it does not use', async () => {
    const { dialog, choose } = await openDialog({ vex: { preview: {
      statements: 5, matched: 4, unchanged: 1, stale: 2,
      failed: [{ id: 'f-3', error: 'cannot transition from not_affected to fixed', vulnerability: 'CVE-2099-3', package: 'ms', version: '2.0.0' }],
      rejected: [{ vulnerability: '', reason: 'the statement names no vulnerability' }],
      unmatched: [{ vulnerability: 'CVE-2099-9', packages: ['pkg:npm/left-pad'], reason: 'no finding matches this vulnerability and package' }],
    } } });
    await choose(file());
    expect(await within(dialog).findByText('Nothing would change')).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /^Change / })).toBeNull();
    expect(within(dialog).getByText('1 finding is already as the file says.')).toBeInTheDocument();
    expect(within(dialog).getByText('2 findings were decided by a person after the file was written, and stay as they are.')).toBeInTheDocument();
    expect(within(dialog).getByText('1 finding cannot be changed')).toBeInTheDocument();
    expect(within(dialog).getByText('CVE-2099-3 in ms 2.0.0')).toBeInTheDocument();
    expect(within(dialog).getByText('cannot transition from not_affected to fixed')).toBeInTheDocument();
    expect(within(dialog).getByText('No vulnerability named')).toBeInTheDocument();
    expect(within(dialog).getByText('the statement names no vulnerability')).toBeInTheDocument();
    expect(within(dialog).getByText('1 statement is about nothing in this application')).toBeInTheDocument();
    expect(within(dialog).getByText('CVE-2099-9, pkg:npm/left-pad')).toBeInTheDocument();
  });

  it('says when a list is cut', async () => {
    const unmatched = Array.from({ length: 130 }, (_, i) => ({ vulnerability: `CVE-2098-${i}`, reason: 'x' }));
    const { dialog, choose } = await openDialog({ vex: { preview: { applied: 700, changes, unmatched } } });
    await choose(file());
    expect(await within(dialog).findByText('The first 2 of 700 are listed.')).toBeInTheDocument();
    expect(within(dialog).getByText('The first 100 of 130 are listed.')).toBeInTheDocument();
    expect(within(dialog).queryByText('CVE-2098-100')).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Change 700 findings' })).toBeEnabled();
  });

  it('refuses a file that is too large without sending it, and takes the next one', async () => {
    const { calls, dialog, choose } = await openDialog({ vex: { preview: { applied: 1, changes: [changes[1]!] } } });
    const big = file('{}', 'big.json');
    Object.defineProperty(big, 'size', { value: 16 * 1024 * 1024 + 1024 * 1024 });
    await choose(big);
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('big.json is 17 MB. A VEX file can be up to 16 MB.');
    expect(sent(calls)).toHaveLength(0);
    await choose(file());
    expect(await within(dialog).findByText('1 finding would change')).toBeInTheDocument();
    expect(within(dialog).queryByRole('alert')).toBeNull();
  });

  it('says why the server cannot read a file, and offers no change', async () => {
    const { dialog, choose } = await openDialog({ vex: { preview: { status: 400, detail: 'the document is not OpenVEX or CycloneDX VEX' } } });
    await choose(file('{"runs":[]}', 'trivy.sarif'));
    expect(await within(dialog).findByText('This file cannot be imported')).toBeInTheDocument();
    expect(within(dialog).getByText(/not OpenVEX or CycloneDX VEX/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Choose a file' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /^Change / })).toBeNull();
  });

  it('says that an import which failed may have changed something, and can be sent again', async () => {
    const { calls, dialog, choose } = await openDialog({ vex: { preview: { applied: 1, changes: [changes[1]!] }, applied: { status: 500, detail: 'Failed to save a decision' } } });
    await choose(file());
    await userEvent.click(await within(dialog).findByRole('button', { name: 'Change 1 finding' }));
    expect(await within(dialog).findByText('The import stopped before the end')).toBeInTheDocument();
    expect(within(dialog).getByText(/Some findings may be changed already/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change 1 finding' }));
    await waitFor(() => expect(sent(calls)).toHaveLength(3));
  });

  it('takes a file that is dropped', async () => {
    const { dialog } = await openDialog({ vex: { preview: { applied: 1, changes: [changes[1]!] } } });
    const zone = within(dialog).getByText(/or drop it here/).parentElement!;
    fireEvent.dragOver(zone);
    fireEvent.drop(zone, { dataTransfer: { files: [file()] } });
    expect(await within(dialog).findByText('1 finding would change')).toBeInTheDocument();
  });

  it('is not offered to a member who may not triage', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', appPages: { [APP]: appPage(1) }, inventory: { components: [] } });
    renderApp(`/applications/${APP}?tab=sbom`);
    expect(await screen.findByRole('button', { name: 'Download' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import VEX' })).toBeNull();
  });
});
