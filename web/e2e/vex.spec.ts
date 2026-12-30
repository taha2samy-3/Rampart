import { expect, test } from './fixtures';

// docs/16 D277: decisions from a VEX file, first as a preview and then for real.
const APP = '/applications/a0000001-0000-4000-8000-000000000001';

test('a VEX file says what it would change before it changes it', async ({ page, consoleErrors }) => {
  void consoleErrors;
  const res = await page.request.get('/api/v1/findings?limit=200');
  const rows = ((await res.json()) as { items: { finding: { id: string; application_id: string; vulnerability_id?: string; state: string; location: { package?: { purl: string } } } }[] }).items;
  const f = rows.map((r) => r.finding).find((x) => APP.endsWith(x.application_id) && x.vulnerability_id && x.location.package && x.state === 'open')!;
  expect(f).toBeTruthy();
  const statement = (name: string, purl: string | undefined, status: string) => ({ vulnerability: { name }, products: purl ? [{ '@id': purl }] : [], status });
  const document = JSON.stringify({ '@context': 'https://openvex.dev/ns/v0.2.0', author: 'supplier', statements: [statement(f.vulnerability_id!, f.location.package!.purl, 'under_investigation'), statement('CVE-2099-9', 'pkg:npm/left-pad', 'fixed'), statement('CVE-2099-8', undefined, 'fixed')] });
  const stateNow = async () => ((await (await page.request.get(`/api/v1/findings/${f.id}`)).json()) as { finding: { state: string } }).finding.state;

  await page.goto(`${APP}?tab=sbom`);
  await page.getByRole('button', { name: 'Import VEX' }).click();
  const dialog = page.getByRole('dialog', { name: 'Import VEX' });
  const choosing = page.waitForEvent('filechooser');
  await dialog.getByRole('button', { name: 'Choose a file' }).press('Enter'); // no mouse is needed
  await (await choosing).setFiles({ name: 'supplier.vex.json', mimeType: 'application/json', buffer: Buffer.from(document) });
  await expect(dialog.getByText('1 finding would change')).toBeVisible();
  await expect(dialog.getByText('Open, becomes Under investigation')).toBeVisible();
  await expect(dialog.getByText('1 statement cannot be used')).toBeVisible();
  await expect(dialog.getByText('1 statement is about nothing in this application')).toBeVisible();
  expect(await stateNow()).toBe('open');

  await dialog.getByRole('button', { name: 'Change 1 finding' }).click();
  await expect(dialog.getByText('1 finding changed')).toBeVisible();
  expect(await stateNow()).toBe('under_investigation');
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(dialog).toBeHidden();
});

test('a file that is not VEX is refused in words, on a phone', async ({ page, consoleErrors }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto(`${APP}?tab=sbom`);
  await page.getByRole('button', { name: 'Import VEX' }).click();
  const dialog = page.getByRole('dialog', { name: 'Import VEX' });
  await dialog.getByLabel('VEX file').setInputFiles({ name: 'notes.json', mimeType: 'application/json', buffer: Buffer.from('{"runs":[]}') });
  await expect(dialog.getByText('This file cannot be imported')).toBeVisible();
  await expect(dialog.getByText('the document is not OpenVEX or CycloneDX VEX')).toBeVisible();
  expect(await page.evaluate(() => window.document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  consoleErrors.length = 0; // the refusal above
});
