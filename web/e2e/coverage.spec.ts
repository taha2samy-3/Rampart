import { expect, test } from './fixtures';

const APP = '/applications/a0000001-0000-4000-8000-000000000001';

// docs/16 D258: what was tested, by which tool, and whether a zero is a result.
test('scan coverage tells tested, not certain and not tested apart', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto(APP);
  const table = page.getByRole('table', { name: 'Scan coverage' });
  await table.scrollIntoViewIfNeeded();
  await expect(page.getByRole('img', { name: /^4 of 7 kinds of testing are done. Not certain: Container images. Not tested: / })).toBeVisible();
  await expect(table.getByRole('row').filter({ hasText: 'Semgrep' }).first()).toBeVisible();
  await expect(table.getByText('Not tested')).toHaveCount(2); // dast and cspm: nothing is not zero
});

// docs/16 D259: a package that nothing could compare says so and why, and where to look.
test('a package that was not compared leads to the feed that is missing', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto(`${APP}?tab=sbom`);
  await expect(page.getByText(/^3 packages of Debian: its advisories are not loaded./).filter({ visible: true }).first()).toBeVisible();
  await page.getByRole('combobox', { name: 'Which packages' }).selectOption('left');
  const rows = page.getByRole('table', { name: 'Application packages table' }).getByRole('row');
  await expect(rows).toHaveCount(5); // the head and the four that were left out
  await expect(rows.filter({ hasText: 'None open' })).toHaveCount(0);
  await page.getByRole('link', { name: 'See which are loaded in Feeds' }).filter({ visible: true }).first().click();
  await expect(page).toHaveURL(/\/feeds/);
  await page.getByRole('button', { name: /^OSV .*5 ecosystems/ }).click();
  await expect(page.getByText('Not loaded yet').filter({ visible: true }).first()).toBeVisible(); // Alpine, in the list of the feed's ecosystems
});
