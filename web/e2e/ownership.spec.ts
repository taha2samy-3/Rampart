import { expect, test } from './fixtures';

// docs/16 D263: a newer version of the package is seen in the table, on the finding and on the vulnerability.
test('the newest version of a package, from the table to the vulnerability', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/findings?q=purl:multer');
  const grid = page.getByRole('grid', { name: 'Findings' });
  await expect(grid.getByRole('columnheader', { name: 'Newest version' })).toBeVisible();
  const row = grid.getByRole('row', { name: /multer/ }).first();
  await expect(row).toContainText('Fixed in');
  await row.click();
  // The open finding takes its room: the title stays readable, and the pane says the newest version.
  await expect(grid.getByRole('columnheader', { name: 'Newest version' })).toBeHidden();
  expect((await grid.getByRole('columnheader', { name: 'Finding' }).boundingBox())!.width).toBeGreaterThan(180);
  await expect(page.getByRole('complementary', { name: 'Finding details' })).toContainText('Newest version');
  await page.goto('/vulnerabilities/CVE-2026-2359');
  await expect(page.getByRole('table', { name: 'Affected packages' }).getByRole('row', { name: /multer/ })).toBeVisible();
});

// docs/16 D264: the file assigns by default; a person turns it off and chooses the team.
test('turn the CODEOWNERS file off and choose the team of the application', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/applications');
  await page.getByRole('link', { name: /checkout/i }).first().click();
  await page.getByRole('tab', { name: 'Ownership' }).click();
  const box = page.getByRole('checkbox', { name: 'Assign the findings from the CODEOWNERS file' });
  await expect(box).toBeChecked();
  await box.uncheck();
  await page.getByLabel('Team of the application').fill('platform');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Saved. 7 findings changed.').first()).toBeVisible();
  await page.reload();
  await expect(box).not.toBeChecked();
  await expect(page.getByLabel('Team of the application')).toHaveValue('platform');
  await box.check(); // as it was, for the other tests
  await page.getByLabel('Team of the application').fill('');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText(/^Changed by /)).toBeVisible();
});

test('filter the findings by a team', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/findings');
  await page.getByRole('checkbox', { name: /^platform/ }).check();
  await expect(page).toHaveURL(/team(:|%3A)platform/);
  await expect(page.getByRole('grid', { name: 'Findings' }).getByTitle('Team platform').first()).toBeVisible();
  await expect(page.getByRole('grid', { name: 'Findings' }).getByTitle('Team payments')).toHaveCount(0);
});
