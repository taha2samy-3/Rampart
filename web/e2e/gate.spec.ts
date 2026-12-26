import { expect, test } from './fixtures';

// docs/16 D266: what the CI gate answered, from the list of all builds to the finding, the run and the application.
test('a refused build says what has to be fixed, and leads to it', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/ingestion');
  await page.getByRole('tab', { name: 'CI gate' }).click();
  await expect(page).toHaveURL(/tab=gate/);
  const builds = page.getByRole('table', { name: 'Builds' });
  await expect(builds.getByRole('row', { name: /Pull request 416 5e1b/ })).toContainText('Refused');
  await builds.getByRole('button', { name: /Pull request 416 5e1b/ }).click();
  await expect(builds).toContainText('Refused by the policy security/no-new-secrets: a secret must not be merged');
  await expect(builds).toContainText('3 times');
  await builds.getByRole('link', { name: /multer/ }).click();
  await expect(page.getByRole('heading', { level: 1, name: /multer/ })).toBeVisible();
  await page.goBack(); // the tab is in the address
  await expect(page.getByRole('tab', { name: 'CI gate' })).toHaveAttribute('aria-selected', 'true');
  await builds.getByRole('button', { name: /^main/ }).click();
  await expect(builds).toContainText('trivy: the run failed');
  await builds.getByRole('link', { name: /^[0-9a-f]{8}$/ }).first().click();
  await expect(page.getByRole('tab', { name: 'Runs' })).toHaveAttribute('aria-selected', 'true');
  await expect(page).toHaveURL(/sel=/);
});

test('the builds of an application, by result, on a phone', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto('/ingestion?tab=gate');
  const builds = page.getByRole('table', { name: 'Builds' });
  await builds.getByRole('link', { name: 'Checkout' }).first().click();
  await expect(page.getByRole('tab', { name: 'Builds' })).toHaveAttribute('aria-selected', 'true');
  await expect(builds.getByRole('button')).toHaveCount(2); // of this application only
  await page.getByRole('combobox', { name: 'Show' }).selectOption({ label: 'Refused' });
  await expect(builds.getByRole('button')).toHaveCount(1);
  await builds.getByRole('button').click();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  await page.getByRole('combobox', { name: 'Show' }).selectOption({ label: 'Out of time' });
  await expect(page.getByText('No build has the result "Out of time".')).toBeVisible();
});
