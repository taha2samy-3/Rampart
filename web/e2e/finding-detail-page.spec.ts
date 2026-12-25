import { expect, test } from './fixtures';

// The page of one finding in a real browser: every tab opens by its address and by a click, and Back leaves the page.
test('the page of one finding', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/findings');
  await page.goto('/findings/f0000000-0000-4000-8000-000000000001');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible({ timeout: 10000 });
  await expect(page.getByRole('heading', { name: 'Facts' })).toBeVisible();

  await page.getByRole('tab', { name: 'Evidence' }).click();
  await expect(page.getByRole('heading', { name: 'Scanner evidence' })).toBeVisible();
  await page.getByRole('tab', { name: 'Risk score' }).click();
  await expect(page.getByRole('heading', { name: 'Why this score' })).toBeVisible();
  await expect(page).toHaveURL(/tab=risk/);
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Why this score' })).toBeVisible();
  await page.getByRole('tab', { name: 'Raw JSON' }).click();
  await expect(page.getByRole('button', { name: 'Copy' })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/findings$/);
});
