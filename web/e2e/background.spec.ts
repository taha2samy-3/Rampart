import { expect, test } from './fixtures';

// docs/16 D261: from any screen, what runs in the background, what waits, what ended last and what comes next.
test('the jobs, from the top bar to the page', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/overview');
  await page.getByRole('button', { name: 'Jobs: 3 running, 41 waiting' }).click();
  const menu = page.getByRole('menu');
  await expect(menu).toContainText('41 more wait in the queue');
  await expect(menu).toContainText('Latest package versions'); // the first that is due, of those that do not run all the time
  await menu.getByRole('menuitem', { name: 'Open all jobs' }).click();
  await expect(page).toHaveURL(/\/jobs$/);
  await expect(page.getByRole('heading', { level: 1, name: 'Jobs' })).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'running' })).toHaveText('3 running, 41 waiting');
  const jobs = page.getByRole('table', { name: 'Last jobs' });
  await expect(jobs.getByRole('row', { name: /Trivy report, Checkout/ })).toContainText('Done');
  await expect(jobs.getByRole('row', { name: /sonatype-oss-index, Billing/ })).toContainText('Tries again');
  await jobs.getByRole('link', { name: 'sonatype-oss-index, Billing' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Billing' })).toBeVisible();
});

test('the schedule says which task failed, and draws it apart from the others', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/jobs');
  await page.getByRole('tab', { name: 'Schedule' }).click();
  await expect(page.getByText('1 of 12 tasks failed the last time')).toBeVisible();
  const failed = page.getByRole('row', { name: /Compliance snapshots/ });
  await expect(failed).toContainText('The database did not answer in time');
  await expect(failed.locator('rect.fill-critical')).toHaveCount(1);
  const good = page.getByRole('row', { name: /Risk scores and deadlines/ });
  await expect(good.locator('rect.fill-critical')).toHaveCount(0);
  expect(await good.locator('rect.fill-resolved').count()).toBeGreaterThan(20); // every 15 minutes, in six hours
});

test('on a phone the schedule is told in words, without the line of time', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto('/jobs');
  await page.getByRole('tab', { name: 'Schedule' }).click();
  const failed = page.getByRole('row', { name: /Compliance snapshots/ });
  await expect(failed).toContainText('The database did not answer in time');
  await expect(failed).toContainText('in 5 h');
  await expect(page.locator('main table svg.w-full, main table rect.fill-critical').first()).toBeHidden();
});

// docs/16 D267: an administrator asks for a failed job again, and for a scheduled task now.
test('a failed job again, and a task now', async ({ page, consoleErrors }) => {
  await page.goto('/jobs');
  const row = page.getByRole('row', { name: /on-call/ });
  await expect(row).toContainText('The credentials are missing or were not accepted');
  await row.getByRole('button', { name: 'Try again: on-call' }).click();
  await expect(row).toContainText('Done');
  await expect(row.getByRole('button')).toHaveCount(0);

  await page.getByRole('tab', { name: 'Schedule' }).click();
  await expect(page).toHaveURL(/tab=schedule/);
  const dates = page.getByRole('row', { name: /Risk scores and deadlines/ });
  await dates.getByRole('button', { name: /Run now/ }).click();
  await expect(dates).toContainText('Starts soon');
  const old = page.getByRole('row', { name: /Removal of old data/ });
  await old.getByRole('button', { name: /Run now/ }).click();
  await expect(old.getByRole('alert')).toContainText('Try again in 140 seconds');
  await expect(page.getByRole('row', { name: /^Tickets/ }).getByRole('button')).toHaveCount(0); // it comes round every minute
  consoleErrors.length = 0; // the refusal above
});
