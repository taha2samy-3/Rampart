import { expect, test } from './fixtures';

test('the plot of CVSS against EPSS is walked with the keyboard, and shows where the focus is', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/vulnerabilities');
  const plot = page.getByRole('group', { name: 'CVSS versus EPSS scatter plot' });
  await expect(plot.getByRole('button')).toHaveCount(5);
  await page.getByRole('button', { name: 'Linear scale' }).focus();
  await page.keyboard.press('Tab');
  const seen: (string | null)[] = [];
  for (let i = 0; i < 5; i++) {
    seen.push(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')?.split(',')[0] ?? null));
    await expect(plot.locator('[data-current]')).toHaveAttribute('data-current', seen[i]!);
    await page.keyboard.press('ArrowRight');
  }
  expect(seen).toEqual(['CVE-2023-44270', 'CVE-2023-50447', 'CVE-2024-21626', 'CVE-2021-45046', 'CVE-2021-44228']);
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/vulnerabilities\/CVE-2021-44228/);
  await expect(page.getByText(/^Compared with 1 other vulnerability/)).toBeVisible();
});

// The readout above the bars grew when a bar was pointed at, and moved the bar away before the click reached it.
test('a bar stays under the pointer', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/vulnerabilities');
  for (const name of [/^Pillow/, /^runc/, /^log4j-core/]) {
    const bar = page.getByRole('button', { name });
    const before = await bar.boundingBox();
    await bar.hover();
    expect(await bar.boundingBox()).toEqual(before);
    await bar.click();
    await expect(bar).toHaveAttribute('aria-pressed', 'true');
  }
});

test('a chosen package is named above the table when the chart is off', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/vulnerabilities');
  await page.getByRole('button', { name: /^Pillow/ }).click();
  await page.getByRole('checkbox', { name: 'CVSS vs EPSS chart' }).uncheck();
  await expect(page.getByText('Package filter: Pillow')).toBeVisible();
  await expect(page.getByRole('table', { name: 'By package' }).getByRole('row')).toHaveCount(3);
  await page.getByRole('button', { name: 'Show all packages' }).click();
  await expect(page.getByRole('table', { name: 'By package' }).getByRole('row')).toHaveCount(7);
});

test('the summary of an application does not cover its row, and Escape closes it', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/applications');
  const rows = page.locator('tbody tr');
  await expect(rows.nth(3)).toBeVisible({ timeout: 15_000 });
  const card = page.getByRole('complementary', { name: 'Application summary' });
  const count = await rows.count();
  for (const i of [0, Math.floor(count / 2), count - 1]) {
    const row = rows.nth(i);
    await row.scrollIntoViewIfNeeded();
    await row.hover({ position: { x: 300, y: 10 } });
    await expect(card).toBeVisible();
    const [r, c] = [await row.boundingBox(), await card.boundingBox()];
    expect(r!.y + r!.height <= c!.y || c!.y + c!.height <= r!.y, `row ${i}: ${JSON.stringify([r, c])}`).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(card).toHaveCount(0);
});
