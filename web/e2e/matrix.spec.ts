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

// The summary stood in the corner of the window and closed when the pointer left the row: its links could not be reached.
test('the summary of an application is beside its name, and the pointer can go into it', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/applications');
  const rows = page.locator('tbody tr');
  await expect(rows.nth(3)).toBeVisible({ timeout: 15_000 });
  const box = page.locator('[data-radix-popper-content-wrapper]');
  const count = await rows.count();
  for (const i of [0, Math.floor(count / 2), count - 1]) {
    const name = rows.nth(i).getByRole('link');
    await name.scrollIntoViewIfNeeded();
    await name.hover();
    await expect(box.getByRole('heading', { name: await name.innerText(), exact: true })).toBeVisible();
    const [n, b] = [(await name.boundingBox())!, (await box.boundingBox())!];
    expect(b.x - (n.x + n.width), 'it is beside the name').toBeLessThan(12);
    expect(b.x).toBeGreaterThanOrEqual(n.x + n.width);
    const link = box.getByRole('link', { name: 'View open findings' });
    const l = (await link.boundingBox())!;
    await page.mouse.move(l.x + l.width / 2, l.y + l.height / 2, { steps: 25 }); // over other rows, like a hand does
    await page.waitForTimeout(500);
    await expect(link).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(box).toHaveCount(0);
    await page.mouse.move(5, 400);
  }
  await rows.nth(0).getByRole('link').hover();
  await box.getByRole('link', { name: 'View open findings' }).click();
  await expect(page).toHaveURL(/\/findings\?q=app/);
});

test('pointing at the rest of a row opens nothing', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/applications');
  await page.locator('tbody tr').nth(1).locator('td').nth(2).hover();
  await page.waitForTimeout(700);
  await expect(page.locator('[data-radix-popper-content-wrapper]')).toHaveCount(0);
});
