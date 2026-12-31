import { expect, test } from './fixtures';

const box = '[data-radix-popper-content-wrapper]';

test('a CVSS vector says what its codes mean, beside the codes', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/vulnerabilities/GHSA-7jwh-3vrq-q3m8');
  // What is not defined is left out: NVD writes 21 of these after a vector of version 4.
  const vector = page.getByRole('button', { name: 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', exact: true });
  const before = await vector.boundingBox();
  await vector.hover();
  await expect(page.locator(box).getByText('8.5, high', { exact: true })).toBeVisible();
  await expect(page.locator(box).getByText('Attack requirements (AT)')).toBeVisible();
  expect(await vector.boundingBox()).toEqual(before); // nothing on the page moves
  // The pointer can go into the box, to read and to select.
  await page.locator(box).getByText('Attack requirements (AT)').hover();
  await page.waitForTimeout(400);
  await expect(page.locator(box)).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator(box)).toHaveCount(0);
});

test('the score in the table of packages has the same box, also with the keyboard', async ({ page, consoleErrors }) => {
  void consoleErrors;
  await page.goto('/vulnerabilities');
  await page.getByRole('tab', { name: /by package/i }).click();
  await page.getByRole('button', { name: 'CVSS 8.6, what it is made of' }).focus();
  await expect(page.locator(box).getByText('CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H')).toBeVisible();
  await expect(page.locator(box).getByText('Exploitability score', { exact: true })).toBeVisible();
});

test.describe('on a phone', () => {
  test.use({ viewport: { width: 390, height: 740 }, hasTouch: true });
  test('a tap opens the box, it fits the screen, and a tap beside it closes it', async ({ page, consoleErrors }) => {
    void consoleErrors;
    await page.goto('/vulnerabilities/CVE-2026-2359');
    await page.getByRole('button', { name: /^CVSS:3.1\/AV:N/ }).tap();
    await expect(page.locator(box).getByText('Exploitability score', { exact: true })).toBeVisible();
    const b = (await page.locator(box).boundingBox())!;
    expect(b.x).toBeGreaterThanOrEqual(0);
    expect(b.x + b.width).toBeLessThanOrEqual(390);
    expect(b.y).toBeGreaterThanOrEqual(0);
    expect(b.y + b.height).toBeLessThanOrEqual(740);
    await page.getByRole('heading', { level: 1 }).tap();
    await expect(page.locator(box)).toHaveCount(0);
  });
});
