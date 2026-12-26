import { expect, test } from './fixtures';

const APP = '/applications/a0000001-0000-4000-8000-000000000001';
const PAGES = [
  '/overview', '/findings', '/applications', '/applications?group=unit', '/inventory', '/vulnerabilities', '/reports', '/workflow', '/workflow?tab=held_closes',
  '/workflow?tab=groups', '/compliance', '/ingestion', '/ingestion?tab=gate', '/parsers', '/parsers?tab=analyzers', '/policies', '/feeds', '/jobs', '/ticketing', '/ticketing?tab=queue',
  '/notifiers', '/identity-providers', '/administration', '/about',
  ...['overview', 'cves', 'sbom', 'graph', 'licenses', 'attest', 'sources', 'settings'].map((tab) => `${APP}?tab=${tab}`),
];

// A wide table scrolls in its own box. When the page itself is wider than the screen, the bell and the account leave it.
test.use({ viewport: { width: 390, height: 800 } });
test('no page is wider than a phone', async ({ page }) => {
  test.setTimeout(120_000);
  const wide: string[] = [];
  for (const path of PAGES) {
    await page.goto(path);
    await expect(page.locator('#main')).not.toBeEmpty();
    await page.waitForLoadState('networkidle', { timeout: 1500 }).catch(() => undefined); // the live stream stays open
    const over = await page.evaluate(() => {
      const main = document.getElementById('main')!;
      return Math.max(document.documentElement.scrollWidth - window.innerWidth, main.scrollWidth - main.clientWidth);
    });
    if (over > 0) wide.push(`${path}: ${over} px`);
  }
  expect(wide).toEqual([]);
});
