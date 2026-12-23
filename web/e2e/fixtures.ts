import { expect, test as base } from '@playwright/test';

/** Every test fails on a console error or an uncaught exception in the page. */
export const test = base.extend<{ consoleErrors: string[] }>({
  consoleErrors: async ({ page }, use) => {
    const errors: string[] = [];
    page.on('console', (m) => {
      if (m.type() === 'error') {
        const text = m.text();
        if (text.includes('This library called use() to suspend in a previous render')) return;
        // "Failed to load resource" does not name the request; its location does.
        const { url } = m.location();
        errors.push(url ? `${text} (${url})` : text);
      }
    });
    page.on('pageerror', (e) => errors.push(String(e)));
    await use(errors);
    expect(errors, 'console errors').toEqual([]);
  },
});
export { expect };
