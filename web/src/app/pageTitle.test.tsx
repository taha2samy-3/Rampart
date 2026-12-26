import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp } from '@/test/helpers';
import { NAV_ITEMS } from './nav';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

// D250: a screen is headed by the icon the sidebar has for it, larger, so one leads to the other.
describe('the heading of a screen', () => {
  it.each(NAV_ITEMS.map((i) => [i.id, i.path]))('%s has one heading, with the icon of the sidebar', async (_id, path) => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp(path);
    const heading = await screen.findByRole('heading', { level: 1 });
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    const big = heading.querySelector('svg');
    const small = document.querySelector(`nav a[href="${path}"] svg`);
    expect(big).toHaveAttribute('width', '32');
    expect(big).toHaveAttribute('aria-hidden', 'true');
    expect(small).not.toBeNull();
    expect(big!.innerHTML).toBe(small!.innerHTML);
  });
});

// Every inner tab has its own icon beside its name: no two in one row look the same.
describe('the tabs inside a screen', () => {
  it.each([
    ['/ingestion', ['Runs', 'From storage', 'From the cluster', 'CI gate']],
    ['/parsers', ['Parsers', 'SBOM parsers', 'Analyzers']],
    ['/feeds', ['Feeds', 'Package registries']],
    ['/inventory', ['Assets', 'Packages']],
  ])('%s', async (path, names) => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp(path);
    await screen.findByRole('tab', { name: names[0] });
    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((x) => x.textContent)).toEqual(names);
    const drawings = tabs.map((x) => x.querySelector('svg')!);
    for (const d of drawings) expect(d).toHaveAttribute('aria-hidden', 'true');
    expect(new Set(drawings.map((d) => d.innerHTML)).size).toBe(names.length);
  });
});
