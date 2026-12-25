import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { describe, expect, it } from 'vitest';
import '@/lib/i18n';
import type { CategoryCoverage } from '@/api/types';
import { ScanCoverage, sideOf, STALE_DAYS } from './ScanCoverage';

const NOW = Date.parse('2026-12-25T12:00:00Z');
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();
const kind = (category: string, over: Partial<CategoryCoverage> = {}): CategoryCoverage => ({ category, scanners: [], open: {}, ...over });

const ROWS: CategoryCoverage[] = [
  kind('sast', { scanners: ['semgrep', 'eslint'], last_scan: ago(0), open: { high: 9, medium: 5 } }),
  kind('sca', { scanners: ['trivy', 'cluster:trivy'], last_scan: ago(2) }),
  kind('secret', { scanners: ['gitleaks'], last_scan: ago(45) }),
  kind('iac', { scanners: ['trivy'], last_scan: ago(2), unconfirmed: true }),
  kind('container'),
  kind('dast'),
  kind('cspm'),
];
const show = (rows = ROWS) => {
  const { container } = render(<ScanCoverage rows={rows} now={NOW} />);
  const table = screen.getByRole('table', { name: 'Scan coverage' });
  return {
    container,
    drawing: screen.getByRole('img', { name: /kinds of testing are done/ }),
    side: (c: string) => container.querySelector<SVGGElement>(`[data-side="${c}"]`)!,
    row: (name: string) => within(table).getByText(name).closest('tr')!,
  };
};

describe('what is known about one kind of testing', () => {
  it.each<[string, Partial<CategoryCoverage>, string]>([
    ['nothing ran', {}, 'none'],
    ['it ran and left something open', { last_scan: ago(1), open: { low: 1 } }, 'open'],
    ['it ran and left nothing open', { last_scan: ago(1) }, 'clean'],
    ['zeros are nothing', { last_scan: ago(1), open: { critical: 0, low: 0 } }, 'clean'],
    ['a tool ran that may not have looked', { last_scan: ago(1), unconfirmed: true }, 'unsure'],
    ['something is open, so it was looked for', { open: { high: 2 } }, 'open'],
    ['nothing ran, so there is nothing to be unsure about', { unconfirmed: true }, 'none'],
  ])('%s', (_, over, state) => expect(sideOf(kind('sast', over), NOW).state).toBe(state));

  it(`a scan is stale after ${STALE_DAYS} days, and one that never ran is not`, () => {
    expect(sideOf(kind('sast', { last_scan: ago(STALE_DAYS) }), NOW).stale).toBe(false);
    expect(sideOf(kind('sast', { last_scan: ago(STALE_DAYS + 0.01) }), NOW).stale).toBe(true);
    expect(sideOf(kind('sast'), NOW).stale).toBe(false);
  });
});

describe('scan coverage', () => {
  it('says in one sentence what is tested, what is not certain, what is missing and what is old', () => {
    const { drawing } = show();
    const says = '3 of 7 kinds of testing are done. Not certain: Infrastructure as code. Not tested: Container images, Running application (DAST), Cloud and cluster. Older than 30 days: Secrets.';
    expect(screen.getByText(says)).toBeInTheDocument();
    expect(drawing).toHaveAccessibleName(says);
    expect(within(drawing).getByText(/^3/)).toHaveTextContent('3 / 7');
  });

  it('draws one side for each kind, in the order given, each with its state in words', () => {
    const { container, side } = show();
    expect([...container.querySelectorAll('[data-side]')].map((g) => [g.getAttribute('data-side'), g.getAttribute('data-state')])).toEqual([
      ['sast', 'open'], ['sca', 'clean'], ['secret', 'clean'], ['iac', 'unsure'], ['container', 'none'], ['dast', 'none'], ['cspm', 'none'],
    ]);
    expect(side('sast')).toHaveTextContent('14Code14 open');
    expect(side('sca')).toHaveTextContent('Dependencies0 open, clean');
    expect(side('iac')).toHaveTextContent('?Infra as code0, not certain');
    expect(side('dast')).toHaveTextContent('Running appnot tested');
  });

  it('colours a side by its worst finding, and never a kind that nothing tested', () => {
    const { side } = show();
    const path = (c: string) => side(c).querySelector('path')!;
    expect(path('sast')).toHaveAttribute('fill', 'var(--band-high)');
    expect(path('sca')).toHaveAttribute('fill', 'var(--resolved)');
    expect(path('iac')).toHaveAttribute('fill-opacity', '0.14');
    expect(path('dast')).toHaveAttribute('fill', 'none');
    expect(path('dast')).toHaveAttribute('stroke-dasharray');
    expect(path('iac')).not.toHaveAttribute('stroke-dasharray');
    // only the old scan is hatched
    expect(side('secret').querySelector('[data-stale]')).not.toBeNull();
    expect(side('sca').querySelector('[data-stale]')).toBeNull();
  });

  it('the table names the tools, the day and what is open', () => {
    const { row } = show();
    expect(row('Code (SAST)')).toHaveTextContent(/^Code \(SAST\)SemgrepESLinttoday.*9 high, 5 medium$/);
    // the tool and its parser are one tool
    expect(within(row('Dependencies (SCA)')).getAllByText('Trivy')).toHaveLength(1);
    expect(row('Dependencies (SCA)')).toHaveTextContent('None. Clean');
    expect(row('Secrets')).toHaveTextContent('6w, stale');
    expect(row('Infrastructure as code')).toHaveTextContent('None, but not certain');
    expect(row('Cloud and cluster')).toHaveTextContent('Not tested–No report yet');
  });

  it('explains "not certain" only when something is', () => {
    const { container } = show();
    expect(container).toHaveTextContent('the tool can check this kind, but its report does not say that it did');
    const sure = render(<ScanCoverage rows={ROWS.slice(0, 2)} now={NOW} />);
    expect(sure.container).toHaveTextContent('All 2 kinds of testing are done.');
    expect(sure.container).not.toHaveTextContent('its report does not say');
  });

  it('pointing at a side marks its row and says more in the middle, and the other way round', async () => {
    const { drawing, side, row } = show();
    await userEvent.hover(side('sast').querySelector('path')!);
    expect(within(drawing).getByText('Semgrep and 1 more')).toBeInTheDocument();
    expect(row('Code (SAST)')).toHaveClass('bg-chrome');
    expect(row('Secrets')).not.toHaveClass('bg-chrome');
    await userEvent.unhover(side('sast').querySelector('path')!);
    expect(within(drawing).queryByText('Semgrep and 1 more')).toBeNull();

    await userEvent.hover(row('Cloud and cluster'));
    expect(within(drawing).getByText('Not tested')).toBeInTheDocument();
    expect(side('cspm')).toHaveAttribute('opacity', '1');
    expect(side('sast')).toHaveAttribute('opacity', '0.45');
  });

  it('findings of a kind with no completed scan are counted, and it says that no scan completed', () => {
    const { row, side } = show([...ROWS.slice(0, 6), kind('cspm', { open: { critical: 2 } })]);
    expect(side('cspm')).toHaveAttribute('data-state', 'open');
    expect(row('Cloud and cluster')).toHaveTextContent(/No completed scan–.*2 critical$/);
  });

  it('a kind that is not known gets a side with its own name, and a large number fits', () => {
    const { side, container } = show([...ROWS, kind('license', { scanners: ['acme'], last_scan: ago(1), open: { low: 12345 } }), kind('fuzzing', { scanners: ['acme'], last_scan: ago(1) })]);
    expect(container.querySelectorAll('[data-side]')).toHaveLength(9);
    expect(side('license')).toHaveTextContent('9999+Licences12345 open');
    expect(side('fuzzing')).toHaveTextContent('fuzzing0 open, clean');
  });

  it('has no accessibility problems', async () => {
    expect(await axe(show().container)).toHaveNoViolations();
  });
});
