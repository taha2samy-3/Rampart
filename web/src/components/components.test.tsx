import { render, screen } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { describe, expect, it } from 'vitest';
import { BandShape } from './BandShape';
import { ScoreBar } from './ScoreBar';
import { Button } from './Button';
import { CommandLine, EmptyState } from './EmptyState';
import { ProblemMessage } from './Problem';
import { BANDS } from '@/lib/band';

describe('BandShape', () => {
  it('draws a different shape for every band', () => {
    const shapes = BANDS.map((band) => {
      const { container, unmount } = render(<BandShape band={band} />);
      const el = container.querySelector('svg')!;
      const sig = [...el.children].map((c) => c.tagName + (c.getAttribute('d') ?? c.getAttribute('r') ?? '') + c.getAttribute('fill')).join();
      unmount();
      return sig;
    });
    expect(new Set(shapes).size).toBe(5);
  });
  it('is decorative by default and named when asked', () => {
    const { container, rerender } = render(<BandShape band="critical" />);
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
    rerender(<BandShape band="critical" label />);
    expect(screen.getByRole('img', { name: 'Critical' })).toBeInTheDocument();
  });
});

describe('ScoreBar', () => {
  const b = { base_severity: 'high' as const, base_points: 400, total_score: 500, band: 'high' as const, factors: [{ name: 'KEV', points: 100, reason: '' }] };
  it('renders a segment per group with its length and a text alternative', () => {
    const { container } = render(<ScoreBar breakdown={b} score={500} />);
    expect(screen.getByRole('img')).toHaveAttribute('aria-label', 'Score 500 of 1000: 400 scanner severity, 100 threat intelligence.');
    const seg = container.querySelectorAll<HTMLElement>('[data-segment]');
    expect([...seg].map((s) => s.dataset.segment)).toEqual(['severity', 'threat']);
    expect(seg[0]!.style.inlineSize).toBe('40.00%');
  });
  it('without a breakdown (an application) still shows the score as one bar, and nothing for zero (D61)', () => {
    const { container, rerender } = render(<ScoreBar breakdown={null} score={650} />);
    const seg = container.querySelectorAll<HTMLElement>('[data-segment]');
    expect(seg).toHaveLength(1);
    expect(seg[0]!.style.inlineSize).toBe('65.00%');
    rerender(<ScoreBar breakdown={null} score={0} />);
    expect(container.querySelectorAll('[data-segment]')).toHaveLength(0);
  });
  it('scales over-cap breakdowns proportionally so later segments stay visible (06-004)', () => {
    const over = {
      base_severity: 'critical' as const,
      base_points: 600,
      total_score: 970,
      band: 'critical' as const,
      factors: [
        { name: 'KEV', points: 400, reason: '' },
        { name: 'INTERNET_FACING', points: 200, reason: '' },
        { name: 'COMPENSATING_CONTROL', points: -100, reason: '' },
      ],
    };
    const { container } = render(<ScoreBar breakdown={over} score={970} />);
    const seg = [...container.querySelectorAll<HTMLElement>('[data-segment]')];
    expect(seg.map((s) => s.dataset.segment)).toEqual(['severity', 'threat', 'context', 'reduction']);
    const totalPct = seg.reduce((sum, s) => sum + parseFloat(s.style.inlineSize), 0);
    expect(totalPct).toBeLessThanOrEqual(100.05);
    expect(parseFloat(seg[2]!.style.inlineSize)).toBeGreaterThan(0);
    expect(parseFloat(seg[3]!.style.inlineSize)).toBeGreaterThan(0);
  });
});

describe('base components pass axe', () => {
  it('buttons, empty state, command line and problem message', async () => {
    const { container } = render(
      <main>
        <Button variant="primary">Continue</Button>
        <EmptyState title="No findings yet" action={<CommandLine command="rampart upload semgrep.sarif --parser sarif --source default" />}>Upload a report.</EmptyState>
        <ProblemMessage problem={{ type: 't', title: 'Failed', status: 500, request_id: 'req_1' }} />
      </main>,
    );
    expect(await axe(container)).toHaveNoViolations();
    expect(screen.getByText('req_1')).toBeInTheDocument();
  });

  it('survives malformed non-array problem.errors without throwing (06-008)', () => {
    const problem = { type: 't', title: 'Bad request', status: 400, detail: 'Check input', errors: { length: 2 } as unknown as Array<{ field: string; message: string }> };
    render(<ProblemMessage problem={problem} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/Bad request.*Check input/);
  });

  it('keeps the reason of the server when the caller says itself what failed', () => {
    const problem = { type: 't', title: 'Nobody with this address is a member here', status: 422 };
    const { rerender } = render(<ProblemMessage problem={problem} title="It was not assigned" />);
    expect(screen.getByRole('alert')).toHaveTextContent(/It was not assigned.*Nobody with this address/);
    rerender(<ProblemMessage problem={{ ...problem, detail: 'The long story' }} title="It was not assigned" />);
    expect(screen.getByRole('alert')).toHaveTextContent('The long story');
    expect(screen.getByRole('alert')).not.toHaveTextContent('Nobody');
    rerender(<ProblemMessage problem={problem} title={problem.title} />);
    expect(screen.getAllByText(problem.title)).toHaveLength(1);
  });
});
