import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@/lib/i18n';
import { TooltipProvider } from './Tooltip';
import { CvssMetrics, CvssScore, CvssVector } from './CvssVector';

const V3 = 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H';
const V4 = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
const show = (ui: React.ReactElement) => render(<TooltipProvider>{ui}</TooltipProvider>);
/** The lines of the box: name (code) and value. */
const lines = () => screen.getAllByRole('term').map((dt) => `${dt.textContent} ${dt.nextElementSibling?.textContent}`);

describe('what a CVSS vector says', () => {
  it('opens beside the codes when they are pointed at', async () => {
    show(<CvssVector vector={V3} score={7.8} />);
    expect(screen.queryByText('Attack vector')).toBeNull();
    await userEvent.hover(screen.getByRole('button', { name: V3 }));
    expect(await screen.findByText('7.8, high')).toBeInTheDocument();
    expect(lines()).toEqual([
      'Impact score 5.9', 'Exploitability score 1.8',
      'Attack vector (AV) Local', 'Attack complexity (AC) Low', 'Privileges required (PR) Low', 'User interaction (UI) None', 'Scope (S) Unchanged',
      'Confidentiality (C) High', 'Integrity (I) High', 'Availability (A) High',
    ]);
  });
  it('opens with the keyboard, is read as one text, and closes with Escape', async () => {
    show(<CvssVector vector={V4} score={8.5} />);
    await userEvent.tab();
    const button = screen.getByRole('button', { name: V4 });
    expect(button).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('8.5, high. Attack vector: Local. Attack complexity: Low. Attack requirements: None.');
    expect(button).toHaveAccessibleDescription(/Confidentiality of other systems: None/);
    expect(screen.queryByText('Impact score')).toBeNull(); // version 4 has no such parts
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('tooltip')).toBeNull();
  });
  it('opens with a tap and stays open', async () => {
    show(<CvssVector vector={V3} />);
    const button = screen.getByRole('button', { name: V3 });
    fireEvent.pointerDown(button, { pointerType: 'touch' });
    fireEvent.pointerUp(button, { pointerType: 'touch' });
    fireEvent.click(button);
    expect(await screen.findByRole('tooltip')).toBeInTheDocument();
    expect(screen.queryByText(/, high$/)).toBeNull(); // no score was given, so none is said
  });
  it('a press does not close it for those who opened it by pointing', async () => {
    show(<CvssVector vector={V3} score={7.8} />);
    const button = screen.getByRole('button', { name: V3 });
    await userEvent.hover(button);
    await screen.findByRole('tooltip');
    await userEvent.click(button);
    expect(screen.getByRole('tooltip')).toBeInTheDocument();
  });
  it('shows a vector that it cannot read as it is, with no box', () => {
    show(<CvssVector vector="AV:N/AC:L/Au:N/C:P/I:P/A:P" score={7.5} />);
    expect(screen.getByText('AV:N/AC:L/Au:N/C:P/I:P/A:P')).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
  });
  it('leaves out the metrics that are not defined', () => {
    show(<CvssVector vector={`${V4}/E:X/CR:X/S:X`} />);
    expect(screen.getByRole('button')).toHaveTextContent(new RegExp(`^${V4}$`));
  });
  it('names the codes that have no words here', () => {
    show(<CvssMetrics vector={`${V3}/E:P/MAV:N`} />);
    expect(lines()).toContain('Exploit code maturity (E) Proof of concept');
    expect(screen.getByText('Also in the vector: MAV:N')).toBeInTheDocument();
  });
});

describe('a CVSS score in a table', () => {
  it('has the same box, with the vector in it', async () => {
    show(<CvssScore score={7.8} vector={V3} />);
    await userEvent.hover(screen.getByRole('button', { name: 'CVSS 7.8, what it is made of' }));
    expect(await screen.findByText(V3)).toBeInTheDocument();
    expect(within(screen.getByRole('button')).getByText('7.8')).toBeInTheDocument();
  });
  it('is a plain number without a vector', () => {
    show(<CvssScore score={10} />);
    expect(screen.getByText('10.0')).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
  });
});
