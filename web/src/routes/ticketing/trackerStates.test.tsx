import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { TrackerState } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const state = (over: Partial<TrackerState> = {}): TrackerState => ({ connector: 'jira', active: true, band: 'critical', health: { state: 'working' }, held: 0, before: 0, ...over });
const paused = state({ health: { state: 'paused', message: '401: the token has ended', next_try_at: '2026-12-31T10:20:00Z' } });

describe('how trackers do (D281)', () => {
  it('says nothing while every tracker works', async () => {
    mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state()] });
    renderApp('/ticketing?tab=queue');
    await screen.findByRole('table', { name: 'Tickets opened' });
    expect(screen.queryByText(/tickets are paused|older ticket/)).toBeNull();
  });

  it('says why tickets are paused on every tab, and lets an administrator try the tracker now', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', trackerStates: [paused] });
    const { container } = renderApp('/ticketing');
    const box = await screen.findByRole('region', { name: 'jira: tickets are paused, the tracker refuses Rampart' });
    expect(within(box).getByText('401: the token has ended')).toBeInTheDocument();
    expect(within(box).getByText(/No ticket is lost.*It is tried next at/)).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.click(within(box).getByRole('button', { name: 'Try it now' }));
    expect(await within(box).findByText('It is tried within a minute.')).toBeInTheDocument();
    expect(within(box).queryByRole('button')).toBeNull();
    const sent = calls.find((c) => c.method === 'POST' && c.url.includes('/api/v1/ticket-trackers/retry'));
    expect(JSON.parse(String(sent?.body))).toEqual({ connector: 'jira' });
  });

  it.each([
    ['unreachable', 'jira: tickets wait, the tracker gives no answer'],
    ['busy', 'jira: tickets wait, the tracker asked for a break'],
  ])('tells %s from refused', async (s, title) => {
    mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state({ health: { state: s } })] });
    renderApp('/ticketing');
    expect(await screen.findByRole('region', { name: title })).toBeInTheDocument();
  });

  it('names a tracker that could not even be set up', async () => {
    mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state({ connector: '', active: false, health: { state: 'paused', message: 'the secret "token" is missing' } })] });
    renderApp('/ticketing');
    expect(await screen.findByRole('region', { name: /^A tracker that cannot be set up: tickets are paused/ })).toHaveTextContent('the secret "token" is missing');
  });

  it.each([['Follow them too', true], ['Leave them as they are', false]])('older tickets wait for a decision: %s', async (button, follow) => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state({ held: 14 })] });
    renderApp('/ticketing?tab=bindings');
    const box = await screen.findByRole('region', { name: '14 older tickets in jira wait for your decision' });
    expect(within(box).getByText(/closes them or opens them again in jira/)).toBeInTheDocument();
    await userEvent.click(within(box).getByRole('button', { name: button }));
    await waitFor(() => expect(screen.queryByRole('region', { name: /older tickets/ })).toBeNull());
    const sent = calls.find((c) => c.method === 'POST' && c.url.includes('/ticket-trackers/held'));
    expect(JSON.parse(String(sent?.body))).toEqual({ connector: 'jira', follow });
  });

  it('says so when the decision is not stored, and keeps the question', async () => {
    mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state({ held: 1 })], trackerDecision: 500 });
    renderApp('/ticketing');
    const box = await screen.findByRole('region', { name: '1 older ticket in jira waits for your decision' });
    await userEvent.click(within(box).getByRole('button', { name: 'Follow them too' }));
    expect(await within(box).findByRole('alert')).toHaveTextContent('The decision was not stored');
    expect(within(box).getByRole('button', { name: 'Follow them too' })).toBeEnabled();
  });

  it('shows a viewer the trouble and no button', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', trackerStates: [{ ...paused, held: 2 }] });
    renderApp('/ticketing');
    const box = await screen.findByRole('region', { name: /tickets are paused/ });
    const held = screen.getByRole('region', { name: /older tickets/ });
    expect(within(box).queryByRole('button')).toBeNull();
    expect(within(held).queryByRole('button')).toBeNull();
    expect(within(held).getByText('An administrator decides.')).toBeInTheDocument();
  });

  it('says how many findings a connection leaves out', async () => {
    mockFetch({ loggedIn: true, role: 'admin', trackerStates: [state({ connector: 'jira-sec', before: 212 })] });
    renderApp('/ticketing?tab=bindings');
    const table = await screen.findByRole('table', { name: 'Connections to trackers' });
    expect(within(table).getByText('212 findings get no ticket: they were open before the connection was made.')).toBeInTheDocument();
  });

  it('says what each ticket is and what is being done to it', async () => {
    const ticket = (ref: string, more: object) => ({ id: ref, connector: 'jira', external_ref: ref, state: 'open', finding_count: 1, created_at: '2026-12-30T10:00:00Z', updated_at: '2026-12-30T10:00:00Z', ...more });
    mockFetch({
      loggedIn: true, role: 'admin', tickets: [
        ticket('S-1', {}), ticket('S-2', { state: 'closed' }), ticket('S-3', { wanted: 'closed', error: 'bad gateway' }),
        ticket('S-4', { wanted: 'closed', given_up: true, error: 'no such transition' }), ticket('S-5', { state: 'closed', wanted: 'open' }),
        ticket('S-6', { state: 'missing' }), ticket('S-7', { held: true }), ticket('S-8', { state: 'somethingNew' }),
      ],
    });
    renderApp('/ticketing?tab=queue');
    const table = await screen.findByRole('table', { name: 'Tickets opened' });
    const row = (ref: string) => within(table).getByRole('row', { name: new RegExp(`^${ref} `) });
    for (const [ref, text] of [
      ['S-1', 'Open'], ['S-2', 'Closed'], ['S-3', 'Open, about to be closed'], ['S-3', 'bad gateway'], ['S-4', 'Open, could not be closed'], ['S-4', 'no such transition'],
      ['S-5', 'Closed, about to be opened again'], ['S-6', 'Not found in the tracker'], ['S-7', 'Waits for a decision'], ['S-8', 'somethingNew'],
    ] as const) expect(within(row(ref)).getByText(text)).toBeInTheDocument();
  });
});
