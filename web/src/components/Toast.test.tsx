import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ToastProvider, useToast } from './Toast';

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

function Page() {
  const toast = useToast();
  return (
    <>
      <button onClick={() => toast.info('Saved')}>save</button>
      <button onClick={() => toast.problem({ type: 'about:blank', title: 'It failed', status: 500 })}>fail</button>
    </>
  );
}
const open = () => render(<ToastProvider><Page /></ToastProvider>);
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

it('a confirmation goes away by itself and a problem stays', () => {
  open();
  press('save');
  press('fail');
  expect(screen.getByRole('status')).toHaveTextContent('Saved');
  act(() => void vi.advanceTimersByTime(4000));
  expect(screen.queryByText('Saved')).not.toBeInTheDocument();
  expect(screen.getByText('It failed')).toBeInTheDocument();
  expect(vi.getTimerCount()).toBe(0);
});

it('leaves no timer behind when the page closes', () => {
  const { unmount } = open();
  press('save');
  expect(vi.getTimerCount()).toBeGreaterThan(0);
  unmount();
  expect(vi.getTimerCount()).toBe(0);
});
