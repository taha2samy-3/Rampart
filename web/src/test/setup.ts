import '@testing-library/jest-dom/vitest';
import { afterEach, expect } from 'vitest';
import { act, cleanup, configure } from '@testing-library/react';
import * as matchers from 'vitest-axe/matchers';
import '@/lib/i18n';

expect.extend(matchers);

// The suite runs many jsdom workers at once. A findBy that waits 1 s (the default) and a test that is given 5 s failed on a
// busy machine and passed alone, which teaches people to ignore red. Wait for what the screen needs, not for the load.
configure({ asyncUtilTimeout: 4000 });

afterEach(async () => {
  // A test may end as soon as its request is sent (a waitFor on the recorded call). Let the mocked answers that are already
  // on their way land while the page is still mounted and jsdom still exists: otherwise a state update arrives after the
  // environment is torn down and fails the run with "window is not defined", in whichever file happens to end on one.
  for (let i = 0; i < 3; i++) {
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 0)));
  }
  cleanup();
  localStorage.clear();
  document.documentElement.removeAttribute('data-theme');
});

class RO {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= RO as unknown as typeof ResizeObserver;
if (!window.matchMedia) {
  window.matchMedia = (q: string) =>
    ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false }) as MediaQueryList;
}
Element.prototype.scrollIntoView ??= () => {};
Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.releasePointerCapture ??= () => {};
// axe probes canvas for icon ligatures; jsdom has none.
HTMLCanvasElement.prototype.getContext = (() => null) as typeof HTMLCanvasElement.prototype.getContext;
// jsdom has no layout: give elements a size so the row virtualizer renders rows.
Object.defineProperty(HTMLElement.prototype, 'clientHeight', { configurable: true, get: () => 640 });
Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 800 });
window.scrollTo = (() => {}) as typeof window.scrollTo;
// jsdom's Blob cannot give its bytes; every browser's can.
Blob.prototype.arrayBuffer ??= function (this: Blob) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result as ArrayBuffer);
    r.onerror = () => reject(r.error ?? new Error('the file could not be read'));
    r.readAsArrayBuffer(this);
  });
};
