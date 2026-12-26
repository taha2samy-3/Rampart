import type { SVGProps } from 'react';

type P = SVGProps<SVGSVGElement>;
const base = (p: P): P => ({
  width: 20,
  height: 20,
  viewBox: '0 0 16 16',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.5,
  strokeLinecap: 'square',
  strokeLinejoin: 'miter',
  'aria-hidden': true,
  focusable: false,
  ...p,
});

export const IconSearch = (p: P) => (
  <svg {...base(p)}><circle cx="7" cy="7" r="4.25" /><path d="M10.5 10.5 14 14" /></svg>
);
export const IconChevronDown = (p: P) => (
  <svg {...base(p)}><path d="m4 6 4 4 4-4" /></svg>
);
export const IconBell = (p: P) => (
  <svg {...base(p)}><path d="M4 11V7a4 4 0 0 1 8 0v4l1 1.5H3Z" /><path d="M6.5 14a1.6 1.6 0 0 0 3 0" /></svg>
);
export const IconCheck = (p: P) => (
  <svg {...base(p)}><path d="m3 8.5 3.2 3L13 4.5" /></svg>
);
export const IconX = (p: P) => (
  <svg {...base(p)}><path d="m4 4 8 8M12 4l-8 8" /></svg>
);
export const IconRefresh = (p: P) => (
  <svg {...base(p)}><path d="M2.5 8a5.5 5.5 0 0 1 9.3-3.9L13.5 6M13.5 2v4h-4M13.5 8a5.5 5.5 0 0 1-9.3 3.9L2.5 10M2.5 14v-4h4" /></svg>
);
export const IconCopy = (p: P) => (
  <svg {...base(p)}><rect x="5.5" y="5.5" width="8" height="8" /><path d="M10.5 5.5v-3h-8v8h3" /></svg>
);
export const IconSidebar = (p: P) => (
  <svg {...base(p)}><rect x="2" y="3" width="12" height="10" /><path d="M6 3v10" /></svg>
);
export const IconSun = (p: P) => (
  <svg {...base(p)}><circle cx="8" cy="8" r="2.75" /><path d="M8 1.5v1.75M8 12.75v1.75M1.5 8h1.75M12.75 8h1.75M3.4 3.4l1.2 1.2M11.4 11.4l1.2 1.2M12.6 3.4l-1.2 1.2M4.6 11.4l-1.2 1.2" /></svg>
);
export const IconMoon = (p: P) => (
  <svg {...base(p)}><path d="M13.5 9.5A5.75 5.75 0 0 1 6.5 2.5a5.75 5.75 0 1 0 7 7Z" /></svg>
);
export const IconMonitor = (p: P) => (
  <svg {...base(p)}><rect x="2" y="3" width="12" height="8" /><path d="M6 14h4M8 11v3" /></svg>
);
export const IconFilter = (p: P) => (
  <svg {...base(p)}><path d="M2 3.5h12M4.5 8h7M7 12.5h2" /></svg>
);
export const IconWarning = (p: P) => (
  <svg {...base(p)}><path d="M8 2 14.5 13.5h-13Z" /><path d="M8 6.5v3M8 11.5v.01" /></svg>
);

// Navigation: one simple glyph per section.
export const IconOverview = (p: P) => (
  <svg {...base(p)}><path d="M2 12.5h12M4 12.5V8M8 12.5V4M12 12.5V6.5" /></svg>
);
export const IconFindings = (p: P) => (
  <svg {...base(p)}><path d="M2.5 4h11M2.5 8h11M2.5 12h7" /></svg>
);
export const IconApplications = (p: P) => (
  <svg {...base(p)}><rect x="2" y="2.5" width="5" height="5" /><rect x="9" y="2.5" width="5" height="5" /><rect x="2" y="9.5" width="5" height="4" /><rect x="9" y="9.5" width="5" height="4" /></svg>
);
export const IconInventory = (p: P) => (
  <svg {...base(p)}><path d="M2 5.5 8 2.5l6 3-6 3Z" /><path d="m2 8.5 6 3 6-3M2 11.5l6 3 6-3" /></svg>
);
export const IconVulnerabilities = (p: P) => (
  <svg {...base(p)}><path d="M8 2.5 13.5 5v4.5c0 2.2-2.4 3.7-5.5 4.5-3.1-.8-5.5-2.3-5.5-4.5V5Z" /><path d="M8 6v3M8 11v.01" /></svg>
);
export const IconWorkflow = (p: P) => (
  <svg {...base(p)}><circle cx="4" cy="4" r="1.75" /><circle cx="12" cy="12" r="1.75" /><path d="M4 5.75V8h8v2.25" /></svg>
);
export const IconCompliance = (p: P) => (
  <svg {...base(p)}><rect x="3" y="2" width="10" height="12" /><path d="m5.5 6 1 1 2-2M5.5 10.5h5" /></svg>
);
/** A page with a chart on it. */
export const IconReports = (p: P) => (
  <svg {...base(p)}><path d="M3.5 2h6L12.5 5v9h-9Z" /><path d="M6 11.5v-2M8 11.5v-4M10 11.5V9" /></svg>
);
export const IconIngestion = (p: P) => (
  <svg {...base(p)}><path d="M8 2.5v8M4.5 7 8 10.5 11.5 7M2.5 13.5h11" /></svg>
);
export const IconPolicies = (p: P) => (
  <svg {...base(p)}><path d="M2.5 5h6M11.5 5h2M2.5 11h2M7.5 11h6" /><circle cx="10" cy="5" r="1.5" /><circle cx="6" cy="11" r="1.5" /></svg>
);
export const IconParsers = (p: P) => (
  <svg {...base(p)}><path d="M5.5 2.5c-1.5 0-1.5 1-1.5 2.5v1c0 1-.5 2-1.5 2 1 0 1.5 1 1.5 2v1c0 1.5 0 2.5 1.5 2.5M10.5 2.5c1.5 0 1.5 1 1.5 2.5v1c0 1 .5 2 1.5 2-1 0-1.5 1-1.5 2v1c0 1.5 0 2.5-1.5 2.5" /></svg>
);
export const IconFeeds = (p: P) => (
  <svg {...base(p)}><path d="M3 4.5C3 3.4 5.2 2.5 8 2.5s5 .9 5 2-2.2 2-5 2-5-.9-5-2ZM3 4.5v7c0 1.1 2.2 2 5 2s5-.9 5-2v-7M3 8c0 1.1 2.2 2 5 2s5-.9 5-2" /></svg>
);
/** Jobs: the one that runs, and the ones behind it. */
export const IconJobs = (p: P) => (
  <svg {...base(p)}><rect x="1.75" y="4" width="3" height="8" fill="currentColor" /><rect x="6.75" y="4" width="3" height="8" /><rect x="11.75" y="4" width="3" height="8" /></svg>
);
/** Notifiers: a message sent out. Not the bell, which is the person's own inbox in the top bar. */
export const IconNotifiers = (p: P) => (
  <svg {...base(p)}><path d="M13.5 2.5 2.5 7l4.25 2.25L9 13.5Z" /><path d="m6.75 9.25 6.75-6.75" /></svg>
);
export const IconTicketing = (p: P) => (
  <svg {...base(p)}><path d="M2.5 4.5h11v2.25a1.25 1.25 0 0 0 0 2.5V11.5h-11V9.25a1.25 1.25 0 0 0 0-2.5Z" /><path d="M6.5 4.5v7M9.5 6.75h2M9.5 9.25h2" /></svg>
);
export const IconAdmin = (p: P) => (
  <svg {...base(p)}><circle cx="8" cy="8" r="2.25" /><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4" /></svg>
);

// The parts of a screen: one glyph for each tab.
export const IconPackage = (p: P) => (
  <svg {...base(p)}><path d="M8 1.75 13.5 5v6L8 14.25 2.5 11V5Z" /><path d="M2.5 5 8 8.25 13.5 5M8 8.25v6" /></svg>
);
/** One thing that depends on two others. */
export const IconGraph = (p: P) => (
  <svg {...base(p)}><circle cx="8" cy="3.5" r="1.75" /><circle cx="3.75" cy="12.5" r="1.75" /><circle cx="12.25" cy="12.5" r="1.75" /><path d="M7.25 5.1 4.5 10.9M8.75 5.1l2.75 5.8" /></svg>
);
export const IconScales = (p: P) => (
  <svg {...base(p)}><path d="M8 2v12M5 14h6M3 4h10" /><path d="M3.5 4 1.75 9a1.9 1.9 0 0 0 3.5 0ZM12.5 4l-1.75 5a1.9 1.9 0 0 0 3.5 0Z" /></svg>
);
export const IconShieldCheck = (p: P) => (
  <svg {...base(p)}><path d="M8 2 13.5 4.5V9c0 2.3-2.4 4-5.5 5-3.1-1-5.5-2.7-5.5-5V4.5Z" /><path d="m5.75 8 1.6 1.6 3-3.1" /></svg>
);
export const IconPeople = (p: P) => (
  <svg {...base(p)}><circle cx="6" cy="5" r="2.25" /><path d="M1.75 13.5v-.75C1.75 10.7 3.6 9.5 6 9.5s4.25 1.2 4.25 3.25v.75" /><path d="M10.75 3a2.25 2.25 0 0 1 0 4M12.5 9.9c1.1.5 1.75 1.5 1.75 2.85v.75" /></svg>
);
/** A clock: what happened, in order. */
export const IconHistory = (p: P) => (
  <svg {...base(p)}><circle cx="8" cy="8" r="5.75" /><path d="M8 4.75V8l2.25 1.5" /></svg>
);
export const IconPlus = (p: P) => (
  <svg {...base(p)}><path d="M8 3v10M3 8h10" /></svg>
);
export const IconServer = (p: P) => (
  <svg {...base(p)}><rect x="2" y="2.5" width="12" height="4.5" /><rect x="2" y="9" width="12" height="4.5" /><path d="M4.75 4.75v.01M4.75 11.25v.01" /></svg>
);
/** A cluster: the wheel of a ship, in its simplest form. */
export const IconCluster = (p: P) => (
  <svg {...base(p)}><path d="M8 1.75 13.5 5v6L8 14.25 2.5 11V5Z" /><circle cx="8" cy="8" r="1.75" /><path d="M8 1.75v4.5M13.5 11 9.5 8.9M2.5 11l4-2.1" /></svg>
);
export const IconFile = (p: P) => (
  <svg {...base(p)}><path d="M3.5 2h6L12.5 5v9h-9Z" /><path d="M9.25 2v3.25h3.25M6 8.25h4M6 11h4" /></svg>
);
export const IconTerminal = (p: P) => (
  <svg {...base(p)}><rect x="1.75" y="2.75" width="12.5" height="10.5" /><path d="m4.5 6 2 2-2 2M8.5 10.25h3" /></svg>
);
export const IconLink = (p: P) => (
  <svg {...base(p)}><path d="M6.75 9.25a2.6 2.6 0 0 0 3.7 0l2.3-2.3a2.6 2.6 0 0 0-3.7-3.7l-.8.8M9.25 6.75a2.6 2.6 0 0 0-3.7 0l-2.3 2.3a2.6 2.6 0 0 0 3.7 3.7l.8-.8" /></svg>
);
/** Something held back until a person decides. */
export const IconPause = (p: P) => (
  <svg {...base(p)}><circle cx="8" cy="8" r="5.75" /><path d="M6.5 6v4M9.5 6v4" /></svg>
);
export const IconFlag = (p: P) => (
  <svg {...base(p)}><path d="M3.5 14V2.5M3.5 3h9L10.25 6l2.25 3h-9" /></svg>
);
/** The CI gate: two posts and the bars between them. */
export const IconGate = (p: P) => (
  <svg {...base(p)}><path d="M2.75 14V2.5M13.25 14V2.5M2.75 5h10.5M2.75 9.5h10.5M8 5v4.5" /></svg>
);
