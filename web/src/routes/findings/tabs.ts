/** The tabs of the page, as its address names them; the first one is not named. */
export const FINDING_TABS = ['summary', 'evidence', 'risk', 'vulnerability', 'compliance', 'timeline', 'raw'] as const;
export type FindingTab = (typeof FINDING_TABS)[number];
