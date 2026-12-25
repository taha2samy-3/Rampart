/** The tabs of the page, as its address names them; the first one is not named. */
export const VULNERABILITY_TABS = ['description', 'severity', 'applications', 'links', 'raw'] as const;
export type VulnerabilityTab = (typeof VULNERABILITY_TABS)[number];
