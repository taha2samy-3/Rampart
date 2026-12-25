import type { ComponentType, SVGProps } from 'react';
import {
  IconAdmin, IconApplications, IconCompliance, IconFeeds, IconFindings, IconIngestion, IconInventory, IconJobs,
  IconNotifiers, IconOverview, IconParsers, IconPolicies, IconReports, IconTicketing, IconVulnerabilities, IconWorkflow,
} from '@/components/icons';

export interface NavItem {
  id: string;
  path: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  /** Phase that ships the section (docs/13 section 9) and what lands there. */
  phase: number;
  what: string;
}

/** Three unlabeled groups: what you look at, what you act on, what you configure. */
export const NAV_GROUPS: NavItem[][] = [
  [
    { id: 'overview', path: '/overview', icon: IconOverview, phase: 2, what: 'It opens with what changed since yesterday and the overdue queue.' },
    { id: 'findings', path: '/findings', icon: IconFindings, phase: 1, what: '' },
    { id: 'applications', path: '/applications', icon: IconApplications, phase: 2, what: 'Application pages with findings, assets and coverage.' },
    { id: 'inventory', path: '/inventory', icon: IconInventory, phase: 3, what: 'Assets and components; the asset graph follows in Phase 4.' },
    { id: 'vulnerabilities', path: '/vulnerabilities', icon: IconVulnerabilities, phase: 3, what: 'Vulnerabilities by CVE with tenant-wide impact.' },
    { id: 'reports', path: '/reports', icon: IconReports, phase: 5, what: 'A security report as a PDF: now, or on a schedule by mail.' },
  ],
  [
    { id: 'workflow', path: '/workflow', icon: IconWorkflow, phase: 2, what: 'Triage, risk acceptance and your assigned work; tickets follow in Phase 3.' },
    { id: 'compliance', path: '/compliance', icon: IconCompliance, phase: 2, what: 'Framework views with per-control status.' },
    { id: 'ingestion', path: '/ingestion', icon: IconIngestion, phase: 1, what: 'Ingest runs and what each one changed.' },
    { id: 'parsers', path: '/parsers', icon: IconParsers, phase: 1, what: 'The parsers that read reports and SBOMs, and the analyzers that look for vulnerabilities.' },
    { id: 'jobs', path: '/jobs', icon: IconJobs, phase: 5, what: 'What works in the background: the queue and the schedule.' },
  ],
  [
    { id: 'policies', path: '/policies', icon: IconPolicies, phase: 2, what: 'Risk and SLA policies; automation rules and exceptions follow in Phase 5.' },
    { id: 'feeds', path: '/feeds', icon: IconFeeds, phase: 3, what: 'Where vulnerability data comes from, and when each source last synced.' },
    { id: 'ticketing', path: '/ticketing', icon: IconTicketing, phase: 3, what: 'External tracker containers, bindings, and ticket delivery.' },
    { id: 'notifiers', path: '/notifiers', icon: IconNotifiers, phase: 3, what: 'Where Rampart sends messages: Slack, Teams, email, webhooks and notifier packages.' },
    { id: 'administration', path: '/administration', icon: IconAdmin, phase: 2, what: 'Users, teams, access bindings and the audit log; identity providers follow in Phase 4.' },
  ],
];
export const NAV_ITEMS = NAV_GROUPS.flat();
