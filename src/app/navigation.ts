/** Every page name used by the navigation config. A typo below fails to compile. */
export type Page =
  // Shared
  | 'Overview' | 'Project workspace' | 'Access status' | 'Task Center' | 'Notifications'
  | 'Reports & Analytics' | 'Activity' | 'Verification' | 'Reputation & Certificates'
  // Personal
  | 'My profile' | 'Private documents' | 'Work experience' | 'Available Opportunities'
  | 'My Applications' | 'My Assigned Surveys' | 'My Schedule' | 'My Availability'
  | 'My Attendance' | 'My Timesheets' | 'My Field Map' | 'My Cases' | 'My Follow-ups'
  | 'E-Wallets & withdrawals'
  // Organizations, people and delivery
  | 'Partner NGO application' | 'Partner NGOs' | 'NGO applications' | 'Organization Settings'
  | 'Volunteers' | 'Invitations' | 'Survey projects' | 'Survey review' | 'Survey templates'
  | 'Workforce marketplace' | 'Recruitment' | 'Project team' | 'Project governance'
  // Finance
  | 'Workforce payables' | 'Project funding' | 'Withdrawal operations'
  // Impact operations
  | 'Canonical registry' | 'Beneficiary cases' | 'Assistance ledger' | 'Data sharing'
  // Administration and system
  | 'Memberships' | 'Accounts' | 'Geography' | 'E-Wallet sandbox';

type PageLabels = Partial<Record<Page, string>>;

export type NavigationGroup<P extends string = string> = { label: string; pages: readonly P[] };

export const workspaceLabels = {
  personal: 'Field Worker',
  organization: 'Organization',
  staff: 'FieldLance Staff',
  project: 'Project',
} as const;

/** Renames that apply to every caller of workspacePageLabel. */
const globalRenames = {
  'Partner NGO application': 'Organization application',
  'Partner NGOs': 'Organizations',
  Volunteers: 'Field Workers',
} satisfies PageLabels;

/** Labels that organization and staff workspaces have in common. */
const managementLabels = {
  Volunteers: globalRenames.Volunteers,
  'Survey projects': 'Projects',
  'Project governance': 'Governance',
  'Project funding': 'Project finance',
  'Beneficiary cases': 'Cases',
  'Assistance ledger': 'Assistance',
} satisfies PageLabels;

export const personalNavigationLabels: Readonly<Record<string, string>> = {
  Overview: 'Home',
  'My profile': 'My profile',
  'Task Center': 'Tasks',
  'Work experience': 'Verified work history',
  Invitations: 'Direct invitations',
  'Workforce payables': 'Earnings',
  'E-Wallets & withdrawals': 'Wallet & withdrawals',
  Notifications: 'Updates',
  Activity: 'Account activity',
  'My Assigned Surveys': 'Offers & assignments',
  'My Attendance': 'Attendance',
  'My Timesheets': 'Timesheets',
  'My Schedule': 'My schedule',
  'My Availability': 'Availability',
  'My Cases': 'My cases',
  'My Follow-ups': 'My follow-ups',
  'My Field Map': 'My field map',
} satisfies PageLabels;

export const organizationNavigationLabels: Readonly<Record<string, string>> = {
  ...managementLabels,
  Overview: 'Home',
  'Task Center': 'Tasks & SLA',
  'Project team': 'Team & access',
  'Workforce marketplace': 'Recruitment',
  Invitations: 'Direct invitations',
  'Workforce payables': 'Field Worker payables',
  Notifications: 'Updates & communication',
} satisfies PageLabels;

export const staffNavigationLabels: Readonly<Record<string, string>> = {
  ...managementLabels,
  Overview: 'Operations home',
  'Task Center': 'Tasks & escalations',
  'NGO applications': 'Organization applications',
  'Partner NGOs': globalRenames['Partner NGOs'],
  Verification: 'Independent verification',
  'Survey review': 'Survey response review',
  'Canonical registry': 'Beneficiary registry',
  'Data sharing': 'Controlled sharing',
  'Workforce marketplace': 'Recruitment oversight',
  'Withdrawal operations': 'Payout operations',
  'E-Wallet sandbox': 'Wallet sandbox',
  Accounts: 'Accounts & roles',
  Notifications: 'Communication center',
  Activity: 'Audit trail',
} satisfies PageLabels;

// hasOwn guard: a page named e.g. 'toString' must fall back to itself,
// not to an inherited Object.prototype member.
const labelFor = (labels: Readonly<Record<string, string>>, page: string) =>
  Object.hasOwn(labels, page) ? labels[page] : page;

export function workspacePageLabel(page: string, personal: boolean) {
  const renamed = labelFor(globalRenames, page);
  if (renamed !== page) return renamed;
  return personal ? labelFor(personalNavigationLabels, page) : page;
}

export function organizationPageLabel(page: string) {
  return labelFor(organizationNavigationLabels, page);
}

export function staffPageLabel(page: string) {
  return labelFor(staffNavigationLabels, page);
}

export type WorkspaceKind = 'personal' | 'organization' | 'staff' | 'project' | 'onboarding' | 'access';

const overview: readonly Page[] = [
  'Overview', 'Project workspace', 'Access status', 'Task Center', 'Notifications', 'Reports & Analytics',
];
const impact: readonly Page[] = ['Canonical registry', 'Beneficiary cases', 'Assistance ledger', 'Data sharing'];

const workspaceGroups: Record<WorkspaceKind, readonly NavigationGroup<Page>[]> = {
  personal: [
    { label: 'Overview', pages: overview },
    { label: 'Find work', pages: ['Available Opportunities', 'My Applications', 'Invitations', 'My Assigned Surveys', 'My Schedule', 'My Availability', 'Survey projects'] },
    { label: 'Field operations', pages: ['My Attendance', 'My Timesheets', 'My Field Map', 'My Cases', 'My Follow-ups'] },
    { label: 'Career', pages: ['Work experience', 'Reputation & Certificates', 'Workforce payables', 'E-Wallets & withdrawals'] },
    { label: 'Profile', pages: ['My profile', 'Verification', 'Private documents'] },
    { label: 'More', pages: ['Partner NGOs', 'Activity'] },
  ],
  organization: [
    { label: 'Overview', pages: overview },
    { label: 'Organization', pages: ['Organization Settings', 'Reputation & Certificates'] },
    { label: 'Workforce', pages: ['Survey projects', 'Workforce marketplace', 'Recruitment', 'Volunteers', 'Invitations', 'Project team', 'Survey templates'] },
    { label: 'Finance', pages: ['Workforce payables', 'Project funding'] },
    { label: 'Governance', pages: ['Project governance', 'Verification', 'Activity'] },
    { label: 'Impact operations', pages: impact },
  ],
  staff: [
    { label: 'Overview', pages: overview },
    { label: 'Organizations & people', pages: ['Partner NGOs', 'NGO applications', 'Volunteers', 'Reputation & Certificates', 'Organization Settings', 'Verification'] },
    { label: 'Field delivery', pages: ['Survey projects', 'Survey review', 'Workforce marketplace', 'Survey templates'] },
    { label: 'Finance', pages: ['Project funding', 'Withdrawal operations'] },
    { label: 'Governance', pages: ['Project governance', 'Memberships', 'Accounts', 'Activity'] },
    { label: 'Impact operations', pages: impact },
    { label: 'System', pages: ['Geography', 'E-Wallet sandbox'] },
  ],
  project: [
    { label: 'Overview', pages: overview },
    { label: 'Delivery', pages: ['Survey projects', 'Recruitment', 'Project team', 'Project governance', 'Project funding'] },
    { label: 'Impact operations', pages: impact },
    { label: 'Administration', pages: ['Activity'] },
  ],
  onboarding: [{ label: 'Organization', pages: ['Partner NGO application', 'Notifications'] }],
  access: [{ label: 'Account', pages: ['Access status', 'Notifications'] }],
};

/** Presentation only: caller supplies the authorized page list. Never adds access. */
export function getNavigationGroups(kind: WorkspaceKind, allowed: readonly string[]): NavigationGroup[] {
  const remaining = new Set(allowed);
  const result: NavigationGroup[] = [];
  for (const group of workspaceGroups[kind]) {
    // delete() returns true only if the page was still unplaced, so no page appears twice.
    const pages = group.pages.filter(page => remaining.delete(page));
    if (pages.length) result.push({ label: group.label, pages });
  }
  // Authorized pages missing from the config stay reachable.
  if (remaining.size) result.push({ label: 'Other tools', pages: [...remaining] });
  return result;
}

export type MobileNavigationItem<P extends string = string> = {
  target: P;
  label: string;
  activePages: readonly P[];
};

const mobileNavigationByWorkspace: Partial<Record<WorkspaceKind, readonly MobileNavigationItem<Page>[]>> = {
  personal: [
    { target: 'Overview', label: 'Home', activePages: ['Overview'] },
    { target: 'Available Opportunities', label: 'Work', activePages: ['Available Opportunities', 'My Applications', 'Invitations', 'My Schedule', 'My Availability'] },
    { target: 'My Assigned Surveys', label: 'Field', activePages: ['My Assigned Surveys', 'My Attendance', 'My Timesheets', 'My Field Map', 'My Cases', 'My Follow-ups'] },
    { target: 'Workforce payables', label: 'Earnings', activePages: ['Workforce payables', 'E-Wallets & withdrawals'] },
    { target: 'My profile', label: 'Profile', activePages: ['My profile', 'Work experience', 'Reputation & Certificates', 'Verification', 'Private documents'] },
  ],
  organization: [
    { target: 'Overview', label: 'Home', activePages: ['Overview', 'Reports & Analytics'] },
    { target: 'Survey projects', label: 'Projects', activePages: ['Survey projects', 'Project team'] },
    { target: 'Workforce marketplace', label: 'People', activePages: ['Workforce marketplace', 'Volunteers', 'Invitations', 'Survey templates'] },
    { target: 'Task Center', label: 'Tasks', activePages: ['Task Center'] },
    { target: 'Notifications', label: 'Updates', activePages: ['Notifications', 'Activity'] },
  ],
  staff: [
    { target: 'Overview', label: 'Home', activePages: ['Overview', 'Reports & Analytics'] },
    { target: 'Survey projects', label: 'Projects', activePages: ['Survey projects', 'Survey review', 'Project governance'] },
    { target: 'Partner NGOs', label: 'Network', activePages: ['Partner NGOs', 'NGO applications', 'Volunteers', 'Organization Settings'] },
    { target: 'Task Center', label: 'Tasks', activePages: ['Task Center'] },
    { target: 'Notifications', label: 'Updates', activePages: ['Notifications', 'Activity'] },
  ],
};

/** Presentation only: returns the tabs whose target page is authorized. */
export function getMobileNavigation(kind: WorkspaceKind, allowed: readonly string[]): MobileNavigationItem[] {
  const authorized = new Set(allowed);
  return (mobileNavigationByWorkspace[kind] ?? []).filter(item => authorized.has(item.target));
}

// UI preferences are optional: storage can be unavailable or throw, so failures are ignored.
function readFlag(key: string): boolean {
  try { return localStorage.getItem(key) === 'true'; } catch { return false; }
}
function saveFlag(key: string, value: boolean): void {
  try { localStorage.setItem(key, String(value)); } catch { /* Optional preference. */ }
}

const SIDEBAR_COLLAPSED_KEY = 'fieldlance-sidebar-collapsed';
const ACCOUNT_ACTIONS_EXPANDED_KEY = 'fieldlance-account-actions-expanded';

export const readSidebarCollapsed = () => readFlag(SIDEBAR_COLLAPSED_KEY);
export const saveSidebarCollapsed = (collapsed: boolean) => saveFlag(SIDEBAR_COLLAPSED_KEY, collapsed);

/** Account-actions menu in the sidebar footer: collapsed unless the user
 *  explicitly expanded it with the identity toggle. Transient closes
 *  (Escape, outside click, choosing an action) do not overwrite this. */
export const readAccountActionsExpanded = () => readFlag(ACCOUNT_ACTIONS_EXPANDED_KEY);
export const saveAccountActionsExpanded = (expanded: boolean) => saveFlag(ACCOUNT_ACTIONS_EXPANDED_KEY, expanded);
