import type { SPDXLicenseItem } from '@/api/types';

/**
 * How a component's licence is written on a page. Nothing here classifies a licence: the server reads the strings as
 * SPDX and names the licence groups a component is in (docs/16 D158); these helpers only put that into words.
 */

/** The licence fields of a component row, as the components endpoints give them. */
export interface LicensedPackage {
  /** the raw strings joined, kept for older servers */
  license?: string;
  licenses?: string[];
  license_expression?: string | null;
  license_ids?: string[];
  licenses_not_recognised?: string[];
  license_groups?: string[];
}

export const NO_LICENCE = 'No licence stated';

/** The SPDX expression, else the strings the SBOM gave, else that none was given. */
export function licenceLabel(p: LicensedPackage): string {
  if (p.license_expression) return p.license_expression;
  const raw = (p.licenses ?? []).filter((l) => l.trim() !== '');
  if (raw.length > 0) return raw.join(', ');
  if (p.license && p.license.trim() !== '') return p.license;
  return NO_LICENCE;
}

/** Whether a licence string of the component is neither SPDX nor a name the server maps to an SPDX id. */
export function isNotRecognised(p: LicensedPackage): boolean {
  return (p.licenses_not_recognised ?? []).length > 0;
}

/** The groups a component is in, in words, for a page where licence groups are installed. */
export function groupWords(p: LicensedPackage): string {
  const keys = p.license_groups ?? [];
  if (keys.length > 0) return keys.join(', ');
  if (licenceLabel(p) === NO_LICENCE) return NO_LICENCE;
  if (isNotRecognised(p)) return 'Not recognised';
  return 'In no group';
}

/**
 * What the SPDX list says of the licences a component names, one body at a time. The ids are only listed: whether an
 * expression as a whole is open source is not worked out here.
 */
export function osiWords(p: LicensedPackage, list: ReadonlyMap<string, SPDXLicenseItem>): string {
  return verdict(p, list, (l) => l.osi_approved, 'Approved', 'Not approved');
}

export function fsfWords(p: LicensedPackage, list: ReadonlyMap<string, SPDXLicenseItem>): string {
  return verdict(p, list, (l) => l.fsf_libre, 'Free', 'Not free');
}

function verdict(
  p: LicensedPackage,
  list: ReadonlyMap<string, SPDXLicenseItem>,
  read: (l: SPDXLicenseItem) => boolean | null,
  yes: string,
  no: string
): string {
  const ids = p.license_ids ?? [];
  if (ids.length === 0) return 'Not known';
  const words = ids.map((id) => {
    const l = list.get(id);
    const v = l ? read(l) : null;
    return v === null ? 'Not stated' : v ? yes : no;
  });
  if (words.every((w) => w === words[0])) return words[0]!;
  return ids.map((id, i) => `${id}: ${words[i]!.toLowerCase()}`).join(', ');
}

/** Whether the component names a licence the SPDX list has and the OSI did not approve. */
export function namesNotOsiApproved(p: LicensedPackage, list: ReadonlyMap<string, SPDXLicenseItem>): boolean {
  return (p.license_ids ?? []).some((id) => list.get(id)?.osi_approved === false);
}
