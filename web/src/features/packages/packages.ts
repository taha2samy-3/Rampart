import { useQuery } from '@tanstack/react-query';
import { get, qk } from '@/api';
import type { LicensedPackage } from '@/lib/license';

/** Why the built-in matcher could not compare a package (D259); `ecosystem` and `release` are what is missing, as OSV names them. */
export interface Gap {
  reason: 'no_data' | 'no_release' | 'no_version' | 'unsupported';
  ecosystem?: string;
  release?: string;
}

/** A package of an SBOM as the lists send it (InventoryComponent in the API description). */
export interface PackageRow extends LicensedPackage {
  asset_id?: string;
  asset_name?: string;
  application_name?: string;
  track?: string;
  purl: string;
  name: string;
  version: string;
  type: string;
  license?: string;
  /** Open vulnerabilities; licence and policy findings are not counted. */
  vulnerabilities: number;
  /** True when the SBOM's graph says the application asks for it itself. False also when the SBOM has no graph. */
  direct?: boolean;
  /** When the installed version was published (D222); absent until a declared registry has said. */
  published_at?: string;
  /** What the tenant's package registries report (D175); absent until a declared registry has answered. */
  latest_version?: string;
  latest_commit?: string;
  latest_published_at?: string;
  latest_registry?: string;
  latest_fetched_at?: string;
  latest_error?: string;
  /** current, major, minor, patch or behind; absent when the versions cannot be compared. */
  outdated?: string;
  /** Resolved tag and compare status for pinned GitHub Actions commit SHAs. */
  installed_tag?: string;
  compare_status?: string;
  behind_by?: number;
  cpe?: string;
  supplier?: string;
  authors?: string[];
  publisher?: string;
  copyright?: string;
  component_type?: string;
  external_refs?: { type: string; url: string }[];
  internal?: boolean;
  /** Set when nothing could compare this package: that none is open is then not known. */
  not_compared?: Gap;
}

/** The package url without its version and qualifiers, which is what the purl: filter matches by prefix. */
export const purlBase = (purl: string) => purl.split(/[@?#]/)[0] ?? purl;

/** A newer version than the installed one is known. */
export const isBehind = (p: PackageRow) => Boolean(p.latest_version && p.outdated && p.outdated !== 'current');

/** The packages of the newest SBOMs of an application, those with the most open vulnerabilities first. */
export function useApplicationPackages(appId: string) {
  return useQuery({
    queryKey: qk.applications.components(appId),
    queryFn: async ({ signal }) => {
      const res = await get<{ components: PackageRow[] | null; total?: number; truncated?: boolean }>(`/api/v1/applications/${encodeURIComponent(appId)}/components`, { signal });
      const rows = res.components ?? [];
      return { rows, total: res.total ?? rows.length, truncated: res.truncated ?? false };
    },
  });
}
