import type { ReactNode } from 'react';

/** The identity of a package as its SBOM states it (docs/54 W7, D160). Every field is optional: a reader that does not
 * emit them yet gives none, and nothing is shown in their place. */
export interface ComponentIdentityFields {
  cpe?: string;
  supplier?: string;
  authors?: string[];
  publisher?: string;
  copyright?: string;
  component_type?: string;
  external_refs?: { type: string; url: string }[];
  internal?: boolean;
}

/** Only an http(s) address becomes a link; git, ssh and mailto addresses are shown as text. */
const isWebURL = (url: string) => /^https?:\/\//i.test(url);

/** The words for a CycloneDX component type, in sentence case. */
const typeLabel = (t: string) => {
  const s = t.replace(/-/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
};

/** What the SBOM states of a package, as facts for a list of terms. */
export function identityRows(pkg: ComponentIdentityFields): { term: string; value: ReactNode }[] {
  const rows: { term: string; value: ReactNode }[] = [];
  if (pkg.internal) {
    rows.push({ term: 'Origin', value: "Internal package: it matches the tenant's internalPackages and is never sent to an external analyzer." });
  }
  if (pkg.component_type) rows.push({ term: 'Type', value: typeLabel(pkg.component_type) });
  if (pkg.supplier) rows.push({ term: 'Supplier', value: pkg.supplier });
  if (pkg.authors && pkg.authors.length > 0) rows.push({ term: pkg.authors.length > 1 ? 'Authors' : 'Author', value: pkg.authors.join(', ') });
  if (pkg.publisher) rows.push({ term: 'Publisher', value: pkg.publisher });
  if (pkg.copyright) rows.push({ term: 'Copyright', value: pkg.copyright });
  if (pkg.cpe) {
    rows.push({
      term: 'CPE',
      value: (
        <span>
          <span className="break-all font-mono text-14 text-ink">{pkg.cpe}</span>
          <span className="block text-14 text-ink-2">Shown as stated. Rampart does not match vulnerabilities by CPE.</span>
        </span>
      ),
    });
  }
  if (pkg.external_refs && pkg.external_refs.length > 0) {
    rows.push({
      term: pkg.external_refs.length > 1 ? 'References' : 'Reference',
      value: (
        <ul className="m-0 list-none p-0">
          {pkg.external_refs.map((r) => (
            <li key={`${r.type}|${r.url}`} className="text-14">
              <span className="text-ink-2">{typeLabel(r.type)}: </span>
              {isWebURL(r.url) ? (
                <a href={r.url} target="_blank" rel="noopener noreferrer" className="break-all font-mono text-14">
                  {r.url}
                </a>
              ) : (
                <span className="break-all font-mono text-14 text-ink">{r.url}</span>
              )}
            </li>
          ))}
        </ul>
      ),
    });
  }

  return rows;
}
