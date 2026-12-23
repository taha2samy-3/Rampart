/** Full-page navigation (sign-in goes to the IdP, so it is a navigation, never a fetch). */
export function navigateTo(url: string): void {
  window.location.assign(url);
}

/** The URL if it is an absolute http(s) address, else undefined: a server answer never makes the browser run a
 * javascript: or data: URL. */
export function externalURL(v: unknown): string | undefined {
  if (typeof v !== 'string' || v === '') return undefined;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}
