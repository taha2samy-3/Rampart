export function shortId(id: string | undefined | null): string {
  return id ? id.slice(0, 8) : '';
}

/** A probability from 0 to 1 as a percentage. One too small for the decimal is not written as zero. */
export function formatProbability(p: number): string {
  return p > 0 && p < 0.001 ? '<0.1%' : `${(p * 100).toFixed(1)}%`;
}

const DAY = 86_400_000;

/** "2 days ago", "in 3 days": relative in the interface, absolute in the title. */
export function relativeDays(iso: string | undefined | null, now = Date.now()): string {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const days = Math.round((t - now) / DAY);
  if (days === 0) return 'today';
  const n = Math.abs(days);
  const unit = n === 1 ? 'day' : 'days';
  return days > 0 ? `in ${n} ${unit}` : `${n} ${unit} ago`;
}

export function absoluteDate(iso: string | undefined | null, locale?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(locale, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
}

export function absoluteDateTime(iso: string | undefined | null, locale?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleString(locale, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  });
}

/** Formats date and time with hour and minute (e.g. "Nov 20, 2026, 23:45"). */
export function formatDateTime(iso: string | undefined | null, locale?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleString(locale, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

/** Short age for a table cell: 4d, 3w, 5mo. */
export function shortAge(iso: string | undefined | null, now = Date.now()): string {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const days = Math.max(0, Math.floor((now - t) / DAY));
  if (days < 1) return 'today';
  if (days < 14) return `${days}d`;
  if (days < 60) return `${Math.floor(days / 7)}w`;
  return `${Math.floor(days / 30)}mo`;
}

/** How long ago something was published, in the largest unit that still says something: "12 days old", "7 months old", "4 years old". */
export function ageInWords(iso: string | undefined | null, now = Date.now()): string {
  const t = Date.parse(iso ?? '');
  if (Number.isNaN(t)) return '';
  const days = Math.max(0, Math.floor((now - t) / DAY));
  if (days < 1) return 'published today';
  const [n, unit] = days < 60 ? [days, 'day'] : days < 730 ? [Math.floor(days / 30.44), 'month'] : [Math.floor(days / 365), 'year'];
  return `${n} ${unit}${n === 1 ? '' : 's'} old`;
}

/** Countdown for a table cell: "in 2d", "today", "3d late". */
export function dueShort(iso: string | undefined | null, now = Date.now()): { text: string; late: boolean } {
  if (!iso) return { text: '', late: false };
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return { text: '', late: false };
  const diff = t - now;
  if (diff < 0) {
    const daysLate = Math.max(1, Math.ceil(-diff / DAY));
    return { text: `${daysLate}d late`, late: true };
  }
  const days = Math.ceil(diff / DAY);
  if (days === 0) return { text: 'today', late: false };
  return { text: `in ${days}d`, late: false };
}

/** Recent times at the scale of a sync schedule: "just now", "12 min ago", "3 h ago", then days. */
export function sinceShort(iso: string | undefined | null, now = Date.now()): string {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const min = Math.floor((now - t) / 60_000);
  if (min < 1) return 'just now';
  if (min < 60) return `${min} min ago`;
  if (min < 24 * 60) return `${Math.floor(min / 60)} h ago`;
  return relativeDays(iso, now);
}

/** The same scale, ahead: "in 12 min", "in 3 h", then days; "now" when the time has come. */
export function untilShort(iso: string | undefined | null, now = Date.now()): string {
  const t = Date.parse(iso ?? '');
  if (Number.isNaN(t)) return '';
  const min = Math.ceil((t - now) / 60_000);
  if (min <= 0) return 'now';
  if (min < 60) return `in ${min} min`;
  if (min < 24 * 60) return `in ${Math.round(min / 60)} h`;
  return relativeDays(iso, now);
}

/** How long something took: "under 1 s", "12 s", "41 min", "1 h 5 min". */
export function tookShort(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 1) return 'under 1 s';
  if (s < 60) return `${s} s`;
  const min = Math.round(s / 60);
  if (min < 60) return `${min} min`;
  const rest = min % 60;
  return `${Math.floor(min / 60)} h${rest ? ` ${rest} min` : ''}`;
}

/** A size for a person: "900 B", "12 KB", "4.5 MB", "512 MB", "1 GB". */
export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${Math.round(n / 1024)} KB`;
  const [value, unit] = n < 1 << 30 ? [n / (1 << 20), 'MB'] : [n / (1 << 30), 'GB'];
  return `${value.toFixed(1).replace(/\.0$/, '')} ${unit}`;
}

/** An object of a cluster: cluster/namespace/Kind/name, as its asset is named. */
export function workloadText(w: { cluster: string; namespace?: string; kind: string; name: string }): string {
  return [w.cluster, w.namespace, w.kind, w.name].filter(Boolean).join('/');
}

/** Who did something, as a name: a person by e-mail, and what a tracker of tickets asked for by the name of its connection. */
export const actorName = (actor: string) => actor.replace(/^user:/, '').replace(/^tracker:(.+)$/, 'Ticketing ($1)');
