import type { MyAccess, RoleItem } from '@/api/types';
import { heldOn, heldUnder } from '@/lib/access';
import type { BindingPlace } from '@/api';

/** A role in the list and what it adds to the one below it: the role it extends, or the built-in role before it. */
export interface RoleRow { item: RoleItem; base?: string; adds: string[] }

export function roleRows(items: RoleItem[]): RoleRow[] {
  const builtin = items.filter((r) => !r.custom);
  return items.map((item) => {
    const below = item.custom ? builtin.find((r) => r.role === item.extends) : builtin[builtin.indexOf(item) - 1];
    return { item, base: below?.role, adds: item.permissions.filter((p) => !below?.permissions.includes(p)) };
  });
}

/** What the caller holds in a place. */
export function heldAt(access: MyAccess, place: BindingPlace): string[] {
  if ('applicationId' in place) return heldOn(access, place.applicationId);
  return 'hierarchyPath' in place ? heldUnder(access, place.hierarchyPath) : access.permissions;
}

/** The roles the caller can give in a place: nobody gives more than they hold there, and admin is a role on the whole tenant (D234). */
export function rolesToGive(items: RoleItem[], access: MyAccess, place: BindingPlace): RoleItem[] {
  const held = heldAt(access, place);
  return items.filter((r) => !r.problem && r.permissions.length > 0 && (r.role !== 'admin' || 'tenantScope' in place) && r.permissions.every((p) => held.includes(p)));
}
