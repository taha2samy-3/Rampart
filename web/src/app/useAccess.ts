import { useQuery } from '@tanstack/react-query';
import { getMyAccess, qk } from '@/api';
import type { MyAccess } from '@/api/types';
import { heldAnywhere, heldOn, type Permission } from '@/lib/access';
import { useApp } from './session';

/**
 * What the caller may do where. Until the bindings are known, the role on the tenant decides, so a screen never
 * offers more than that role gives; the server decides in the end.
 */
export function useAccess() {
  const { permissions } = useApp();
  const q = useQuery({ queryKey: qk.access(), queryFn: ({ signal }) => getMyAccess(signal), enabled: !!permissions, staleTime: 60_000, retry: false });
  const access: MyAccess = q.data ?? {
    role: permissions?.role ?? 'viewer', permissions: permissions?.permissions ?? [], applications: {}, application_permissions: {}, hierarchies: {}, hierarchy_permissions: {},
  };
  return {
    access,
    /** The caller may do this on the application; without one, on the whole tenant. */
    can: (app: string | undefined, need: Permission) => heldOn(access, app).includes(need),
    /** The caller may do this on some application, or on the whole tenant. */
    canAnywhere: (need: Permission) => heldAnywhere(access, need),
  };
}
