import { useTranslation } from 'react-i18next';
import type { RoleItem } from '@/api/types';

/** The name of a role to show: the translated one of a built-in role, the display name of a custom one, or custom:<name> as it is. */
export function useRoleName(items: RoleItem[] = []) {
  const { t } = useTranslation();
  return (role: string) => items.find((r) => r.role === role)?.display_name || t(`admin.roles.${role}`, { defaultValue: role, nsSeparator: false });
}
