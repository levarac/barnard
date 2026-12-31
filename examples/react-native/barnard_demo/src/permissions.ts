import type { BarnardPermissionStatus } from 'barnard';

export const canStartAuto = (status: BarnardPermissionStatus): boolean =>
  status.missingPermissions.length === 0 && status.canScan && status.canAdvertise;

export const permissionStatusLabel = (status: BarnardPermissionStatus | null): string => {
  if (!status) return 'Checking';
  if (status.missingPermissions.length === 0) return canStartAuto(status) ? 'Allowed' : '—';
  if (status.blockedPermissions.length > 0) return 'Open Settings';
  if (status.missingPermissions.includes('ios.bluetooth')) {
    return 'Not determined';
  }
  return status.missingPermissions.join(', ');
};
