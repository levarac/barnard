import assert from 'node:assert/strict';
import test from 'node:test';
import { canStartAuto, permissionStatusLabel } from './src/permissions.ts';

const granted = { missingPermissions: [], blockedPermissions: [], canScan: true, canAdvertise: true };

test('permission alone does not enable Start All', () => {
  for (const flags of [{ canScan: false }, { canAdvertise: false }, { canScan: false, canAdvertise: false }]) {
    const status = { ...granted, ...flags };
    assert.equal(canStartAuto(status), false);
    assert.notEqual(permissionStatusLabel(status), 'Allowed');
  }
});

test('Start All needs both capabilities and permission', () => {
  assert.equal(canStartAuto(granted), true);
  assert.equal(permissionStatusLabel(granted), 'Allowed');
  assert.equal(canStartAuto({ ...granted, missingPermissions: ['ios.bluetooth'] }), false);
});
