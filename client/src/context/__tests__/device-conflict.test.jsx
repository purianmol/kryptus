// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { generateDeviceKeyBundle, encryptPrivateKeys } from '../../services/crypto';
import { useCrypto, CryptoProvider } from '../CryptoContext';

const USER = { _id: '6b1d234ebc82c96470c99393', username: 'existing' };
const DEVICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const PASSPHRASE = 'correct horse battery staple';

const apiMock = vi.hoisted(() => ({
  fetchOwnDevicesV1: vi.fn(),
  registerDevice: vi.fn(),
  fetchKeyBackupV1: vi.fn(),
  updateDevice: vi.fn(), // PATCH — must never be used to overwrite keys
}));

vi.mock('../../services/api', () => ({ default: apiMock }));

vi.mock('../AuthContext', () => ({
  useAuth: () => ({ user: USER, setInitializeKeys: () => {} }),
}));

vi.mock('../../services/device', async (importOriginal) => {
  const actual = await importOriginal();
  const memory = new Map();
  return {
    ...actual,
    __resetMemory: () => memory.clear(),
    ensureDeviceId: () => DEVICE,
    storeKeysInMemory: (userId, deviceId, keys) => memory.set(`${userId}:${deviceId}`, keys),
    loadKeysFromMemory: (userId, deviceId) => memory.get(`${userId}:${deviceId}`) || null,
    zeroizeUserKeys: () => memory.clear(),
    legacyKeysExist: () => false,
    clearLegacyKeys: () => {},
    saveDeviceToken: () => {},
    loadDeviceToken: () => '',
  };
});

async function renderProvider() {
  let registerDeviceWithPassphrase;
  let getState;
  let getError;
  function Probe() {
    const crypto = useCrypto();
    registerDeviceWithPassphrase = crypto.registerDeviceWithPassphrase;
    getState = () => crypto.restoreState;
    getError = () => crypto.restoreError;
    return null;
  }
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(
      <CryptoProvider>
        <Probe />
      </CryptoProvider>
    );
  });
  return {
    container,
    root,
    registerDeviceWithPassphrase,
    state: () => getState(),
    error: () => getError(),
  };
}

describe('device already registered', () => {
  beforeEach(async () => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    localStorage.clear();
    vi.clearAllMocks();
    (await import('../../services/device')).__resetMemory();
    apiMock.fetchOwnDevicesV1.mockResolvedValue({ devices: [] });

    const conflict = new Error('Device already registered. Use PATCH to update pre-keys or backup.');
    conflict.status = 409;
    apiMock.registerDevice.mockRejectedValue(conflict);
  });

  it('unlocks the existing backup instead of re-registering', async () => {
    const keys = generateDeviceKeyBundle().privateKeys;
    apiMock.fetchOwnDevicesV1.mockResolvedValue({
      devices: [{ deviceId: DEVICE, identityKey: keys.identityKey.publicKey, hasBackup: true, revoked: false }],
    });
    apiMock.fetchKeyBackupV1.mockResolvedValue({
      encryptedPrivateKeyBackup: await encryptPrivateKeys(keys, PASSPHRASE, {
        userId: USER._id,
        deviceId: DEVICE,
      }),
    });

    const view = await renderProvider();
    await act(async () => {
      await view.registerDeviceWithPassphrase(PASSPHRASE);
    });

    expect(view.state()).toBe('done');
    expect(apiMock.fetchKeyBackupV1).toHaveBeenCalledTimes(1);
    expect(apiMock.updateDevice).not.toHaveBeenCalled();
    const deviceService = await import('../../services/device');
    expect(deviceService.loadKeysFromMemory(USER._id, DEVICE)).toBeTruthy();
    // Restored identity keys, not freshly generated ones.
    expect(deviceService.loadKeysFromMemory(USER._id, DEVICE).identityKey.secretKey).toBe(
      keys.identityKey.secretKey
    );

    await act(async () => view.root.unmount());
    view.container.remove();
  });

  it('reports a wrong passphrase and offers unlock instead of join', async () => {
    const keys = generateDeviceKeyBundle().privateKeys;
    apiMock.fetchKeyBackupV1.mockResolvedValue({
      encryptedPrivateKeyBackup: await encryptPrivateKeys(keys, PASSPHRASE, {
        userId: USER._id,
        deviceId: DEVICE,
      }),
    });

    const view = await renderProvider();
    await act(async () => {
      await view.registerDeviceWithPassphrase('wrong passphrase');
    });

    expect(view.state()).toBe('restore_backup');
    expect(view.error()).toMatch(/incorrect passphrase/i);
    // A wrong passphrase must not write anything to the existing bundle.
    expect(apiMock.updateDevice).not.toHaveBeenCalled();
    const deviceService = await import('../../services/device');
    expect(deviceService.loadKeysFromMemory(USER._id, DEVICE)).toBeNull();

    await act(async () => view.root.unmount());
    view.container.remove();
  });

  it('does not silently register a new device when the device check fails', async () => {
    apiMock.fetchOwnDevicesV1.mockRejectedValue(new TypeError('Failed to fetch'));

    const view = await renderProvider();

    expect(view.state()).toBe('restore_backup');
    expect(view.state()).not.toBe('new_device_join');
    expect(view.error()).toMatch(/could not verify this device/i);
    // No automatic registration attempt on top of an unknown device state.
    expect(apiMock.registerDevice).not.toHaveBeenCalled();

    await act(async () => view.root.unmount());
    view.container.remove();
  });
});
