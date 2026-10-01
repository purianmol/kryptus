// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import {
  generateDeviceKeyBundle,
  encryptPrivateKeys,
  decryptPrivateKeys,
  LEGACY_BACKUP_VERSION,
  BACKUP_VERSION,
} from '../../services/crypto';
import { useCrypto, CryptoProvider } from '../CryptoContext';

const USER = { _id: '6b1d234ebc82c96470c99393', username: 'legacy' };
const DEVICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const OLD_PASSWORD = 'old-account-password';
const NEW_PASSPHRASE = 'a-new-separate-recovery-passphrase';

const apiMock = vi.hoisted(() => ({
  fetchOwnDevicesV1: vi.fn(),
  fetchKeyBackupV1: vi.fn(),
  updateOwnBackupV1: vi.fn(),
  registerDevice: vi.fn(),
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
  let api;
  function Probe() {
    api = useCrypto();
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
    root,
    container,
    crypto: () => api,
    state: () => api.restoreState,
    error: () => api.restoreError,
  };
}

describe('legacy backup migration', () => {
  let legacyBackup;
  let identityKey;
  let storedBackup;

  beforeEach(async () => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    localStorage.clear();
    vi.clearAllMocks();
    (await import('../../services/device')).__resetMemory();

    const keys = generateDeviceKeyBundle().privateKeys;
    identityKey = keys.identityKey.publicKey;
    legacyBackup = await encryptPrivateKeys(
      keys,
      OLD_PASSWORD,
      { userId: USER._id, deviceId: DEVICE },
      LEGACY_BACKUP_VERSION
    );
    storedBackup = legacyBackup;

    apiMock.fetchOwnDevicesV1.mockResolvedValue({
      devices: [{ deviceId: DEVICE, identityKey, hasBackup: true, revoked: false }],
    });
    apiMock.fetchKeyBackupV1.mockImplementation(async () => ({ encryptedPrivateKeyBackup: storedBackup }));
    apiMock.updateOwnBackupV1.mockImplementation(async (deviceId, backup) => {
      storedBackup = backup;
      return { message: 'Encrypted backup updated.' };
    });
  });

  it('unlocks a legacy backup without overwriting it, then migrates idempotently', async () => {
    const view = await renderProvider();

    await act(async () => { await view.crypto().restoreKeysWithPassphrase(OLD_PASSWORD); });

    expect(view.state()).toBe('migrate_passphrase');
    expect(apiMock.updateOwnBackupV1).not.toHaveBeenCalled();
    // Identity keys are preserved in memory, not replaced.
    const deviceService = await import('../../services/device');
    expect(deviceService.loadKeysFromMemory(USER._id, DEVICE).identityKey.publicKey).toBe(identityKey);

    await act(async () => { await view.crypto().migrateBackup(NEW_PASSPHRASE); });

    expect(view.state()).toBe('done');
    expect(apiMock.updateOwnBackupV1).toHaveBeenCalledTimes(1);
    expect(storedBackup.version).toBe(BACKUP_VERSION);
    expect(storedBackup.kdf).toBe('argon2id');
    expect(storedBackup.cipher).toBe('AES-256-GCM');
    expect(JSON.stringify(apiMock.updateOwnBackupV1.mock.calls[0])).not.toContain('secretKey');
    expect(JSON.stringify(apiMock.updateOwnBackupV1.mock.calls[0])).not.toContain(NEW_PASSPHRASE);

    // The migrated vault keeps the exact same identity key.
    const migrated = await decryptPrivateKeys(storedBackup, NEW_PASSPHRASE, {
      userId: USER._id,
      deviceId: DEVICE,
    });
    expect(migrated.identityKey.publicKey).toBe(identityKey);
    // The old account password can no longer decrypt the separated vault.
    await expect(
      decryptPrivateKeys(storedBackup, OLD_PASSWORD, { userId: USER._id, deviceId: DEVICE })
    ).rejects.toMatchObject({ name: 'OperationError' });

    // Idempotent: a second unlock of the v2 backup goes straight to done.
    await act(async () => { await view.crypto().restoreKeysWithPassphrase(NEW_PASSPHRASE); });
    expect(view.state()).toBe('done');
    expect(apiMock.updateOwnBackupV1).toHaveBeenCalledTimes(1);

    await act(async () => view.root.unmount());
    view.container.remove();
  });

  it('keeps the old backup when migration upload fails and can resume', async () => {
    const view = await renderProvider();
    await act(async () => { await view.crypto().restoreKeysWithPassphrase(OLD_PASSWORD); });
    expect(view.state()).toBe('migrate_passphrase');

    apiMock.updateOwnBackupV1.mockRejectedValueOnce(new Error('network down'));
    await act(async () => { await view.crypto().migrateBackup(NEW_PASSPHRASE); });

    expect(view.state()).toBe('migrate_passphrase');
    expect(view.error()).toMatch(/network down/i);
    expect(storedBackup).toBe(legacyBackup); // original untouched

    // Resume safely after the transient failure.
    apiMock.updateOwnBackupV1.mockImplementationOnce(async (deviceId, backup) => {
      storedBackup = backup;
      return { message: 'ok' };
    });
    await act(async () => { await view.crypto().migrateBackup(NEW_PASSPHRASE); });
    expect(view.state()).toBe('done');
    expect(storedBackup.version).toBe(BACKUP_VERSION);

    await act(async () => view.root.unmount());
    view.container.remove();
  });

  it('rejects a wrong legacy passphrase without any write', async () => {
    const view = await renderProvider();
    await act(async () => { await view.crypto().restoreKeysWithPassphrase('wrong old password'); });

    expect(view.state()).toBe('restore_backup');
    expect(view.error()).toMatch(/incorrect passphrase/i);
    expect(apiMock.updateOwnBackupV1).not.toHaveBeenCalled();
    expect(storedBackup).toBe(legacyBackup);

    await act(async () => view.root.unmount());
    view.container.remove();
  });

  it('refuses to activate keys whose identity does not match the registered device', async () => {
    apiMock.fetchOwnDevicesV1.mockResolvedValue({
      devices: [{ deviceId: DEVICE, identityKey: 'a-different-registered-identity', hasBackup: true, revoked: false }],
    });
    const view = await renderProvider();

    await act(async () => { await view.crypto().restoreKeysWithPassphrase(OLD_PASSWORD); });

    expect(view.state()).toBe('restore_backup');
    expect(view.error()).toMatch(/registered identity/i);
    expect(apiMock.updateOwnBackupV1).not.toHaveBeenCalled();
    const deviceService = await import('../../services/device');
    expect(deviceService.loadKeysFromMemory(USER._id, DEVICE)).toBeNull();

    await act(async () => view.root.unmount());
    view.container.remove();
  });
});
