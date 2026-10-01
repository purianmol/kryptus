// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { AuthProvider, useAuth } from '../AuthContext';
import { CryptoProvider, useCrypto } from '../CryptoContext';

const USER = { _id: '6b1d1e3683c31c1a14ccf2ac', username: 'newuser' };
const DEVICE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const apiMock = vi.hoisted(() => ({
  register: vi.fn(),
  registerDevice: vi.fn(),
  fetchOwnDevicesV1: vi.fn(),
}));
const cryptoMock = vi.hoisted(() => ({
  encryptPrivateKeys: vi.fn(async () => ({ ciphertext: 'ciphertext', iv: 'iv', salt: 'salt', aad: 'aad', version: 2 })),
}));

vi.mock('../../services/api', () => ({ default: apiMock }));

vi.mock('../../services/crypto', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    generateDeviceKeyBundle: () => ({
      publicBundle: { identityKey: 'pk', signingKey: 'sk', oneTimePreKeys: [] },
      privateKeys: { identityKey: { publicKey: 'pk', secretKey: 'sk' } },
    }),
    encryptPrivateKeys: cryptoMock.encryptPrivateKeys,
  };
});

vi.mock('../../services/device', async (importOriginal) => {
  const actual = await importOriginal();
  const memory = new Map();
  return {
    ...actual,
    ensureDeviceId: () => DEVICE_ID,
    storeKeysInMemory: (userId, deviceId, keys) =>
      memory.set(`${userId}:${deviceId}`, keys),
    loadKeysFromMemory: (userId, deviceId) =>
      memory.get(`${userId}:${deviceId}`) || null,
    zeroizeUserKeys: () => memory.clear(),
    legacyKeysExist: () => false,
    clearLegacyKeys: () => {},
    saveDeviceToken: () => {},
    loadDeviceToken: () => '',
  };
});

describe('signup key initialization', () => {
  beforeEach(() => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    localStorage.clear();
    vi.clearAllMocks();
    apiMock.register.mockResolvedValue({ ok: true, data: { user: USER } });
    apiMock.registerDevice.mockResolvedValue({
      deviceId: DEVICE_ID,
      deviceToken: 'token',
      availableOneTimeKeys: 10,
    });
    // Simulates the very first /api/v1/keys/me call for a new account:
    // no device registered yet.
    apiMock.fetchOwnDevicesV1.mockResolvedValue({ devices: [] });
  });

  it('uses a separate recovery passphrase and never sends plaintext keys', async () => {
    let register;
    let completeRecoverySetup;
    let restoreState;
    function Probe() {
      const auth = useAuth();
      const crypto = useCrypto();
      register = auth.register;
      completeRecoverySetup = auth.completeRecoverySetup;
      restoreState = crypto.restoreState;
      return <div>{crypto.restoreState}</div>;
    }

    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    await act(async () => {
      root.render(
        <AuthProvider>
          <CryptoProvider>
            <Probe />
          </CryptoProvider>
        </AuthProvider>
      );
    });

    await act(async () => {
      await register('newuser', 'account-password-only');
    });
    // Account creation alone must not create keys or a backup.
    expect(apiMock.registerDevice).not.toHaveBeenCalled();

    await act(async () => {
      await completeRecoverySetup('a-separate-recovery-passphrase');
    });

    expect(apiMock.registerDevice).toHaveBeenCalledTimes(1);
    const uploaded = apiMock.registerDevice.mock.calls[0][0];
    expect(uploaded).toMatchObject({ deviceId: DEVICE_ID });
    // No plaintext key material reaches the backend.
    expect(JSON.stringify(uploaded)).not.toContain('secretKey');
    // Backup encryption used ONLY the recovery passphrase, never the account password.
    expect(cryptoMock.encryptPrivateKeys).toHaveBeenCalledTimes(1);
    expect(cryptoMock.encryptPrivateKeys.mock.calls[0][1]).toBe('a-separate-recovery-passphrase');
    expect(cryptoMock.encryptPrivateKeys.mock.calls[0][1]).not.toBe('account-password-only');
    // 'done' means Chat will never try to render the key-restore modal.
    expect(restoreState).toBe('done');

    await act(async () => root.unmount());
    container.remove();
  });
});
