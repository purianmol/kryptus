// @vitest-environment jsdom
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import {
  toBase64,
  fromBase64,
  generateDeviceKeyBundle,
  encryptPrivateKeys,
  decryptPrivateKeys,
} from '../crypto';
import {
  storeKeysInMemory,
  loadKeysFromMemory,
  zeroizeUserKeys,
} from '../device';

const PASSPHRASE = 'correct horse battery staple';
const CONTEXT = { userId: 'user1', deviceId: 'device1' };
const originalBuffer = globalThis.Buffer;

beforeAll(() => {
  // Real browsers have no Node Buffer. The previous AAD check called
  // Buffer.from(), which only worked because tests ran inside Node.
  globalThis.Buffer = undefined;
});

afterAll(() => {
  globalThis.Buffer = originalBuffer;
});

beforeEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  zeroizeUserKeys(CONTEXT.userId);
});

describe('browser-side key backup recovery (no Node Buffer)', () => {
  it('encodes and decodes Base64 with browser APIs', () => {
    expect(globalThis.Buffer).toBeUndefined();

    const bytes = Uint8Array.from([0, 1, 15, 16, 127, 128, 254, 255]);
    expect(toBase64(bytes)).toBe('AAEPEH+A/v8=');
    expect(Array.from(fromBase64('AAEPEH+A/v8='))).toEqual(Array.from(bytes));

    const salt = crypto.getRandomValues(new Uint8Array(16));
    expect(Array.from(fromBase64(toBase64(salt)))).toEqual(Array.from(salt));
  });

  it('decrypts the backup and restores the same identity key after a refresh', async () => {
    expect(globalThis.Buffer).toBeUndefined();
    const { privateKeys } = generateDeviceKeyBundle();

    const backup = await encryptPrivateKeys(privateKeys, PASSPHRASE, CONTEXT);
    // Backup format is unchanged: one versioned, base64-encoded blob.
    expect(Object.keys(backup).sort()).toEqual([
      'aad', 'cipher', 'ciphertext', 'iv', 'kdf', 'kdfParams', 'salt', 'version',
    ]);
    expect(backup.version).toBe(2);
    expect(backup.kdf).toBe('argon2id');
    expect(backup.cipher).toBe('AES-256-GCM');
    for (const field of ['ciphertext', 'iv', 'salt', 'aad']) {
      expect(Array.from(fromBase64(backup[field])).length).toBeGreaterThan(0);
    }

    const restored = await decryptPrivateKeys(backup, PASSPHRASE, CONTEXT);
    expect(restored.identityKey.publicKey).toBe(privateKeys.identityKey.publicKey);
    expect(restored.identityKey.secretKey).toBe(privateKeys.identityKey.secretKey);

    // Simulate a page refresh: only the in-memory store survives restore.
    storeKeysInMemory(CONTEXT.userId, CONTEXT.deviceId, restored);
    expect(loadKeysFromMemory(CONTEXT.userId, CONTEXT.deviceId).identityKey.publicKey).toBe(
      privateKeys.identityKey.publicKey
    );
  });

  it('rejects an incorrect passphrase', async () => {
    expect(globalThis.Buffer).toBeUndefined();
    const { privateKeys } = generateDeviceKeyBundle();
    const backup = await encryptPrivateKeys(privateKeys, PASSPHRASE, CONTEXT);

    await expect(
      decryptPrivateKeys(backup, 'wrong passphrase', CONTEXT)
    ).rejects.toMatchObject({ name: 'OperationError' });
  });

  it('keeps AAD binding to the account and device', async () => {
    expect(globalThis.Buffer).toBeUndefined();
    const { privateKeys } = generateDeviceKeyBundle();
    const backup = await encryptPrivateKeys(privateKeys, PASSPHRASE, CONTEXT);

    await expect(
      decryptPrivateKeys(backup, PASSPHRASE, { ...CONTEXT, deviceId: 'another-device' })
    ).rejects.toMatchObject({ name: 'OperationError' });
  });

  it('never persists private keys to browser storage', async () => {
    expect(globalThis.Buffer).toBeUndefined();
    const localSpy = vi.spyOn(window.localStorage, 'setItem');
    const sessionSpy = vi.spyOn(window.sessionStorage, 'setItem');
    const { privateKeys } = generateDeviceKeyBundle();

    const backup = await encryptPrivateKeys(privateKeys, PASSPHRASE, CONTEXT);
    const restored = await decryptPrivateKeys(backup, PASSPHRASE, CONTEXT);
    storeKeysInMemory(CONTEXT.userId, CONTEXT.deviceId, restored);

    expect(localSpy).not.toHaveBeenCalled();
    expect(sessionSpy).not.toHaveBeenCalled();
    expect(Object.keys(window.localStorage)).toHaveLength(0);
    expect(Object.keys(window.sessionStorage)).toHaveLength(0);
    expect(JSON.stringify(window.localStorage)).not.toContain('secretKey');
    expect(JSON.stringify(window.sessionStorage)).not.toContain('secretKey');
    expect(JSON.stringify(restored)).toContain('secretKey'); // key exists in memory only
    expect(globalThis.indexedDB).toBeUndefined();

    localSpy.mockRestore();
    sessionSpy.mockRestore();
  });
});
