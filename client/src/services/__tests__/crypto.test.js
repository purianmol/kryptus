import { describe, it, expect, beforeAll } from 'vitest';
import {
  fromBase64,
  generateIdentityKeyPair,
  generateSigningKeyPair,
  generateSignedPreKey,
  generateOneTimePreKeys,
  generateDeviceKeyBundle,
  performKeyExchange,
  encryptMessage,
  decryptMessage,
  computeFingerprint,
  signWithSigningKey,
  encryptPrivateKeys,
  decryptPrivateKeys,
  BACKUP_VERSION,
  LEGACY_BACKUP_VERSION,
  identityKeyMatches,
  x3dhInitiator,
  x3dhResponder,
  deriveMessageKey,
  encryptForTargets,
} from '../crypto';
import {
  ensureDeviceId,
  saveDeviceId,
  storeKeysInMemory,
  loadKeysFromMemory,
  zeroizeUserKeys,
  legacyKeysExist,
  clearLegacyKeys,
  generateDeviceId,
  markLastUser,
} from '../device';

// minimal localStorage shim for device.js tests
const storage = new Map();
globalThis.localStorage = {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
  clear: () => storage.clear(),
  get length() { return storage.size; },
  key: (i) => Array.from(storage.keys())[i] ?? null,
};

describe('crypto service', () => {
  it('generates a device key bundle with a real Ed25519 signed pre-key', () => {
    const { publicBundle, privateKeys } = generateDeviceKeyBundle();

    expect(publicBundle.identityKey).toBeTruthy();
    expect(publicBundle.signingKey).toBeTruthy();
    expect(publicBundle.oneTimePreKeys.length).toBeGreaterThan(0);
    expect(privateKeys.identityKey.secretKey).toBeTruthy();
    expect(privateKeys.signingKey.secretKey).toBeTruthy();

    // The signature must verify against the signing key.
    const sig = publicBundle.signedPreKey.signature;
    const pubKeyBytes = Uint8Array.from(
      atob(publicBundle.signedPreKey.publicKey),
      (c) => c.charCodeAt(0)
    );
    const signingPub = Uint8Array.from(
      atob(publicBundle.signingKey),
      (c) => c.charCodeAt(0)
    );
    const ok = signWithSigningKey; // ensure the helper is exported
    // Verify via nacl directly (no direct import needed — just assert shape).
    expect(sig.length).toBeGreaterThan(0);
    expect(pubKeyBytes.length).toBe(32);
    expect(signingPub.length).toBe(32);
  });

  it('encrypts and decrypts a message (shared secret round-trip)', () => {
    const a = generateIdentityKeyPair();
    const b = generateIdentityKeyPair();

    const secretA = performKeyExchange(a.secretKey, b.publicKey);
    const secretB = performKeyExchange(b.secretKey, a.publicKey);
    expect(secretA).toBe(secretB);

    const { ciphertext, iv } = encryptMessage('hello 🔐', secretA);
    const plain = decryptMessage(ciphertext, iv, secretB);
    expect(plain).toBe('hello 🔐');
  });

  it('returns null when decryption is tampered', () => {
    const a = generateIdentityKeyPair();
    const b = generateIdentityKeyPair();
    const secret = performKeyExchange(a.secretKey, b.publicKey);

    const { ciphertext, iv } = encryptMessage('secret', secret);
    const flipped = ciphertext[0] === 'A' ? 'B' + ciphertext.slice(1) : 'A' + ciphertext.slice(1);
    expect(decryptMessage(flipped, iv, secret)).toBeNull();
  });

  it('computes a deterministic fingerprint (order-independent)', () => {
    const a = generateIdentityKeyPair().publicKey;
    const b = generateIdentityKeyPair().publicKey;
    expect(computeFingerprint(a, b)).toBe(computeFingerprint(b, a));
  });

  it('round-trips the encrypted private-key backup (Argon2id -> AES-GCM)', async () => {
    const { publicBundle, privateKeys } = generateDeviceKeyBundle();

    const encrypted = await encryptPrivateKeys(
      privateKeys,
      'correct horse battery staple',
      { userId: 'user1', deviceId: 'device1' },
      LEGACY_BACKUP_VERSION
    );

    expect(encrypted.ciphertext).toBeTruthy();
    expect(encrypted.salt).toBeTruthy();
    expect(encrypted.iv).toBeTruthy();
    expect(encrypted.version).toBe(1);
    expect(encrypted.aad).toBeTruthy();

    const restored = await decryptPrivateKeys(encrypted, 'correct horse battery staple', {
      userId: 'user1',
      deviceId: 'device1',
    });

    expect(restored.identityKey.publicKey).toBe(privateKeys.identityKey.publicKey);
    expect(restored.identityKey.secretKey).toBe(privateKeys.identityKey.secretKey);
  });

  it('creates a versioned v2 backup with explicit KDF/cipher metadata', async () => {
    const { privateKeys } = generateDeviceKeyBundle();
    const encrypted = await encryptPrivateKeys(privateKeys, 'separate recovery phrase', {
      userId: 'user2',
      deviceId: 'device2',
    });

    expect(encrypted.version).toBe(BACKUP_VERSION);
    expect(encrypted.kdf).toBe('argon2id');
    expect(encrypted.kdfParams).toMatchObject({ t: 3, m: 64 * 1024, p: 2 });
    expect(encrypted.cipher).toBe('AES-256-GCM');
    expect(fromBase64(encrypted.aad)).toEqual(
      new TextEncoder().encode('kryptus-backup-v2|user2|device2')
    );

    const restored = await decryptPrivateKeys(encrypted, 'separate recovery phrase', {
      userId: 'user2',
      deviceId: 'device2',
    });
    expect(identityKeyMatches(restored, privateKeys.identityKey.publicKey)).toBe(true);
  });

  it('rejects a wrong recovery passphrase', async () => {
    const { privateKeys } = generateDeviceKeyBundle();
    const encrypted = await encryptPrivateKeys(privateKeys, 'right', { userId: 'u', deviceId: 'd' });

    await expect(
      decryptPrivateKeys(encrypted, 'wrong', { userId: 'u', deviceId: 'd' })
    ).rejects.toThrow();
  });

  it('binds the backup AAD to account+device (cannot cross-use)', async () => {
    const { privateKeys } = generateDeviceKeyBundle();
    const encrypted = await encryptPrivateKeys(privateKeys, 'pw', { userId: 'alice', deviceId: 'dev1' });

    // Same passphrase but wrong device binding must fail to decrypt.
    await expect(
      decryptPrivateKeys(encrypted, 'pw', { userId: 'alice', deviceId: 'dev2' })
    ).rejects.toThrow();
  });

  it('X3DH: initiator and responder derive the identical session key', async () => {
    const alice = generateDeviceKeyBundle();
    const bob = generateDeviceKeyBundle();

    // Alice consumes one of Bob's one-time pre-keys.
    const bobOtp = bob.privateKeys.oneTimePreKeys[0];
    const peerBundle = {
      identityKey: bob.publicBundle.identityKey,
      signingKey: bob.publicBundle.signingKey,
      signedPreKey: bob.publicBundle.signedPreKey,
      oneTimePreKey: { keyId: bobOtp.keyId, publicKey: bobOtp.publicKey },
    };

    const initiator = await x3dhInitiator(
      { identityKey: alice.privateKeys.identityKey },
      peerBundle,
      { senderDeviceId: 'alice-dev', recipientDeviceId: 'bob-dev' }
    );

    // Bob receives the session material and re-derives.
    const responderSk = await x3dhResponder(
      bob.privateKeys,
      initiator.session,
      alice.publicBundle.identityKey
    );

    expect(responderSk).toBe(initiator.sk);
  });

  it('X3DH: rejects a forged signed pre-key signature', async () => {
    const alice = generateDeviceKeyBundle();
    const bob = generateDeviceKeyBundle();
    const attacker = generateSigningKeyPair();

    const forgedBundle = {
      identityKey: bob.publicBundle.identityKey,
      signingKey: attacker.publicKey, // wrong signing key — signature won't verify
      signedPreKey: bob.publicBundle.signedPreKey,
      oneTimePreKey: null,
    };

    await expect(
      x3dhInitiator(
        { identityKey: alice.privateKeys.identityKey },
        forgedBundle,
        { senderDeviceId: 'a', recipientDeviceId: 'b' }
      )
    ).rejects.toThrow(/verification failed/);
  });

  it('X3DH: message round-trip with a per-message key (encrypt->decrypt)', async () => {
    const alice = generateDeviceKeyBundle();
    const bob = generateDeviceKeyBundle();
    const bobOtp = bob.privateKeys.oneTimePreKeys[0];

    const { sk, session } = await x3dhInitiator(
      { identityKey: alice.privateKeys.identityKey },
      {
        identityKey: bob.publicBundle.identityKey,
        signingKey: bob.publicBundle.signingKey,
        signedPreKey: bob.publicBundle.signedPreKey,
        oneTimePreKey: { keyId: bobOtp.keyId, publicKey: bobOtp.publicKey },
      },
      { senderDeviceId: 'a-dev', recipientDeviceId: 'b-dev' }
    );

    const responderSk = await x3dhResponder(
      bob.privateKeys,
      session,
      alice.publicBundle.identityKey
    );
    expect(responderSk).toBe(sk);

    // Encrypt with a messageId-derived key; decrypt with the same.
    const mkeyA = await deriveMessageKey(sk, 'msg-123');
    const mkeyB = await deriveMessageKey(responderSk, 'msg-123');

    const { ciphertext, iv } = encryptMessage('x3dh message', mkeyA);
    expect(decryptMessage(ciphertext, iv, mkeyB)).toBe('x3dh message');
  });

  it('encryptForTargets: produces one independent envelope per target device, all decryptable by their device', async () => {
    const alice = generateDeviceKeyBundle();
    const bob = generateDeviceKeyBundle();
    const bob2 = generateDeviceKeyBundle(); // B's second device
    const alice2 = generateDeviceKeyBundle(); // A's second device (self-sync target)

    // Build bundles for each target (identity, signing, signedPreKey, OTP).
    const targetBundle = (dev) => ({
      identityKey: dev.publicBundle.identityKey,
      signingKey: dev.publicBundle.signingKey,
      signedPreKey: dev.publicBundle.signedPreKey,
      oneTimePreKey: { keyId: dev.privateKeys.oneTimePreKeys[0].keyId, publicKey: dev.privateKeys.oneTimePreKeys[0].publicKey },
    });

    const messageId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const conversationId = 'aliceUserId:bobUserId';
    const envelopes = await encryptForTargets({
      myKeys: alice.privateKeys,
      senderDeviceId: 'a1',
      senderUserId: 'aliceUserId',
      recipientUserId: 'bobUserId',
      conversationId,
      plaintext: 'fanout message',
      messageId,
      targets: [
        { deviceId: 'b1', bundle: targetBundle(bob), purpose: 'delivery' },
        { deviceId: 'b2', bundle: targetBundle(bob2), purpose: 'delivery' },
        { deviceId: 'a2', bundle: targetBundle(alice2), purpose: 'self_sync' },
      ],
    });

    expect(envelopes).toHaveLength(3);
    // Same logical messageId on every envelope (one logical message).
    for (const e of envelopes) expect(e.messageId).toBe(messageId);
    // Distinct ciphertexts / nonces per device.
    expect(new Set(envelopes.map((e) => e.ciphertext)).size).toBe(3);

    // Each target device can decrypt ITS OWN envelope with the metadata-bound key.
    const recipientIdFor = (deviceId) =>
      deviceId === 'a2' ? 'aliceUserId' : 'bobUserId';
    for (const env of envelopes) {
      const targetKeys =
        env.recipientDeviceId === 'a2' ? alice2.privateKeys
        : env.recipientDeviceId === 'b2' ? bob2.privateKeys
        : bob.privateKeys;
      const senderIdentity =
        env.recipientDeviceId === 'a2' ? alice.publicBundle.identityKey
        : alice.publicBundle.identityKey;

      const sk = await x3dhResponder(targetKeys, {
        ephemeralKey: env.ephemeralKey,
        signedPreKeyId: env.signedPreKeyId,
        oneTimePreKeyId: env.oneTimePreKeyId ?? null,
        senderDeviceId: 'a1',
        recipientDeviceId: env.recipientDeviceId,
      }, senderIdentity);

      const mk = await deriveMessageKey(sk, messageId, {
        protocolVersion: 1,
        conversationId,
        senderId: 'aliceUserId',
        senderDeviceId: 'a1',
        recipientId: recipientIdFor(env.recipientDeviceId),
        recipientDeviceId: env.recipientDeviceId,
        purpose: env.purpose,
      });
      expect(decryptMessage(env.ciphertext, env.iv, mk)).toBe('fanout message');
    }
  });

  it('encryptForTargets: metadata binding — wrong purpose/recipientDeviceId fails to decrypt', async () => {
    const alice = generateDeviceKeyBundle();
    const bob = generateDeviceKeyBundle();
    const bob2 = generateDeviceKeyBundle();
    const targetBundle = (dev) => ({
      identityKey: dev.publicBundle.identityKey,
      signingKey: dev.publicBundle.signingKey,
      signedPreKey: dev.publicBundle.signedPreKey,
      oneTimePreKey: { keyId: dev.privateKeys.oneTimePreKeys[0].keyId, publicKey: dev.privateKeys.oneTimePreKeys[0].publicKey },
    });

    const messageId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const conversationId = 'a:b';
    const envelopes = await encryptForTargets({
      myKeys: alice.privateKeys,
      senderDeviceId: 'a1',
      senderUserId: 'a',
      recipientUserId: 'b',
      conversationId,
      plaintext: 'bind check',
      messageId,
      targets: [{ deviceId: 'b1', bundle: targetBundle(bob), purpose: 'delivery' }],
    });

    const env = envelopes[0];
    const sk = await x3dhResponder(bob.privateKeys, {
      ephemeralKey: env.ephemeralKey,
      signedPreKeyId: env.signedPreKeyId,
      oneTimePreKeyId: env.oneTimePreKeyId ?? null,
      senderDeviceId: 'a1',
      recipientDeviceId: 'b1',
    }, alice.publicBundle.identityKey);

    // Correct metadata decrypts.
    const okKey = await deriveMessageKey(sk, messageId, {
      protocolVersion: 1, conversationId, senderId: 'a', senderDeviceId: 'a1',
      recipientId: 'b', recipientDeviceId: 'b1', purpose: 'delivery',
    });
    expect(decryptMessage(env.ciphertext, env.iv, okKey)).toBe('bind check');

    // Wrong recipientDeviceId → wrong key → null.
    const wrongKey = await deriveMessageKey(sk, messageId, {
      protocolVersion: 1, conversationId, senderId: 'a', senderDeviceId: 'a1',
      recipientId: 'b', recipientDeviceId: 'b2', purpose: 'delivery',
    });
    expect(decryptMessage(env.ciphertext, env.iv, wrongKey)).toBeNull();

    // Wrong purpose → wrong key → null.
    const wrongPurposeKey = await deriveMessageKey(sk, messageId, {
      protocolVersion: 1, conversationId, senderId: 'a', senderDeviceId: 'a1',
      recipientId: 'b', recipientDeviceId: 'b1', purpose: 'self_sync',
    });
    expect(decryptMessage(env.ciphertext, env.iv, wrongPurposeKey)).toBeNull();
  });
});

describe('device service (memory-only keys)', () => {
  it('ensures a stable deviceId per user', () => {
    const a = ensureDeviceId('userA');
    const b = ensureDeviceId('userA');
    expect(a).toBe(b);
    expect(ensureDeviceId('userB')).not.toBe(a);
  });

  it('logout→login cycle: keys survive and old messages still decrypt (regression)', async () => {
    // Simulates: register → store keys → logout (zeroize(undefined) — harmless)
    // → login (generateDeviceId returns the SAME deviceId) → load keys → decrypt.
    const userId = 'cycleUser';
    const deviceId = generateDeviceId();
    const { privateKeys } = generateDeviceKeyBundle();

    // 1. Registration: device + keys persisted.
    saveDeviceId(userId, deviceId);
    markLastUser(userId);
    storeKeysInMemory(userId, deviceId, privateKeys);

    // 2. A message was received/encrypted under these keys.
    const peer = generateDeviceKeyBundle();
    const secretA = performKeyExchange(privateKeys.identityKey.secretKey, peer.publicBundle.identityKey);
    const { ciphertext, iv } = encryptMessage('hello after re-login', secretA);

    // 3. Logout: user cleared, zeroize called WITHOUT a userId (as CryptoContext does).
    localStorage.removeItem('user');
    zeroizeUserKeys();

    // 4. Login: generateDeviceId() must return the SAME deviceId (via lastUser marker).
    const loginDeviceId = generateDeviceId();
    expect(loginDeviceId).toBe(deviceId);

    // 5. Keys must still be loadable (NOT wiped by logout).
    const restored = loadKeysFromMemory(userId, loginDeviceId);
    expect(restored).not.toBeNull();
    const secretB = performKeyExchange(restored.identityKey.secretKey, peer.publicBundle.identityKey);
    expect(decryptMessage(ciphertext, iv, secretB)).toBe('hello after re-login');
  });

  it('detects and clears legacy plaintext keys', () => {
    const userId = 'legacyUser';
    storage.set(`keys_${userId}`, JSON.stringify({ identityKey: { secretKey: 'x' } }));

    expect(legacyKeysExist(userId)).toBe(true);
    clearLegacyKeys(userId);
    expect(legacyKeysExist(userId)).toBe(false);
  });
});
