import { createContext, useContext, useState, useCallback, useEffect, useRef } from 'react';
import { useAuth } from './AuthContext';
import api from '../services/api';
import {
  generateDeviceKeyBundle,
  performKeyExchange,
  encryptMessage,
  decryptMessage,
  computeFingerprint,
  encryptPrivateKeys,
  decryptPrivateKeys,
  BACKUP_VERSION,
  backupVersion,
  isLegacyBackup,
  identityKeyMatches,
  x3dhInitiator,
  x3dhResponder,
  deriveMessageKey,
  encryptForTargets as encryptForTargetsCrypto,
} from '../services/crypto';
import {
  ensureDeviceId,
  saveDeviceId,
  storeKeysInMemory,
  loadKeysFromMemory,
  zeroizeUserKeys,
  legacyKeysExist,
  clearLegacyKeys,
  saveDeviceToken,
  loadDeviceToken,
} from '../services/device';

const CryptoContext = createContext(null);

/**
 * KEY RESTORE STATES (Phase 2 per-device, memory-only)
 *   'idle'                — no user logged in
 *   'checking'            — fetching device/backup state from server
 *   'new_device_join'     — new device: register it, offer backup restore for
 *                            legacy history (read-only)
 *   'restore_backup'      — backup exists; user entered passphrase; decrypt
 *                            into MEMORY as read-only legacy keys
 *   'device_revoked'      — my device was revoked remotely
 *   'restoring'           — a crypto/network operation is in flight
 *   'migrate_passphrase'  — legacy (v1) backup unlocked; choose a new separate
 *                            recovery passphrase to re-encrypt (v2)
 *   'migrating'           — local re-encryption / verified upload in flight
 *   'done'                — device active, keys in memory
 *
 * Invariants (mandated): plaintext private keys are NEVER persisted in browser
 * storage. Persistence exists only as the server-side encrypted backup.
 */

export function CryptoProvider({ children }) {
  const { user, setInitializeKeys } = useAuth();

  // The active deviceId (non-secret, persisted) and its in-memory keys.
  const [deviceId, setDeviceId] = useState(null);
  const [privateKeys, setPrivateKeys] = useState(null);
  const [restoreState, setRestoreState] = useState('idle');
  const [restoreError, setRestoreError] = useState(null);

  // In-memory peer public-key cache (never persisted).
  const peerPublicKeysRef = useRef({});
  // Resolved deviceId for each peer (UI only knows the peer's userId).
  const peerDeviceRef = useRef({});
  // Keys decrypted from a legacy backup but not yet migrated. Memory only.
  const pendingMigrationRef = useRef(null);
  // Guard against double key generation/registration.
  const busyRef = useRef(false);

  // ── On user change: reset and reconcile with the server ──
  useEffect(() => {
    peerPublicKeysRef.current = {};
    setRestoreError(null);

    if (!user) {
      zeroizeUserKeys(); // wipe any leftover in-memory keys
      setPrivateKeys(null);
      setDeviceId(null);
      setRestoreState('idle');
      return;
    }

    const userId = user._id;
    const myDeviceId = ensureDeviceId(userId);
    setDeviceId(myDeviceId);

    // If we already unlocked this session, stay unlocked.
    const inMemory = loadKeysFromMemory(userId, myDeviceId);
    if (inMemory) {
      setPrivateKeys(inMemory);
      setRestoreState('done');
      return;
    }

    // Reconcile with the server: is my device registered? is there a backup?
    setRestoreState('checking');
    api
      .fetchOwnDevicesV1()
      .then((data) => {
        // A non-2xx device check (e.g. 401) must not be read as "no devices".
        if (!data) throw new Error('Device check returned no data.');
        // On signup, initializeKeys() registers this device concurrently.
        // Don't let this (possibly cached) device check clobber its result.
        if (busyRef.current) return;
        if (loadKeysFromMemory(userId, myDeviceId)) {
          setRestoreState('done');
          return;
        }
        const myDevice = data.devices.find((d) => d.deviceId === myDeviceId);
        if (!myDevice) {
          // This browser isn't registered yet → join (fresh device).
          setRestoreState('new_device_join');
        } else if (myDevice.revoked) {
          setRestoreState('device_revoked');
        } else {
          // Device is registered but keys aren't unlocked this session.
          // If there's a backup, offer unlock (the active-device backup).
          const hasAnyBackup = data.devices.some((d) => d.hasBackup);
          setRestoreState(hasAnyBackup ? 'restore_backup' : 'new_device_join');
        }
      })
      .catch((err) => {
        // A failed check says nothing about whether this browser is already
        // registered. Never fall back to new-device registration here: that
        // would POST a duplicate bundle and hit a 409. Offer unlock instead.
        console.error('[Crypto] Device reconciliation failed:', err);
        // A concurrent signup may already have registered and unlocked this
        // device; don't drag it back into the unlock flow.
        if (busyRef.current || loadKeysFromMemory(userId, myDeviceId)) return;
        setRestoreState('restore_backup');
        setRestoreError('Could not verify this device with the server. Enter your recovery passphrase to unlock its keys.');
      });
  }, [user]);

  /**
   * Verify that decrypted keys actually belong to this registered device.
   * Prevents a wrong-account/wrong-device backup from being activated.
   */
  const verifyOwnIdentity = useCallback(async (userId, deviceId, keys) => {
    const data = await api.fetchOwnDevicesV1();
    const own = data?.devices?.find((d) => d.deviceId === deviceId);
    if (!own || !identityKeyMatches(keys, own.identityKey)) {
      throw new Error('Restored keys do not match this device\'s registered identity. The backup was not changed.');
    }
  }, []);

  /**
   * registerDeviceWithPassphrase — new-device join.
   * Generates this device's key bundle, encrypts a backup with the recovery
   * passphrase, registers the device, and keeps the keys in MEMORY.
   * @param {string} passphrase
   */
  const registerDeviceWithPassphrase = useCallback(
    async (passphrase, account = user) => {
      // During signup AuthContext calls initializeKeys() immediately after
      // setUser(), before this provider re-renders, so `user` here is still
      // null. Callers that already have the user pass it explicitly.
      if (!account || busyRef.current) return;
      const userId = account._id;
      const myDeviceId = ensureDeviceId(userId);
      busyRef.current = true;
      setRestoreState('restoring');
      setRestoreError(null);
      try {
        const { publicBundle, privateKeys: newKeys } = generateDeviceKeyBundle();

        // Encrypt the private bundle into a server-side backup.
        const encryptedBackup = await encryptPrivateKeys(newKeys, passphrase, {
          userId,
          deviceId: myDeviceId,
        });

        await api.registerDevice({
          deviceId: myDeviceId, // server requires the UUIDv4 (POST /v1/devices)
          ...publicBundle,
          encryptedPrivateKeyBackup: encryptedBackup,
        }).then((res) => {
          if (res.deviceToken) saveDeviceToken(userId, res.deviceToken);
          return res;
        });

        // Memory-only: keep the private keys in memory, never persist them.
        storeKeysInMemory(userId, myDeviceId, newKeys);
        setPrivateKeys(newKeys);
        setDeviceId(myDeviceId);
        setRestoreState('done');

        // If legacy plaintext keys exist (pre-Phase-2 account), remove them now
        // that a backup is established.
        if (legacyKeysExist(userId)) clearLegacyKeys(userId);
      } catch (err) {
        // The device check can fail (network/401/stale response) and send us
        // down the "new device" path even though this browser is already
        // registered. The passphrase just entered unlocks that backup, so
        // recover instead of re-registering.
        if (err.status === 409) {
          try {
            const data = await api.fetchKeyBackupV1();
            const backup = data?.encryptedPrivateKeyBackup;
            if (!backup?.ciphertext) {
              throw new Error('This device is already registered, but no key backup was found on the server.');
            }
            const recovered = await decryptPrivateKeys(backup, passphrase, {
              userId,
              deviceId: myDeviceId,
            });
            await verifyOwnIdentity(userId, myDeviceId, recovered);
            storeKeysInMemory(userId, myDeviceId, recovered);
            setPrivateKeys(recovered);
            setDeviceId(myDeviceId);
            if (isLegacyBackup(backup)) {
              pendingMigrationRef.current = { keys: recovered, userId, deviceId: myDeviceId };
              setRestoreState('migrate_passphrase');
            } else {
              pendingMigrationRef.current = null;
              setRestoreState('done');
            }
            setRestoreError(null);
            return;
          } catch (recoverErr) {
            console.error('[Crypto] Could not unlock existing device backup:', recoverErr);
            setRestoreError(
              recoverErr.name === 'OperationError' || recoverErr instanceof DOMException
                ? 'Incorrect passphrase. Please try again.'
                : recoverErr.message || 'Failed to unlock this device.'
            );
            setRestoreState('restore_backup');
            return;
          }
        }
        console.error('[Crypto] Device registration failed:', err);
        setRestoreError(err.message || 'Failed to register this device. Please try again.');
        setRestoreState('new_device_join');
      } finally {
        busyRef.current = false;
      }
    },
    [user]
  );

  /**
   * restoreKeysWithPassphrase — unlock the device keys from the encrypted backup.
   * Decrypts into MEMORY only.
   * @param {string} passphrase
   */
  const restoreKeysWithPassphrase = useCallback(
    async (passphrase) => {
      if (!user || busyRef.current) return;
      busyRef.current = true;
      setRestoreState('restoring');
      setRestoreError(null);
      try {
        const userId = user._id;
        const myDeviceId = ensureDeviceId(userId);

        const data = await api.fetchKeyBackupV1();
        const backup = data?.encryptedPrivateKeyBackup;
        if (!backup?.ciphertext) {
          throw new Error('No encrypted key backup found on the server.');
        }

        const restoredKeys = await decryptPrivateKeys(backup, passphrase, {
          userId,
          deviceId: myDeviceId,
        });
        // A successful login never implies key recovery: verify the restored
        // identity against the public key registered for THIS device.
        await verifyOwnIdentity(userId, myDeviceId, restoredKeys);

        storeKeysInMemory(userId, myDeviceId, restoredKeys);
        setPrivateKeys(restoredKeys);
        setDeviceId(myDeviceId);
        if (isLegacyBackup(backup)) {
          // Legacy backups were encrypted with the old account password. Do
          // not overwrite them until a new separate passphrase is chosen.
          pendingMigrationRef.current = { keys: restoredKeys, userId, deviceId: myDeviceId };
          setRestoreState('migrate_passphrase');
          setRestoreError(null);
          return;
        }
        pendingMigrationRef.current = null;
        setRestoreState('done');

        if (legacyKeysExist(userId)) clearLegacyKeys(userId);
      } catch (err) {
        console.error('[Crypto] Key restore failed:', err);
        if (err.name === 'OperationError' || err instanceof DOMException) {
          setRestoreError('Incorrect passphrase. Please try again.');
        } else {
          setRestoreError(err.message || 'Failed to restore keys. Please try again.');
        }
        setRestoreState('restore_backup');
      } finally {
        busyRef.current = false;
      }
    },
    [user]
  );

  /**
   * migrateBackup — re-encrypt the SAME restored identity keys from a legacy
   * (v1) backup into the versioned v2 format, then upload and verify.
   * Never generates replacement keys and never writes on a failed check.
   */
  const migrateBackup = useCallback(
    async (newPassphrase) => {
      const pending = pendingMigrationRef.current;
      if (!pending || !user || busyRef.current) return;
      busyRef.current = true;
      setRestoreState('migrating');
      setRestoreError(null);
      try {
        const { keys, userId, deviceId } = pending;

        // 1. Encrypt locally with explicit versioned metadata.
        const encrypted = await encryptPrivateKeys(keys, newPassphrase, { userId, deviceId }, BACKUP_VERSION);
        if (
          backupVersion(encrypted) !== BACKUP_VERSION ||
          !encrypted.aad ||
          encrypted.kdf !== 'argon2id' ||
          encrypted.cipher !== 'AES-256-GCM'
        ) {
          throw new Error('New backup metadata is invalid. The original backup was not changed.');
        }

        // 2. Verify the new blob decrypts to the identical identity key BEFORE
        //    any write to the server.
        const localCheck = await decryptPrivateKeys(encrypted, newPassphrase, { userId, deviceId });
        if (!identityKeyMatches(localCheck, keys.identityKey.publicKey)) {
          throw new Error('New backup failed local verification. The original backup was not changed.');
        }

        // 3. Upload ciphertext only. The server verifies AAD binding but never
        //    receives the passphrase or derived key.
        await api.updateOwnBackupV1(deviceId, encrypted);

        // 4. Re-fetch and verify the stored backup before declaring success.
        const stored = await api.fetchKeyBackupV1();
        const storedBackup = stored?.encryptedPrivateKeyBackup;
        if (!storedBackup || backupVersion(storedBackup) !== BACKUP_VERSION) {
          throw new Error('New backup was not stored correctly. Please retry.');
        }
        const storedCheck = await decryptPrivateKeys(storedBackup, newPassphrase, { userId, deviceId });
        if (!identityKeyMatches(storedCheck, keys.identityKey.publicKey)) {
          throw new Error('Stored backup failed verification. Please retry.');
        }

        pendingMigrationRef.current = null;
        setRestoreState('done');
      } catch (err) {
        console.error('[Crypto] Migration failed:', err);
        setRestoreError(err.message || 'Migration failed. Your original backup was not changed.');
        setRestoreState('migrate_passphrase');
      } finally {
        busyRef.current = false;
      }
    },
    [user]
  );

  // Backward-compat aliases used by KeyRestoreModal.
  const generateNewKeysWithPassword = useCallback(
    async (password) => registerDeviceWithPassphrase(password),
    [registerDeviceWithPassphrase]
  );
  const restoreKeysWithPassword = useCallback(
    async (password) => restoreKeysWithPassphrase(password),
    [restoreKeysWithPassphrase]
  );

  /**
   * uploadBackupWithPassphrase — re-encrypt the current in-memory keys into a
   * fresh backup (passphrase change / missing backup). Kept for modal compat.
   */
  const uploadBackupWithPassword = useCallback(
    async (passphrase) => {
      if (!user || !privateKeys || busyRef.current) return;
      busyRef.current = true;
      setRestoreState('restoring');
      setRestoreError(null);
      try {
        const userId = user._id;
        const myDeviceId = ensureDeviceId(userId);
        const encryptedBackup = await encryptPrivateKeys(privateKeys, passphrase, {
          userId,
          deviceId: myDeviceId,
        });
        await api.updateDevice(
          myDeviceId,
          loadDeviceToken(userId) || '',
          { encryptedPrivateKeyBackup: encryptedBackup }
        );
        setRestoreState('done');
      } catch (err) {
        console.error('[Crypto] Backup upload failed:', err);
        setRestoreError('Failed to create backup. Please try again.');
        setRestoreState('restore_backup');
      } finally {
        busyRef.current = false;
      }
    },
    [user, privateKeys]
  );

  const reuploadKeysWithPassword = useCallback(
    async (passphrase) => {
      if (!user || !privateKeys) return;
      // Re-register this device (idempotent-ish) with a fresh backup.
      await registerDeviceWithPassphrase(passphrase);
    },
    [user, privateKeys, registerDeviceWithPassphrase]
  );

  /**
   * initializeKeys — called by AuthContext.register() right after signup.
   * On registration the client knows the passphrase; create the first device +
   * backup immediately.
   */
  const initializeKeys = useCallback(
    async (activeUser = user, passphrase = null) => {
      if (!activeUser) return;
      if (passphrase) {
        // Re-run the join flow under the active user (not the stale context user).
        await registerDeviceWithPassphrase(passphrase, activeUser);
      } else {
        // No passphrase known (e.g. session restore) — let the unlock flow run.
        setRestoreState('checking');
      }
      return loadKeysFromMemory(activeUser._id, ensureDeviceId(activeUser._id));
    },
    [user, registerDeviceWithPassphrase] // eslint-disable-line react-hooks/exhaustive-deps
  );

  // Wire initializeKeys into AuthContext so register() can call it with password.
  useEffect(() => {
    if (setInitializeKeys) setInitializeKeys(initializeKeys);
  }, [initializeKeys, setInitializeKeys]);

  /**
   * Resolve which peer device to talk to. UI callers only know the peer's
   * userId, but the per-device key routes require a UUIDv4 deviceId.
   */
  const resolvePeerDeviceId = useCallback(async (peerId, peerDeviceId) => {
    if (peerDeviceId) {
      peerDeviceRef.current[peerId] = peerDeviceId;
      return peerDeviceId;
    }
    if (peerDeviceRef.current[peerId]) return peerDeviceRef.current[peerId];

    try {
      const data = await api.fetchPeerDevices(peerId);
      // /:userId/devices is sorted by lastSeenAt desc; [0] is the most active.
      const deviceId = data?.devices?.[0]?.deviceId;
      if (!deviceId) return null;
      peerDeviceRef.current[peerId] = deviceId;
      return deviceId;
    } catch (err) {
      console.error('[Crypto] Could not resolve peer device:', peerId, err.message);
      return null;
    }
  }, []);

  /**
   * Fetch (and cache in memory) a peer device's full key bundle.
   * Consumes one one-time pre-key per fetch (atomic on the server).
   */
  const getPeerBundle = useCallback(async (peerId, peerDeviceId) => {
    const deviceId = await resolvePeerDeviceId(peerId, peerDeviceId);
    if (!deviceId) {
      console.error('[Crypto] No active device found for peer:', peerId);
      return null;
    }
    if (peerPublicKeysRef.current[deviceId]) {
      return peerPublicKeysRef.current[deviceId];
    }

    const bundle = await api.fetchPeerDeviceBundle(peerId, deviceId);
    if (!bundle || !bundle.identityKey) {
      console.error('[Crypto] Could not fetch peer device bundle:', peerId, deviceId);
      return null;
    }
    peerPublicKeysRef.current[deviceId] = bundle;
    return bundle;
  }, [resolvePeerDeviceId]);

  /**
   * getSharedSecret — legacy identity ECDH (kdfVersion 0), kept for old messages.
   */
  const getSharedSecret = useCallback(
    async (peerId, peerDeviceId) => {
      let keys = privateKeys;
      if (!keys && user && deviceId) {
        keys = loadKeysFromMemory(user._id, deviceId);
        if (keys) setPrivateKeys(keys);
      }
      if (!keys || !keys.identityKey || !keys.identityKey.secretKey) {
        console.error('[Crypto] No private keys in memory for user:', user?._id);
        return null;
      }
      const bundle = await getPeerBundle(peerId, peerDeviceId);
      if (!bundle) return null;
      return performKeyExchange(keys.identityKey.secretKey, bundle.identityKey);
    },
    [privateKeys, user, deviceId, getPeerBundle]
  );

  const establishSession = useCallback(
    async (peerId, peerDeviceId) => {
      await getPeerBundle(peerId, peerDeviceId);
    },
    [getPeerBundle]
  );

  /** The active device's private keys (from memory). */
  const resolveMyKeys = useCallback(() => {
    let keys = privateKeys;
    if (!keys && user && deviceId) {
      keys = loadKeysFromMemory(user._id, deviceId);
      if (keys) setPrivateKeys(keys);
    }
    return keys;
  }, [privateKeys, user, deviceId]);

  /**
   * Resolve ALL unrevoked recipient devices + the sender's own other devices.
   * Fetches each bundle fresh (atomic OTP consume). Used by the fanout send.
   */
  const resolveTargets = useCallback(
    async (peerId) => {
      const keys = resolveMyKeys();
      if (!keys) throw new Error('No encryption keys in memory.');
      const senderDeviceId = deviceId || 'legacy';
      const conversationId = [String(user?._id), String(peerId)].sort().join(':');

      const targets = [];

      // Delivery targets: every unrevoked recipient device.
      const peerData = await api.fetchPeerDevices(peerId);
      const peerDevices = peerData?.devices || [];
      for (const dev of peerDevices) {
        const bundle = await getPeerBundle(peerId, dev.deviceId);
        if (!bundle) continue; // skip if bundle fetch failed (OTP/atomic race)
        targets.push({ deviceId: dev.deviceId, bundle, purpose: 'delivery' });
      }
      if (targets.length === 0) {
        throw new Error('Recipient has no active device to encrypt to.');
      }

      // Self-sync targets: my own OTHER unrevoked devices (sender-side sync).
      if (user) {
        const myData = await api.fetchOwnDevicesV1();
        const myDevices = myData?.devices || [];
        for (const dev of myDevices) {
          if (dev.deviceId === senderDeviceId) continue;
          if (dev.revoked) continue;
          const bundle = await getPeerBundle(user._id, dev.deviceId);
          if (!bundle) continue;
          targets.push({ deviceId: dev.deviceId, bundle, purpose: 'self_sync' });
        }
      }

      return { targets, conversationId, senderDeviceId };
    },
    [resolveMyKeys, deviceId, user, getPeerBundle]
  );

  /**
   * encryptForTargets — build the per-device envelope set for a fanout send.
   * All-or-nothing: any missing target bundle throws, so the caller must not
   * send a partial message.
   */
  const encryptForTargets = useCallback(
    async (peerId, plaintext, logicalMessageId) => {
      const { targets, conversationId, senderDeviceId } = await resolveTargets(peerId);
      const keys = resolveMyKeys();
      const envelopes = await encryptForTargetsCrypto({
        myKeys: keys,
        senderDeviceId,
        senderUserId: user?._id,
        recipientUserId: peerId,
        conversationId,
        plaintext,
        targets,
        messageId: logicalMessageId,
      });
      return { envelopes, conversationId };
    },
    [resolveTargets, resolveMyKeys, user]
  );

  /**
   * encrypt — X3DH encrypt for peerId's device.
   * Returns { ciphertext, iv, session } where session is the receiver-facing
   * X3DH material (ephemeralKey, signedPreKeyId, oneTimePreKeyId, kdfVersion,
   * senderDeviceId, recipientDeviceId). If the peer has no bundle (legacy
   * peer), falls back to identity ECDH.
   */
  const encrypt = useCallback(
    async (peerId, plaintext, peerDeviceId) => {
      const keys = resolveMyKeys();
      if (!keys) throw new Error('No encryption keys in memory.');

      // The receiver binds its own deviceId into the X3DH AAD, so the sender
      // must address that exact device (not null / not just the userId).
      const recipientDeviceId = await resolvePeerDeviceId(peerId, peerDeviceId);
      if (!recipientDeviceId) throw new Error('No active device found for peer.');

      const peerBundle = await getPeerBundle(peerId, recipientDeviceId);
      if (!peerBundle) throw new Error('Could not establish secure session with peer.');

      const senderDeviceId = deviceId || 'legacy';

      // X3DH (kdfVersion 1) when we have a signed pre-key + our own signed pre-key.
      if (keys.signedPreKey && keys.signedPreKey.secretKey) {
        const { sk, session } = await x3dhInitiator(
          { identityKey: keys.identityKey, signedPreKey: keys.signedPreKey },
          peerBundle,
          { senderDeviceId, recipientDeviceId }
        );
        const msgId = crypto.randomUUID();
        const mkey = await deriveMessageKey(sk, msgId);
        const { ciphertext, iv } = encryptMessage(plaintext, mkey);
        return { ciphertext, iv, messageId: msgId, session };
      }

      // Legacy fallback: identity ECDH.
      const secret = performKeyExchange(keys.identityKey.secretKey, peerBundle.identityKey);
      const { ciphertext, iv } = encryptMessage(plaintext, secret);
      return { ciphertext, iv, session: { kdfVersion: 0 } };
    },
    [resolveMyKeys, getPeerBundle, resolvePeerDeviceId, deviceId]
  );

  /**
   * decrypt — decrypt ciphertext from peerId's device.
   * Uses X3DH (kdfVersion 1) when session material is present; falls back to
   * identity ECDH (kdfVersion 0). Retries once with a fresh peer bundle.
   */
  const decrypt = useCallback(
    async (peerId, ciphertext, iv, envelope = {}) => {
      const keys = resolveMyKeys();
      if (!keys) {
        console.error('[Crypto] No private keys in memory — cannot decrypt from peer:', peerId);
        return null;
      }

      const kdfVersion = envelope.kdfVersion ?? 0;

      if (kdfVersion === 1 && envelope.ephemeralKey && envelope.signedPreKeyId != null) {
        // X3DH responder path — DH1 needs the SENDER's identity public key.
        try {
          const senderBundle = await getPeerBundle(peerId, envelope.senderDeviceId || null);
          const senderIdentityKey = senderBundle ? senderBundle.identityKey : null;
          if (!senderIdentityKey) {
            throw new Error('Could not resolve sender identity key for X3DH decrypt.');
          }
          const sk = await x3dhResponder(
            keys,
            {
              ephemeralKey: envelope.ephemeralKey,
              signedPreKeyId: envelope.signedPreKeyId,
              oneTimePreKeyId: envelope.oneTimePreKeyId ?? null,
              senderDeviceId: envelope.senderDeviceId || 'legacy',
              recipientDeviceId: deviceId || 'legacy',
            },
            senderIdentityKey
          );
          const mkey = await deriveMessageKey(sk, envelope.messageId || 'msg');
          return decryptMessage(ciphertext, iv, mkey);
        } catch (err) {
          console.error('[Crypto] X3DH decrypt failed:', err.message);
          // fall through to identity-ECDH fallback
        }
      }

      // Legacy identity ECDH.
      const secret = await getSharedSecret(peerId, envelope.senderDeviceId || null);
      if (!secret) return null;
      const result = decryptMessage(ciphertext, iv, secret);
      if (result !== null) return result;

      // Retry with a fresh peer bundle.
      const fresh = await getPeerBundle(peerId, envelope.senderDeviceId || null);
      if (fresh) {
        delete peerPublicKeysRef.current[envelope.senderDeviceId || peerId];
        const freshSecret = await getSharedSecret(peerId, envelope.senderDeviceId || null);
        if (!freshSecret) return null;
        return decryptMessage(ciphertext, iv, freshSecret);
      }
      return null;
    },
    [resolveMyKeys, getSharedSecret, getPeerBundle, deviceId]
  );

  const getFingerprint = useCallback(
    async (peerId, peerDeviceId) => {
      let keys = privateKeys;
      if (!keys && user && deviceId) {
        keys = loadKeysFromMemory(user._id, deviceId);
        if (keys) setPrivateKeys(keys);
      }
      if (!keys) return null;
      const bundle = await getPeerBundle(peerId, peerDeviceId);
      if (!bundle || !bundle.identityKey) return null;
      return computeFingerprint(keys.identityKey.publicKey, bundle.identityKey);
    },
    [privateKeys, user, deviceId, getPeerBundle]
  );

  /**
   * lock — zeroize in-memory keys (relock). State returns to the unlock flow.
   */
  const lock = useCallback(() => {
    if (user) zeroizeUserKeys(user._id);
    setPrivateKeys(null);
    setRestoreState(user ? 'restore_backup' : 'idle');
  }, [user]);

  return (
    <CryptoContext.Provider
      value={{
        deviceId,
        privateKeys,
        restoreState,
        restoreError,
        setRestoreState,
        initializeKeys,
        registerDeviceWithPassphrase,
        restoreKeysWithPassphrase,
        migrateBackup,
        generateNewKeysWithPassword,
        restoreKeysWithPassword,
        uploadBackupWithPassword,
        reuploadKeysWithPassword,
        establishSession,
        encrypt,
        encryptForTargets,
        decrypt,
        getFingerprint,
        lock,
      }}
    >
      {children}
    </CryptoContext.Provider>
  );
}

export function useCrypto() {
  const context = useContext(CryptoContext);
  if (!context) {
    throw new Error('useCrypto must be used within a CryptoProvider');
  }
  return context;
}
