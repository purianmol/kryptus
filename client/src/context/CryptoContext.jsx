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
        if (!data) return;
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
        console.error('[Crypto] Device reconciliation failed:', err);
        // Don't hard-block; allow re-join (the device may be freshly registered).
        setRestoreState('new_device_join');
      });
  }, [user]);

  /**
   * registerDeviceWithPassphrase — new-device join.
   * Generates this device's key bundle, encrypts a backup with the recovery
   * passphrase, registers the device, and keeps the keys in MEMORY.
   * @param {string} passphrase
   */
  const registerDeviceWithPassphrase = useCallback(
    async (passphrase) => {
      if (!user || busyRef.current) return;
      busyRef.current = true;
      setRestoreState('restoring');
      setRestoreError(null);
      try {
        const userId = user._id;
        const myDeviceId = ensureDeviceId(userId);

        const { publicBundle, privateKeys: newKeys } = generateDeviceKeyBundle();

        // Encrypt the private bundle into a server-side backup.
        const encryptedBackup = await encryptPrivateKeys(newKeys, passphrase, {
          userId,
          deviceId: myDeviceId,
        });

        await api.registerDevice({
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

        // Try the device's own backup first; fall back to any account backup.
        const data = await api.fetchKeyBackupV1();
        if (!data || !data.encryptedPrivateKeyBackup || !data.encryptedPrivateKeyBackup.ciphertext) {
          throw new Error('No encrypted key backup found on the server.');
        }

        const restoredKeys = await decryptPrivateKeys(data.encryptedPrivateKeyBackup, passphrase, {
          userId,
          deviceId: myDeviceId,
        });

        storeKeysInMemory(userId, myDeviceId, restoredKeys);
        setPrivateKeys(restoredKeys);
        setDeviceId(myDeviceId);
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
        // Re-run the join flow under the active user.
        await registerDeviceWithPassphrase(passphrase);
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
   * getPeerPublicKey — fetch (and cache in memory) a peer device's identity key.
   * Uses the v1 keys routes so we can address per-device.
   */
  const getPeerPublicKey = useCallback(
    async (peerId, peerDeviceId) => {
      if (peerDeviceId && peerPublicKeysRef.current[peerDeviceId]) {
        return peerPublicKeysRef.current[peerDeviceId];
      }

      if (peerDeviceId) {
        const bundle = await api.fetchPeerDeviceBundle(peerId, peerDeviceId);
        if (!bundle || !bundle.identityKey) return null;
        peerPublicKeysRef.current[peerDeviceId] = bundle.identityKey;
        return bundle.identityKey;
      }

      // Fallback (no deviceId): pick the peer's most recently used device.
      const list = await api.fetchPeerDevices(peerId);
      if (!list || !list.devices || list.devices.length === 0) return null;
      const chosen = list.devices[0];
      peerPublicKeysRef.current[chosen.deviceId] = chosen.identityKey;
      return chosen.identityKey;
    },
    []
  );

  /**
   * getSharedSecret — derive the shared secret from (myDevice secret + peer public).
   * Identity ECDH for Phase 2; X3DH lands in Phase 4.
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
      const peerPub = await getPeerPublicKey(peerId, peerDeviceId);
      if (!peerPub) return null;
      return performKeyExchange(keys.identityKey.secretKey, peerPub);
    },
    [privateKeys, user, deviceId, getPeerPublicKey]
  );

  const establishSession = useCallback(
    async (peerId, peerDeviceId) => {
      await getPeerPublicKey(peerId, peerDeviceId);
    },
    [getPeerPublicKey]
  );

  /** encrypt — encrypt plaintext for peerId using the derived shared secret. */
  const encrypt = useCallback(
    async (peerId, plaintext, peerDeviceId) => {
      const secret = await getSharedSecret(peerId, peerDeviceId);
      if (!secret) throw new Error('Could not establish secure session with peer.');
      return encryptMessage(plaintext, secret);
    },
    [getSharedSecret]
  );

  /** decrypt — decrypt ciphertext from peerId; retries with a fresh key once. */
  const decrypt = useCallback(
    async (peerId, ciphertext, iv, peerDeviceId) => {
      const secret = await getSharedSecret(peerId, peerDeviceId);
      if (!secret) {
        console.error('[Crypto] No shared secret — cannot decrypt from peer:', peerId);
        return null;
      }
      const result = decryptMessage(ciphertext, iv, secret);
      if (result !== null) return result;

      // Retry with a fresh peer key (peer may have rotated).
      if (peerDeviceId) delete peerPublicKeysRef.current[peerDeviceId];
      const freshSecret = await getSharedSecret(peerId, peerDeviceId);
      if (!freshSecret) return null;
      return decryptMessage(ciphertext, iv, freshSecret);
    },
    [getSharedSecret]
  );

  const getFingerprint = useCallback(
    async (peerId, peerDeviceId) => {
      let keys = privateKeys;
      if (!keys && user && deviceId) {
        keys = loadKeysFromMemory(user._id, deviceId);
        if (keys) setPrivateKeys(keys);
      }
      if (!keys) return null;
      const peerPub = await getPeerPublicKey(peerId, peerDeviceId);
      if (!peerPub) return null;
      return computeFingerprint(keys.identityKey.publicKey, peerPub);
    },
    [privateKeys, user, deviceId, getPeerPublicKey]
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
        initializeKeys,
        registerDeviceWithPassphrase,
        restoreKeysWithPassphrase,
        generateNewKeysWithPassword,
        restoreKeysWithPassword,
        uploadBackupWithPassword,
        reuploadKeysWithPassword,
        establishSession,
        encrypt,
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
