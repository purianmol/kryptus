/**
 * Device identity + key storage.
 *
 * Plan (user request): private keys ARE persisted in browser storage so the
 * recovery passphrase is only prompted on a NEW device login (or cleared
 * storage). The server-side encrypted backup remains the recovery mechanism for
 * new devices. The deviceId is a NON-SECRET random label (persisted).
 */

const DEVICE_KEY_PREFIX = 'kryptus_device_';
const LEGACY_KEYS_PREFIX = 'keys_';

/**
 * Ensure this browser has a stable deviceId for the user.
 * Returns the existing id or generates + persists a UUIDv4.
 * @param {string} userId
 * @returns {string}
 */
export function ensureDeviceId(userId) {
  const key = `${DEVICE_KEY_PREFIX}${userId}`;
  let deviceId = localStorage.getItem(key);
  if (!deviceId) {
    deviceId = globalThis.crypto.randomUUID();
    localStorage.setItem(key, deviceId);
  }
  return deviceId;
}

/**
 * Generate (or reuse) the current browser's deviceId for auth calls.
 * Persisted under a temp key; written to the userId-scoped key on success.
 */
export function generateDeviceId() {
  const key = 'kryptus_pending_device';
  let deviceId = localStorage.getItem(key);
  if (!deviceId) {
    deviceId = globalThis.crypto.randomUUID();
    localStorage.setItem(key, deviceId);
  }
  return deviceId;
}

/**
 * Store the device's capability token (returned once at registration).
 * This is NOT key material — it authorizes device PATCH (pre-key/backup refill).
 * Persisted so the device can update its own backup without re-registering.
 */
export function saveDeviceToken(userId, deviceToken) {
  localStorage.setItem(`${DEVICE_KEY_PREFIX}${userId}_token`, deviceToken);
}

export function loadDeviceToken(userId) {
  try {
    return localStorage.getItem(`${DEVICE_KEY_PREFIX}${userId}_token`);
  } catch {
    return null;
  }
}

/**
 * Persist the deviceId explicitly (after first registration).
 */
export function saveDeviceId(userId, deviceId) {
  localStorage.setItem(`${DEVICE_KEY_PREFIX}${userId}`, deviceId);
}

/**
 * Store private keys for (userId, deviceId).
 * Plan change (user request): keys are persisted in browser storage so recovery
 * is only prompted on a NEW device login, not every session.
 */
export function storeKeysInMemory(userId, deviceId, keys) {
  try {
    localStorage.setItem(`keys_${userId}_${deviceId}`, JSON.stringify(keys));
  } catch (e) {
    console.error('[device] Failed to persist keys:', e);
  }
}

/**
 * Read private keys for (userId, deviceId) from browser storage.
 * @returns {object|null}
 */
export function loadKeysFromMemory(userId, deviceId) {
  try {
    const raw = localStorage.getItem(`keys_${userId}_${deviceId}`);
    return raw ? JSON.parse(raw) : null;
  } catch (e) {
    return null;
  }
}

/**
 * Remove persisted keys for a user (logout / relock). Browser storage is the
 * persistence layer now; this clears the stored copy.
 */
export function zeroizeUserKeys(userId) {
  try {
    // Remove all keys_<userId>_* entries.
    const toRemove = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith(`keys_${userId}_`)) toRemove.push(k);
    }
    toRemove.forEach((k) => localStorage.removeItem(k));
  } catch (e) {
    /* best-effort */
  }
}

/**
 * True when legacy plaintext keys exist for this user in localStorage
 * (pre-Phase-2 accounts). Those were written by the old crypto.js helpers.
 * Used to prompt migration (see CryptoContext).
 */
export function legacyKeysExist(userId) {
  try {
    return localStorage.getItem(`${LEGACY_KEYS_PREFIX}${userId}`) !== null;
  } catch {
    return false;
  }
}

/**
 * Remove legacy plaintext keys from localStorage if present.
 * (Kept for compatibility with pre-persistence accounts.)
 */
export function clearLegacyKeys(userId) {
  try {
    localStorage.removeItem(`${LEGACY_KEYS_PREFIX}${userId}`);
  } catch (e) {
    /* best-effort */
  }
}
