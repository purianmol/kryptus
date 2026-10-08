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
 * Prefers the most recently used per-user deviceId (so a partial storage clear
 * cannot cause a NEW deviceId that would orphan the stored private keys), then
 * falls back to the pending browser deviceId, else a fresh UUID.
 */
export function generateDeviceId() {
  // If we remember which user was last logged in, reuse THEIR deviceId so the
  // login deviceId always matches the one owning stored keys.
  const lastUser = localStorage.getItem('kryptus_last_user');
  if (lastUser) {
    const perUser = localStorage.getItem(`${DEVICE_KEY_PREFIX}${lastUser}`);
    if (perUser) return perUser;
  }
  const pending = localStorage.getItem('kryptus_pending_device');
  if (pending) return pending;
  const deviceId = globalThis.crypto.randomUUID();
  localStorage.setItem('kryptus_pending_device', deviceId);
  return deviceId;
}

/**
 * Remember the user that just logged in, so a later login on this browser reuses
 * their deviceId (and therefore their stored private keys).
 */
export function markLastUser(userId) {
  localStorage.setItem('kryptus_last_user', userId);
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
