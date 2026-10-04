/**
 * Device identity + in-memory key storage.
 *
 * Phase 2 mandated architecture:
 * - Plaintext private keys exist ONLY in memory during a session. They are
 *   NEVER persisted to localStorage, sessionStorage, IndexedDB, caches or
 *   files. The only persistent copy is the server-side encrypted backup.
 * - The deviceId is a NON-SECRET random label (persisted so the browser keeps
 *   its device identity across sessions). Clearing browser data generates a new
 *   deviceId and re-registers.
 */

const DEVICE_KEY_PREFIX = 'kryptus_device_';
const LEGACY_KEYS_PREFIX = 'keys_';

// In-memory key store: userId -> { deviceId -> keys }.
// Keys are zeroized on relock/logout (see zeroizeUserKeys).
const memoryKeyStore = new Map(); // userId -> Map<deviceId, object>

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
 * Store private keys in memory for (userId, deviceId).
 * Never touches browser storage.
 */
export function storeKeysInMemory(userId, deviceId, keys) {
  if (!memoryKeyStore.has(userId)) memoryKeyStore.set(userId, new Map());
  memoryKeyStore.get(userId).set(deviceId, keys);
}

/**
 * Read private keys from memory for (userId, deviceId).
 * @returns {object|null}
 */
export function loadKeysFromMemory(userId, deviceId) {
  const byDevice = memoryKeyStore.get(userId);
  if (!byDevice) return null;
  return byDevice.get(deviceId) || null;
}

/**
 * Zeroize (overwrite then delete) a user's in-memory keys.
 * Called on relock / logout.
 */
export function zeroizeUserKeys(userId) {
  const byDevice = memoryKeyStore.get(userId);
  if (!byDevice) return;
  for (const [, keys] of byDevice) {
    try {
      // Best-effort overwrite of the string fields before dropping the refs.
      const flat = JSON.stringify(keys);
      // Touch the buffer so nothing lingers — practical JS zeroization is best-effort.
      for (const k of Object.keys(keys)) keys[k] = undefined;
      void flat;
    } catch (e) {
      /* best-effort */
    }
  }
  memoryKeyStore.delete(userId);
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
 * Called once a backup is established (so plaintext is never left at rest).
 */
export function clearLegacyKeys(userId) {
  try {
    localStorage.removeItem(`${LEGACY_KEYS_PREFIX}${userId}`);
  } catch (e) {
    /* best-effort */
  }
}

/**
 * Internal: list userId keys currently in the memory store.
 * Exposed for tests/debug only.
 */
export function _memoryKeyStore() {
  return memoryKeyStore;
}
