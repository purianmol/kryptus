/**
 * Shared validation for public key-bundle fields.
 * Used by both the legacy `/api/keys/upload` route and the Phase 1
 * `/api/v1/devices` registration route so behavior stays identical.
 */

const is32ByteBase64 = (b64) => {
  if (typeof b64 !== 'string') return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return false;
  try {
    return Buffer.from(b64, 'base64').length === 32;
  } catch {
    return false;
  }
};

const isSignature = (sig) => {
  if (typeof sig !== 'string') return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig)) return false;
  try {
    const len = Buffer.from(sig, 'base64').length;
    return len > 0 && len <= 64;
  } catch {
    return false;
  }
};

const isUuid = (s) =>
  typeof s === 'string' &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(s);

const MAX_ONE_TIME_PRE_KEYS = 20;

/**
 * Validate a full key bundle (identity + signed pre-key + one-time pre-keys).
 * Returns { error } on failure, or null when valid.
 *
 * @param {{ identityKey: string, signedPreKey: object, oneTimePreKeys: Array }} bundle
 * @returns {string|null}
 */
function validateKeyBundle({ identityKey, signedPreKey, oneTimePreKeys }) {
  if (!identityKey || !signedPreKey || !oneTimePreKeys) {
    return 'identityKey, signedPreKey, and oneTimePreKeys are required.';
  }
  if (!signedPreKey.keyId || !signedPreKey.publicKey || !signedPreKey.signature) {
    return 'signedPreKey must include keyId, publicKey, and signature.';
  }
  if (!Array.isArray(oneTimePreKeys) || oneTimePreKeys.length === 0) {
    return 'oneTimePreKeys must be a non-empty array.';
  }
  if (oneTimePreKeys.length > MAX_ONE_TIME_PRE_KEYS) {
    return `oneTimePreKeys must not exceed ${MAX_ONE_TIME_PRE_KEYS} keys per batch.`;
  }
  if (!is32ByteBase64(identityKey)) {
    return 'identityKey must be a base64-encoded 32-byte key.';
  }
  if (!is32ByteBase64(signedPreKey.publicKey)) {
    return 'signedPreKey.publicKey must be a base64-encoded 32-byte key.';
  }
  if (!isSignature(signedPreKey.signature)) {
    return 'signedPreKey.signature must be base64 and ≤ 64 bytes.';
  }

  const seenKeyIds = new Set();
  for (const k of oneTimePreKeys) {
    if (!Number.isInteger(k.keyId) || k.keyId <= 0) {
      return 'oneTimePreKeys entries must have a positive integer keyId.';
    }
    if (seenKeyIds.has(k.keyId)) {
      return `Duplicate one-time pre-key keyId: ${k.keyId}.`;
    }
    seenKeyIds.add(k.keyId);
    if (!is32ByteBase64(k.publicKey)) {
      return 'oneTimePreKeys publicKey must be base64-encoded 32 bytes.';
    }
  }
  return null;
}

/**
 * Validate an encrypted private-key backup object.
 * Returns an error string, or null when valid.
 */
function validateEncryptedBackup({ ciphertext, iv, salt } = {}) {
  if (!ciphertext || !iv || !salt) {
    return 'encryptedPrivateKeyBackup must include ciphertext, iv, and salt.';
  }
  try {
    if (Buffer.from(salt, 'base64').length !== 16) {
      return 'encryptedPrivateKeyBackup.salt must be 16 bytes.';
    }
    if (Buffer.from(iv, 'base64').length !== 12) {
      return 'encryptedPrivateKeyBackup.iv must be 12 bytes.';
    }
    if (typeof ciphertext !== 'string' || ciphertext.length === 0) {
      return 'encryptedPrivateKeyBackup.ciphertext must be a non-empty string.';
    }
  } catch {
    return 'encryptedPrivateKeyBackup fields must be valid base64.';
  }
  return null;
}

module.exports = {
  is32ByteBase64,
  isSignature,
  isUuid,
  MAX_ONE_TIME_PRE_KEYS,
  validateKeyBundle,
  validateEncryptedBackup,
};
