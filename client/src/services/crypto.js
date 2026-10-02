import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { argon2id } from '@noble/hashes/argon2.js';

/**
 * Crypto Service — Client-side E2EE operations using tweetnacl.
 *
 * Implements:
 * - Identity key pair generation (Curve25519)
 * - Ed25519 signing key (signs the signed pre-key — Phase 4 verification)
 * - Signed pre-key + one-time pre-key generation
 * - Shared secret derivation (identity ECDH in Phase 0; X3DH lands in Phase 4)
 * - Message encryption/decryption (XSalsa20-Poly1305 AEAD)
 * - Safety number / fingerprint computation
 * - Argon2id recovery-key derivation (backup encryption)
 *
 * KEY STORAGE (Phase 2 mandate): plaintext private keys are MEMORY-ONLY.
 * Persistence exists only as the server-side encrypted backup. See services/device.js.
 */

const PREKEY_COUNT = 10;

// ── Versioned private-key backup format ──
// v1: backups created when the account password doubled as the recovery key.
// v2: separate recovery passphrase, with explicit KDF/cipher metadata.
export const BACKUP_VERSION = 2;
export const LEGACY_BACKUP_VERSION = 1;
const AAD_PREFIX_V1 = 'kryptus-backup-v1|';
const AAD_PREFIX_V2 = 'kryptus-backup-v2|';
// Algorithms and parameters are unchanged from v1. Never modify these.
const KDF_PARAMS = Object.freeze({ t: 3, m: 64 * 1024, p: 2 });

export function backupVersion(backup) {
  return backup && backup.version === BACKUP_VERSION ? BACKUP_VERSION : LEGACY_BACKUP_VERSION;
}

export function isLegacyBackup(backup) {
  return backupVersion(backup) === LEGACY_BACKUP_VERSION;
}

function aadForVersion(version, userId, deviceId) {
  const prefix = version === BACKUP_VERSION ? AAD_PREFIX_V2 : AAD_PREFIX_V1;
  return new TextEncoder().encode(`${prefix}${userId || ''}|${deviceId || ''}`);
}

/** Verify decrypted keys belong to the registered device identity. */
export function identityKeyMatches(restoredKeys, registeredIdentityKeyBase64) {
  return !!restoredKeys?.identityKey?.publicKey &&
    restoredKeys.identityKey.publicKey === registeredIdentityKeyBase64;
}

/**
 * Browser-safe Base64 helpers. Uses atob/btoa (available in browsers and
 * modern Node) and never touches Node's Buffer API.
 */
export function toBase64(bytes) {
  return globalThis.btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

export function fromBase64(base64) {
  return Uint8Array.from(globalThis.atob(base64), (c) => c.charCodeAt(0));
}

/** Constant-shape byte comparison (the compared AAD is not secret). */
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

// ── Key Generation ──

/**
 * Generate a new Curve25519 identity key pair.
 * Returns { publicKey, secretKey } as base64 strings.
 */
export function generateIdentityKeyPair() {
  const keyPair = nacl.box.keyPair();
  return {
    publicKey: naclUtil.encodeBase64(keyPair.publicKey),
    secretKey: naclUtil.encodeBase64(keyPair.secretKey),
  };
}

/**
 * Generate an Ed25519 signing key pair (verifies signed pre-keys).
 * The verification key is published in the device bundle as `signingKey`;
 * the secret signing key never leaves the device.
 */
export function generateSigningKeyPair() {
  const keyPair = nacl.sign.keyPair();
  return {
    publicKey: naclUtil.encodeBase64(keyPair.publicKey),
    secretKey: naclUtil.encodeBase64(keyPair.secretKey),
  };
}

/**
 * Sign bytes with an Ed25519 secret signing key.
 * @param {Uint8Array} msg
 * @param {string} signingSecretBase64
 * @returns {string} base64 signature
 */
export function signWithSigningKey(msg, signingSecretBase64) {
  const sig = nacl.sign.detached(msg, naclUtil.decodeBase64(signingSecretBase64));
  return naclUtil.encodeBase64(sig);
}

/**
 * Generate a signed pre-key (X25519) signed by the Ed25519 signing key.
 * Replaces the old "hash as signature" placeholder with a real Ed25519
 * signature over the pre-key public key bytes.
 */
export function generateSignedPreKey(keyId, signingSecretBase64) {
  const keyPair = nacl.box.keyPair();
  const publicKeyBytes = keyPair.publicKey;
  const signature = signWithSigningKey(publicKeyBytes, signingSecretBase64);
  return {
    keyId,
    publicKey: naclUtil.encodeBase64(publicKeyBytes),
    secretKey: naclUtil.encodeBase64(keyPair.secretKey),
    signature,
  };
}

/**
 * Generate a batch of one-time pre-keys.
 */
export function generateOneTimePreKeys(startKeyId, count = PREKEY_COUNT) {
  const keys = [];
  for (let i = 0; i < count; i++) {
    const keyPair = nacl.box.keyPair();
    keys.push({
      keyId: startKeyId + i,
      publicKey: naclUtil.encodeBase64(keyPair.publicKey),
      secretKey: naclUtil.encodeBase64(keyPair.secretKey),
    });
  }
  return keys;
}

/**
 * Generate a full per-device key bundle.
 * Returns { publicBundle (for the server), privateKeys (MEMORY-ONLY) }.
 */
export function generateDeviceKeyBundle() {
  const identity = generateIdentityKeyPair();
  const signing = generateSigningKeyPair();
  const signedPreKey = generateSignedPreKey(1, signing.secretKey);
  const oneTimePreKeys = generateOneTimePreKeys(1);

  return {
    publicBundle: {
      identityKey: identity.publicKey,
      signingKey: signing.publicKey,
      signedPreKey: {
        keyId: signedPreKey.keyId,
        publicKey: signedPreKey.publicKey,
        signature: signedPreKey.signature,
      },
      oneTimePreKeys: oneTimePreKeys.map((k) => ({
        keyId: k.keyId,
        publicKey: k.publicKey,
      })),
    },
    privateKeys: {
      identityKey: identity,
      signingKey: signing,
      signedPreKey,
      oneTimePreKeys,
    },
  };
}

// Backward-compat alias: registration flow used generateFullKeyBundle().
export { generateDeviceKeyBundle as generateFullKeyBundle };

/**
 * Identity ECDH (kdfVersion 0 / legacy, and fingerprint checks).
 * Returns the static shared secret from two identity keys.
 */
export function performKeyExchange(myIdentitySecretKey, theirIdentityPublicKey) {
  return naclUtil.encodeBase64(ecdh(theirIdentityPublicKey, myIdentitySecretKey));
}

// ── X3DH Key Exchange (formal Signal spec; per-device) ──

const X3DH_INFO_PREFIX = 'Kryptus-X3DH-v1|';
const MSG_INFO_PREFIX = 'Kryptus-msg-v1|';

/**
 * HKDF-SHA256 via WebCrypto. Returns `length` bytes as a Uint8Array.
 * @param {Uint8Array} ikm
 * @param {Uint8Array} salt
 * @param {Uint8Array} info
 * @param {number} [length=32]
 */
export async function hkdfSha256(ikm, salt, info, length = 32) {
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw',
    ikm,
    { name: 'HKDF' },
    false,
    ['deriveBits']
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    keyMaterial,
    length * 8
  );
  return new Uint8Array(bits);
}

/**
 * X25519 ECDH via tweetnacl's box.before. Returns 32 bytes.
 */
function ecdh(theirPublicB64, mySecretB64) {
  return nacl.box.before(
    naclUtil.decodeBase64(theirPublicB64),
    naclUtil.decodeBase64(mySecretB64)
  );
}

/**
 * Derive the X3DH session key SK from four DH values.
 * Per the Signal spec:
 *   DH1 = ECDH(IK_A_priv, SPK_B_pub)
 *   DH2 = ECDH(EK_A_priv, IK_B_pub)
 *   DH3 = ECDH(EK_A_priv, SPK_B_pub)
 *   DH4 = ECDH(EK_A_priv, OPK_B_pub)   // only if an OTP is consumed
 * SK = HKDF-SHA256(ikm = DH1‖DH2‖DH3‖[DH4], salt = 32 zero bytes,
 *                  info = "Kryptus-X3DH-v1"‖senderDeviceId‖recipientDeviceId)
 */
export async function x3dhSharedSecret({ dh1, dh2, dh3, dh4, senderDeviceId, recipientDeviceId }) {
  const ikm = new Uint8Array(dh1.length + dh2.length + dh3.length + (dh4 ? dh4.length : 0));
  ikm.set(dh1, 0);
  ikm.set(dh2, dh1.length);
  ikm.set(dh3, dh1.length + dh2.length);
  if (dh4) ikm.set(dh4, dh1.length + dh2.length + dh3.length);

  const salt = new Uint8Array(32); // 32 zero bytes
  const info = new TextEncoder().encode(
    `${X3DH_INFO_PREFIX}${senderDeviceId || ''}|${recipientDeviceId || ''}`
  );
  const sk = await hkdfSha256(ikm, salt, info, 32);
  return naclUtil.encodeBase64(sk);
}

/**
 * Initiator (Alice): given MY device keys + the peer's fetched bundle
 * (with a one-time pre-key already consumed server-side), generate an ephemeral
 * keypair and derive SK. Returns { sk, session } where session carries the
 * receiver-facing material that must travel in the message envelope.
 *
 * @param {object} myKeys         keys.identityKey, keys.signedPreKey
 * @param {object} peerBundle     { identityKey, signingKey, signedPreKey, oneTimePreKey }
 * @param {{ senderDeviceId, recipientDeviceId }} ctx
 */
export async function x3dhInitiator(myKeys, peerBundle, { senderDeviceId, recipientDeviceId } = {}) {
  const { identityKey, signedPreKey, signingKey } = peerBundle;
  const oneTimePreKey = peerBundle.oneTimePreKey || null;

  if (!identityKey || !signedPreKey || !signingKey) {
    throw new Error('Peer bundle missing identity/signed-pre-key.');
  }

  // Verify the signed pre-key signature against the peer's signing key.
  const spkBytes = naclUtil.decodeBase64(signedPreKey.publicKey);
  const signingPub = naclUtil.decodeBase64(signingKey);
  const sig = naclUtil.decodeBase64(signedPreKey.signature);
  const ok = nacl.sign.detached.verify(spkBytes, sig, signingPub);
  if (!ok) {
    throw new Error('Signed pre-key signature verification failed (possible MITM).');
  }

  // Generate ephemeral keypair.
  const ek = nacl.box.keyPair();
  const ekPublicB64 = naclUtil.encodeBase64(ek.publicKey);
  const ekSecretB64 = naclUtil.encodeBase64(ek.secretKey);

  const dh1 = ecdh(signedPreKey.publicKey, myKeys.identityKey.secretKey); // IK_A_priv x SPK_B_pub
  const dh2 = ecdh(identityKey, ekSecretB64);                              // EK_A_priv x IK_B_pub
  const dh3 = ecdh(signedPreKey.publicKey, ekSecretB64);                   // EK_A_priv x SPK_B_pub
  const dh4 = oneTimePreKey ? ecdh(oneTimePreKey.publicKey, ekSecretB64) : null;

  const sk = await x3dhSharedSecret({
    dh1,
    dh2,
    dh3,
    dh4,
    senderDeviceId,
    recipientDeviceId,
  });

  return {
    sk,
    session: {
      ephemeralKey: ekPublicB64,
      signedPreKeyId: signedPreKey.keyId,
      oneTimePreKeyId: oneTimePreKey ? oneTimePreKey.keyId : null,
      kdfVersion: 1,
      senderDeviceId,
      recipientDeviceId,
    },
  };
}

/**
 * Responder (Bob): recompute SK from the received envelope session material.
 * Requires the SENDER's identity public key (fetched from the sender's device
 * bundle) because DH1 uses the initiator's identity key.
 *
 * Responder computations (Signal spec):
 *   DH1 = ECDH(SPK_B_priv, IK_A_pub)
 *   DH2 = ECDH(IK_B_priv, EK_A_pub)
 *   DH3 = ECDH(SPK_B_priv, EK_A_pub)
 *   DH4 = ECDH(OPK_B_priv, EK_A_pub)   // if the OTP was used
 *
 * @param {object} myKeys             keys.identityKey, keys.signedPreKey, keys.oneTimePreKeys
 * @param {object} session            { ephemeralKey, signedPreKeyId, oneTimePreKeyId, senderDeviceId, recipientDeviceId }
 * @param {string} senderIdentityKeyB64  the initiator's identity public key
 */
export async function x3dhResponder(myKeys, session, senderIdentityKeyB64) {
  const { ephemeralKey, signedPreKeyId, oneTimePreKeyId } = session;

  if (!ephemeralKey || !signedPreKeyId) {
    throw new Error('Envelope missing X3DH session material.');
  }
  if (!senderIdentityKeyB64) {
    throw new Error('Missing sender identity key for X3DH responder.');
  }

  const mySpk = myKeys.signedPreKey;
  if (mySpk.keyId !== signedPreKeyId) {
    throw new Error(`Signed pre-key ${signedPreKeyId} is not this device's current pre-key.`);
  }
  const myOtp = myKeys.oneTimePreKeys?.find((k) => k.keyId === oneTimePreKeyId) || null;

  const dh1 = ecdh(senderIdentityKeyB64, mySpk.secretKey);  // IK_A_pub x SPK_B_priv
  const dh2 = ecdh(ephemeralKey, myKeys.identityKey.secretKey); // EK_A_pub x IK_B_priv
  const dh3 = ecdh(ephemeralKey, mySpk.secretKey);           // EK_A_pub x SPK_B_priv
  const dh4 = myOtp ? ecdh(ephemeralKey, myOtp.secretKey) : null;

  return x3dhSharedSecret({
    dh1,
    dh2,
    dh3,
    dh4,
    senderDeviceId: session.senderDeviceId,
    recipientDeviceId: session.recipientDeviceId,
  });
}

/**
 * Derive the per-message subkey MK from the session key SK.
 *
 * v1 (backward compatible): info = "Kryptus-msg-v1"‖messageId
 * v2 (amendment §2): the full routing/identity metadata is bound into the HKDF
 * info so the decrypting device cryptographically authenticates it. A metadata
 * mismatch yields a different key and secretbox.open() returns null.
 *
 * @param {string} skBase64
 * @param {string} messageId
 * @param {object} [ctx] { protocolVersion, conversationId, senderId,
 *                         senderDeviceId, recipientId, recipientDeviceId, purpose }
 */
export async function deriveMessageKey(skBase64, messageId, ctx) {
  const sk = naclUtil.decodeBase64(skBase64);
  let info;
  if (ctx && ctx.conversationId && ctx.senderDeviceId && ctx.recipientDeviceId) {
    info = new TextEncoder().encode(
      [
        'Kryptus-msg-v2|',
        ctx.protocolVersion || 1, '|',
        messageId, '|', ctx.conversationId, '|',
        ctx.senderId || '', '|', ctx.senderDeviceId, '|',
        ctx.recipientId || '', '|', ctx.recipientDeviceId, '|',
        ctx.purpose || 'delivery',
      ].join('')
    );
  } else {
    // Legacy v1 info — used for pre-existing messages.
    info = new TextEncoder().encode(`${MSG_INFO_PREFIX}${messageId}`);
  }
  const mk = await hkdfSha256(sk, new Uint8Array(32), info, 32);
  return naclUtil.encodeBase64(mk);
}

/**
 * Encrypt plaintext once per target device.
 *
 * Each target gets an INDEPENDENT X3DH envelope: fresh ephemeral, distinct
 * nonce, its own message key bound to the full routing metadata. Envelopes are
 * never reused across devices.
 *
 * @param {object} myKeys      device private keys (identityKey, signedPreKey)
 * @param {string} senderDeviceId
 * @param {string} senderUserId
 * @param {string} recipientUserId
 * @param {string} conversationId
 * @param {string} plaintext
 * @param {Array<{deviceId: string, bundle: object, purpose: 'delivery'|'self_sync'}>} targets
 * @returns {Promise<Array<{recipientDeviceId, purpose, ciphertext, iv,
 *            messageId, ephemeralKey, signedPreKeyId, oneTimePreKeyId, kdfVersion}>>}
 */
export async function encryptForTargets({
  myKeys, senderDeviceId, senderUserId, recipientUserId,
  conversationId, plaintext, targets, messageId,
}) {
  if (!messageId) throw new Error('encryptForTargets requires a logical messageId.');
  const envelopes = [];
  for (const target of targets) {
    const { deviceId: recipientDeviceId, bundle, purpose } = target;
    if (!bundle) {
      throw new Error(`No key bundle for target device ${recipientDeviceId}.`);
    }
    const { sk, session } = await x3dhInitiator(
      { identityKey: myKeys.identityKey, signedPreKey: myKeys.signedPreKey },
      bundle,
      { senderDeviceId, recipientDeviceId }
    );
    const mkey = await deriveMessageKey(sk, messageId, {
      protocolVersion: 1,
      conversationId,
      senderId: senderUserId,
      senderDeviceId,
      // Self-sync envelopes are addressed to the sender's own account; delivery
      // envelopes to the peer's account.
      recipientId: purpose === 'self_sync' ? senderUserId : recipientUserId,
      recipientDeviceId,
      purpose,
    });
    const { ciphertext, iv } = encryptMessage(plaintext, mkey);
    envelopes.push({
      recipientDeviceId,
      purpose,
      ciphertext,
      iv,
      messageId,
      ephemeralKey: session.ephemeralKey,
      signedPreKeyId: session.signedPreKeyId,
      oneTimePreKeyId: session.oneTimePreKeyId,
      kdfVersion: 1,
    });
  }
  return envelopes;
}

// ── Message Encryption / Decryption ──

/**
 * Encrypt a plaintext message using the shared secret.
 * Uses nacl.secretbox (XSalsa20-Poly1305 AEAD).
 * Returns { ciphertext, iv } as base64 strings.
 */
export function encryptMessage(plaintext, sharedSecretBase64) {
  const key = naclUtil.decodeBase64(sharedSecretBase64);
  const nonce = nacl.randomBytes(nacl.secretbox.nonceLength); // 24 bytes
  const messageBytes = naclUtil.decodeUTF8(plaintext);

  const ciphertext = nacl.secretbox(messageBytes, nonce, key);

  return {
    ciphertext: naclUtil.encodeBase64(ciphertext),
    iv: naclUtil.encodeBase64(nonce),
  };
}

/**
 * Decrypt a ciphertext using the shared secret.
 * Returns the plaintext string, or null if decryption fails (tampered/wrong key).
 */
export function decryptMessage(ciphertextBase64, ivBase64, sharedSecretBase64) {
  try {
    const key = naclUtil.decodeBase64(sharedSecretBase64);
    const nonce = naclUtil.decodeBase64(ivBase64);
    const ciphertext = naclUtil.decodeBase64(ciphertextBase64);

    const plaintext = nacl.secretbox.open(ciphertext, nonce, key);

    if (!plaintext) {
      console.error('Decryption failed: authentication tag mismatch');
      return null;
    }

    return naclUtil.encodeUTF8(plaintext);
  } catch (error) {
    console.error('Decryption error:', error);
    return null;
  }
}

// ── Safety Number / Fingerprint ──

/**
 * Compute a human-readable fingerprint (safety number) from two identity keys.
 * Users can compare this out-of-band to verify no MITM attack.
 */
export function computeFingerprint(identityKey1Base64, identityKey2Base64) {
  const key1 = naclUtil.decodeBase64(identityKey1Base64);
  const key2 = naclUtil.decodeBase64(identityKey2Base64);

  // Concatenate in sorted order for consistency regardless of who initiates
  const sorted = [key1, key2].sort((a, b) => {
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  });

  const combined = new Uint8Array(sorted[0].length + sorted[1].length);
  combined.set(sorted[0], 0);
  combined.set(sorted[1], sorted[0].length);

  const hash = nacl.hash(combined);

  // Format as groups of 5 hex digits, 12 groups (60 chars)
  const hex = Array.from(hash.slice(0, 30))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return hex.match(/.{1,5}/g).join(' ');
}

// ── Password-Encrypted Key Backup (Web Crypto AES-GCM + Argon2id) ──

/**
 * Derive an AES-GCM CryptoKey from the RECOVERY PASSPHRASE via Argon2id.
 *
 * WebCrypto has no Argon2; @noble/hashes provides an audited pure-JS Argon2id.
 * Derivation happens only on unlock/setup/passphrase-change (never per message),
 * so the ~0.5s cost is not in the steady-state path.
 *
 * @param {string} passphrase - user's recovery passphrase (never leaves client)
 * @param {Uint8Array} salt   - 16 random bytes
 * @returns {Promise<CryptoKey>} AES-GCM key (non-extractable)
 */
async function deriveRecoveryKey(passphrase, salt) {
  // Argon2id (RFC 9106): t=3, m=64MiB, p=2. m is in KiB per noble-hashes.
  const raw = argon2id(passphrase, salt, KDF_PARAMS);

  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw',
    raw,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
  return keyMaterial;
}

/**
 * Encrypt the private key bundle with the recovery passphrase.
 * Returns { ciphertext, iv, salt, aad, version } — all base64 strings, safe to
 * send to the server (ciphertext only; passphrase never leaves the client).
 *
 * @param {object} privateKeys - the device's private key bundle
 * @param {string} passphrase  - user's recovery passphrase
 * @param {{ userId: string, deviceId: string }} ctx - for AAD binding
 * @returns {Promise<{ciphertext, iv, salt, aad, version}>}
 */
export async function encryptPrivateKeys(
  privateKeys,
  passphrase,
  { userId, deviceId } = {},
  version = BACKUP_VERSION
) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveRecoveryKey(passphrase, salt);

  // AAD binds the ciphertext to (account, device, format version) so a backup
  // cannot be swapped between accounts, devices or vault formats.
  const aad = aadForVersion(version, userId, deviceId);
  const enc = new TextEncoder();
  const ciphertextBuffer = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    enc.encode(JSON.stringify(privateKeys))
  );

  const metadata = version === BACKUP_VERSION
    ? { kdf: 'argon2id', kdfParams: { ...KDF_PARAMS }, cipher: 'AES-256-GCM' }
    : {};
  return {
    ciphertext: toBase64(ciphertextBuffer),
    iv: toBase64(iv),
    salt: toBase64(salt),
    aad: toBase64(aad),
    version,
    ...metadata,
  };
}

/**
 * Decrypt an encrypted key backup using the recovery passphrase.
 * v1 (legacy) and v2 backups are both supported. Throws a DOMException
 * ('OperationError') on a wrong passphrase, corruption or AAD mismatch.
 */
export async function decryptPrivateKeys(encryptedBackup, passphrase, { userId, deviceId } = {}) {
  const { ciphertext, iv: ivB64, salt: saltB64, aad: aadB64 } = encryptedBackup;
  const version = backupVersion(encryptedBackup);

  const salt = fromBase64(saltB64);
  const iv = fromBase64(ivB64);
  const cipherBuf = fromBase64(ciphertext);

  const key = await deriveRecoveryKey(passphrase, salt);

  const aadBytes = aadB64 ? fromBase64(aadB64) : aadForVersion(version, userId, deviceId);

  // Verify AAD binding. Byte comparison replaces the old Node-only Buffer hex
  // check so this works in the browser.
  if (aadB64 && userId) {
    const expected = aadForVersion(version, userId, deviceId);
    if (!bytesEqual(aadBytes, expected)) {
      throw new DOMException('Backup AAD does not match this account/device.', 'OperationError');
    }
  }

  const plaintextBuffer = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    key,
    cipherBuf
  );

  const dec = new TextDecoder();
  return JSON.parse(dec.decode(plaintextBuffer));
}
