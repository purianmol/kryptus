const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * DeviceBundle — one key bundle per browser install/device.
 *
 * Each device owns an independent identity key. The private keys never leave
 * the device; the only persistent copy is `encryptedPrivateKeyBackup`
 * (client-side Argon2id-derived AES-GCM; server stores ciphertext only).
 *
 * The legacy `/api/keys/*` (PublicKeyBundle) routes stay live read-only during
 * the migration window (Phase 3); new devices register here.
 */
const DeviceBundleSchema = new Schema({
  userId: {
    type: Schema.Types.ObjectId,
    ref: 'User',
    required: true,
  },
  deviceId: {
    type: String,
    required: true,
    // UUIDv4 per browser install; non-secret identifier persisted client-side
  },
  identityKey: {
    type: String,
    required: true,
    // X25519 public (base64)
  },
  signingKey: {
    type: String,
    required: true,
    // Ed25519 verification key (base64) — verifies signedPreKey signature
  },
  signedPreKey: {
    keyId: { type: Number, required: true },
    publicKey: { type: String, required: true },
    signature: { type: String, required: true },
  },
  oneTimePreKeys: [
    {
      keyId: { type: Number, required: true },
      publicKey: { type: String, required: true },
      used: { type: Boolean, default: false },
    },
  ],
  encryptedPrivateKeyBackup: {
    ciphertext: { type: String, default: null }, // base64 AES-GCM
    iv: { type: String, default: null },         // base64 nonce (12 bytes)
    salt: { type: String, default: null },        // base64 Argon2id salt (16 bytes)
    aad: { type: String, default: null },         // account/device/format binding label
    version: { type: Number, default: 1 },        // backup format version (1 legacy, 2 current)
    kdf: { type: String, default: null },         // e.g. 'argon2id'
    kdfParams: { type: Object, default: null },   // explicit KDF metadata
    cipher: { type: String, default: null },      // e.g. 'AES-256-GCM'
  },
  legacy: {
    type: Boolean,
    default: false, // true for backfilled pre-migration bundles (Phase 3)
  },
  lastSeenAt: Date,
  createdAt: {
    type: Date,
    default: Date.now,
  },
  revokedAt: Date,
});

// Exactly one bundle per (user, device).
DeviceBundleSchema.index({ userId: 1, deviceId: 1 }, { unique: true });
// Device listing / "only unrevoked devices" queries.
DeviceBundleSchema.index({ userId: 1, revokedAt: 1 });

module.exports = mongoose.model('DeviceBundle', DeviceBundleSchema);
