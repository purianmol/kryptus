const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const authenticate = require('../middleware/authenticate');
const DeviceBundle = require('../models/DeviceBundle');
const Session = require('../models/Session');
const {
  isUuid,
  MAX_ONE_TIME_PRE_KEYS,
  validateKeyBundle,
  validateEncryptedBackup,
} = require('../utils/keyValidation');
const { emitDeviceEvent, revokeDeviceSockets } = require('../socket/gateway');

/**
 * POST /api/v1/devices
 * Register a device (browser install): upload its public key bundle.
 * Issues a per-device token (returned ONCE, stored SHA-256 hashed).
 * Never touches other devices' bundles for this user.
 */
router.post('/', authenticate, async (req, res) => {
  try {
    const { deviceId, identityKey, signingKey, signedPreKey, oneTimePreKeys, encryptedPrivateKeyBackup } = req.body;

    if (!isUuid(deviceId)) {
      return res.status(400).json({ error: 'deviceId must be a UUIDv4.' });
    }
    if (typeof signingKey !== 'string' || signingKey.length === 0) {
      return res.status(400).json({ error: 'signingKey is required.' });
    }

    const bundleError = validateKeyBundle({ identityKey, signedPreKey, oneTimePreKeys });
    if (bundleError) {
      return res.status(400).json({ error: bundleError });
    }

    const backup = encryptedPrivateKeyBackup ? { encryptedPrivateKeyBackup } : {};
    if (backup.encryptedPrivateKeyBackup) {
      const backupError = validateEncryptedBackup(backup.encryptedPrivateKeyBackup);
      if (backupError) {
        return res.status(400).json({ error: backupError });
      }
      if (backup.encryptedPrivateKeyBackup.version === undefined) {
        backup.encryptedPrivateKeyBackup.version = 1;
      }
    }

    // Insert with unique (userId, deviceId) — a resend must not silently
    // overwrite an existing device.
    const existing = await DeviceBundle.findOne({
      userId: req.user.userId,
      deviceId,
    }).lean();
    if (existing) {
      return res.status(409).json({
        error: 'Device already registered. Use PATCH to update pre-keys or backup.',
        deviceId,
      });
    }

    // Per-device token: returned once, stored hashed. Not key material, but a
    // capability token — treat like a password on the server.
    const deviceToken = crypto.randomBytes(32).toString('base64url');
    const deviceTokenHash = crypto
      .createHash('sha256')
      .update(deviceToken)
      .digest('hex');

    await DeviceBundle.create({
      userId: req.user.userId,
      deviceId,
      identityKey,
      signingKey,
      signedPreKey,
      oneTimePreKeys: oneTimePreKeys.map((k) => ({
        keyId: k.keyId,
        publicKey: k.publicKey,
        used: false,
      })),
      ...backup,
    });

    // Bind the device token to a session for this device so later
    // PATCH /devices/:deviceId can verify device-token proof.
    const target = await Session.findOne({
      userId: req.user.userId,
      deviceId,
      revoked: false,
    }).sort({ issuedAt: -1 });
    const fallback = target || (await Session.findOne({ userId: req.user.userId, revoked: false }).sort({ issuedAt: -1 }));
    if (fallback) {
      fallback.deviceId = deviceId;
      fallback.deviceTokenHash = deviceTokenHash;
      await fallback.save();
    }

    // Notify the user's OTHER devices that a new device joined.
    emitDeviceEvent(req.user.userId, null, 'device_added', { deviceId });

    res.status(201).json({
      message: 'Device registered successfully.',
      deviceId,
      deviceToken, // returned exactly once — client must store it
      availableOneTimeKeys: oneTimePreKeys.length,
    });
  } catch (error) {
    console.error('Device registration error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/v1/devices
 * List the authenticated user's devices (id, lastSeenAt, revokedAt, legacy).
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const devices = await DeviceBundle.find(
      { userId: req.user.userId },
      'deviceId lastSeenAt revokedAt legacy createdAt'
    )
      .sort({ createdAt: 1 })
      .lean();

    res.json({ devices });
  } catch (error) {
    console.error('Device list error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * PATCH /api/v1/devices/:deviceId
 * Refill one-time pre-keys (atomic $push, batch <= MAX) or update the
 * encrypted private-key backup. Requires the per-device token.
 */
router.patch('/:deviceId', authenticate, async (req, res) => {
  try {
    const { deviceId } = req.params;
    if (!isUuid(deviceId)) {
      return res.status(400).json({ error: 'deviceId must be a UUIDv4.' });
    }

    const deviceToken = req.headers['x-device-token'];
    if (!deviceToken) {
      return res.status(401).json({ error: 'Device token required.' });
    }
    const deviceTokenHash = crypto
      .createHash('sha256')
      .update(deviceToken)
      .digest('hex');

    // The token is stored on the Session rows bound to this device.
    const session = await Session.findOne({
      userId: req.user.userId,
      deviceTokenHash,
      deviceId,
      revoked: false,
    });
    if (!session) {
      return res.status(403).json({ error: 'Invalid device token for this device.' });
    }

    const update = {};
    if (Array.isArray(req.body.oneTimePreKeys)) {
      const incoming = req.body.oneTimePreKeys;
      if (incoming.length === 0 || incoming.length > MAX_ONE_TIME_PRE_KEYS) {
        return res.status(400).json({
          error: `oneTimePreKeys must contain between 1 and ${MAX_ONE_TIME_PRE_KEYS} keys.`,
        });
      }
      for (const k of incoming) {
        if (!Number.isInteger(k.keyId) || k.keyId <= 0 || typeof k.publicKey !== 'string') {
          return res.status(400).json({ error: 'Invalid one-time pre-key entry.' });
        }
      }
      // Reject keyIds already present on the device.
      const bundle = await DeviceBundle.findOne({ userId: req.user.userId, deviceId }).lean();
      if (!bundle) {
        return res.status(404).json({ error: 'Device not found.' });
      }
      const existingIds = new Set(bundle.oneTimePreKeys.map((k) => k.keyId));
      const dup = incoming.filter((k) => existingIds.has(k.keyId));
      if (dup.length > 0) {
        return res.status(400).json({
          error: `One-time pre-key keyIds already exist: ${dup.map((k) => k.keyId).join(', ')}.`,
        });
      }
      update.$push = {
        oneTimePreKeys: {
          $each: incoming.map((k) => ({ keyId: k.keyId, publicKey: k.publicKey, used: false })),
          $slice: -200, // bound total per device
        },
      };
    }

    if (req.body.encryptedPrivateKeyBackup) {
      const backupError = validateEncryptedBackup(req.body.encryptedPrivateKeyBackup);
      if (backupError) {
        return res.status(400).json({ error: backupError });
      }
      const incoming = req.body.encryptedPrivateKeyBackup;
      update.$set = {
        'encryptedPrivateKeyBackup.ciphertext': incoming.ciphertext,
        'encryptedPrivateKeyBackup.iv': incoming.iv,
        'encryptedPrivateKeyBackup.salt': incoming.salt,
        'encryptedPrivateKeyBackup.aad': incoming.aad || null,
        'encryptedPrivateKeyBackup.version': incoming.version || 1,
        'encryptedPrivateKeyBackup.kdf': incoming.kdf || null,
        'encryptedPrivateKeyBackup.kdfParams': incoming.kdfParams || null,
        'encryptedPrivateKeyBackup.cipher': incoming.cipher || null,
      };
    }

    if (Object.keys(update).length === 0) {
      return res.status(400).json({ error: 'Nothing to update: send oneTimePreKeys or encryptedPrivateKeyBackup.' });
    }

    await DeviceBundle.updateOne({ userId: req.user.userId, deviceId }, update);

    res.json({ message: 'Device updated successfully.', deviceId });
  } catch (error) {
    console.error('Device update error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * DELETE /api/v1/devices/:deviceId
 * Revoke a device: set revokedAt, revoke its session rows, mark bundles not
 * served. (Socket disconnect notification lands in Phase 5.)
 */
router.delete('/:deviceId', authenticate, async (req, res) => {
  try {
    const { deviceId } = req.params;
    if (!isUuid(deviceId)) {
      return res.status(400).json({ error: 'deviceId must be a UUIDv4.' });
    }

    const result = await DeviceBundle.updateOne(
      { userId: req.user.userId, deviceId, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Active device not found.' });
    }

    // Revoke any session rows bound to this device.
    await Session.updateMany(
      { userId: req.user.userId, deviceId, revoked: false },
      { $set: { revoked: true, revokedReason: 'device_revoked' } }
    );

    // F4: disconnect this device's live sockets immediately.
    revokeDeviceSockets(req.user.userId, deviceId);

    // Notify the user's OTHER devices that this device was revoked.
    emitDeviceEvent(req.user.userId, null, 'device_revoked', { deviceId });

    res.json({ message: 'Device revoked successfully.', deviceId });
  } catch (error) {
    console.error('Device revoke error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
