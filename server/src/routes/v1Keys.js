const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/authenticate');
const User = require('../models/User');
const DeviceBundle = require('../models/DeviceBundle');
const { isUuid, validateEncryptedBackup } = require('../utils/keyValidation');
const { backupLimiter } = require('../middleware/rateLimit');

// These endpoints are user- and state-specific (one even consumes a one-time
// pre-key). Browsers/proxies must not cache or revalidate them — otherwise a
// stale 304 can report "no devices" after a device was just registered.
router.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

/**
 * GET /api/v1/keys/backup
 * Fetch the authenticated user's encrypted private-key backup.
 * Rate-limited (per IP+userId) to blunt brute-force of the recovery passphrase.
 */
router.get('/backup', authenticate, backupLimiter, async (req, res) => {
  try {
    const device = await DeviceBundle.findOne(
      { userId: req.user.userId, revokedAt: null },
      'encryptedPrivateKeyBackup'
    )
      .sort({ createdAt: -1 })
      .lean();

    const backup = device && device.encryptedPrivateKeyBackup;
    if (!backup || !backup.ciphertext) {
      return res.status(404).json({ error: 'No encrypted key backup found.' });
    }

    res.json({ encryptedPrivateKeyBackup: backup });
  } catch (error) {
    console.error('V1 backup fetch error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * PATCH /api/v1/keys/backup
 * Replace the encrypted backup of one of the authenticated user's devices.
 * Used by the local v1 -> v2 migration AFTER the client has decrypted the old
 * backup and verified the new one. The server checks the AAD binding (which
 * contains no secret) but never receives the passphrase or derived key.
 */
router.patch('/backup', authenticate, async (req, res) => {
  try {
    const { deviceId, encryptedPrivateKeyBackup } = req.body;
    if (!isUuid(deviceId)) {
      return res.status(400).json({ error: 'deviceId must be a UUIDv4.' });
    }
    if (!encryptedPrivateKeyBackup) {
      return res.status(400).json({ error: 'encryptedPrivateKeyBackup is required.' });
    }
    const backupError = validateEncryptedBackup(encryptedPrivateKeyBackup);
    if (backupError) return res.status(400).json({ error: backupError });

    const version = encryptedPrivateKeyBackup.version === 2 ? 2 : 1;
    const prefix = version === 2 ? 'kryptus-backup-v2|' : 'kryptus-backup-v1|';
    const aad = encryptedPrivateKeyBackup.aad
      ? Buffer.from(encryptedPrivateKeyBackup.aad, 'base64').toString('utf8')
      : null;
    const expected = `${prefix}${req.user.userId}|${deviceId}`;
    if (aad !== expected) {
      return res.status(400).json({ error: 'Backup AAD does not match this account/device.' });
    }

    const result = await DeviceBundle.updateOne(
      { userId: req.user.userId, deviceId, revokedAt: null },
      {
        $set: {
          'encryptedPrivateKeyBackup.ciphertext': encryptedPrivateKeyBackup.ciphertext,
          'encryptedPrivateKeyBackup.iv': encryptedPrivateKeyBackup.iv,
          'encryptedPrivateKeyBackup.salt': encryptedPrivateKeyBackup.salt,
          'encryptedPrivateKeyBackup.aad': encryptedPrivateKeyBackup.aad,
          'encryptedPrivateKeyBackup.version': version,
          'encryptedPrivateKeyBackup.kdf': encryptedPrivateKeyBackup.kdf || 'argon2id',
          'encryptedPrivateKeyBackup.kdfParams': encryptedPrivateKeyBackup.kdfParams || null,
          'encryptedPrivateKeyBackup.cipher': encryptedPrivateKeyBackup.cipher || 'AES-256-GCM',
        },
      }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Device not found or revoked.' });
    }
    res.json({ message: 'Encrypted backup updated.', version });
  } catch (error) {
    console.error('V1 backup update error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/v1/keys/me
 * The authenticated user's own devices + backup status.
 * Does NOT consume one-time pre-keys.
 * (Defined before /:userId so "me" isn't treated as a userId.)
 */
router.get('/me', authenticate, async (req, res) => {
  try {
    const devices = await DeviceBundle.find(
      { userId: req.user.userId },
      'deviceId identityKey hasBackup'
    ).lean();

    const out = devices.map((d) => ({
      deviceId: d.deviceId,
      identityKey: d.identityKey,
      hasBackup: !!(d.encryptedPrivateKeyBackup && d.encryptedPrivateKeyBackup.ciphertext),
      revoked: !!d.revokedAt,
    }));

    res.json({ devices: out });
  } catch (error) {
    console.error('Device self-check error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/v1/keys/:userId/devices
 * List a peer's UNREVOKED device identity keys (for encrypt fan-out).
 * Only public key material — never private keys or backups.
 */
router.get('/:userId/devices', authenticate, async (req, res) => {
  try {
    const { userId } = req.params;
    if (!/^[0-9a-f]{24}$/i.test(userId)) {
      return res.status(400).json({ error: 'Invalid userId.' });
    }
    if (String(userId) === req.user.userId) {
      return res.status(400).json({ error: 'Use /keys/me for your own devices.' });
    }

    // F4: peer bundle retrieval requires an accepted friendship (authorization).
    const me = await User.findById(req.user.userId).lean();
    const isFriend = me.friends.some(
      (f) => String(f.userId) === String(userId) && f.status === 'accepted'
    );
    if (!isFriend) {
      return res.status(403).json({ error: 'Not authorized to view this user\'s devices.' });
    }

    const devices = await DeviceBundle.find(
      { userId, revokedAt: null },
      'deviceId identityKey signingKey'
    )
      .sort({ lastSeenAt: -1, createdAt: 1 })
      .lean();

    res.json({
      devices: devices.map((d) => ({
        deviceId: d.deviceId,
        identityKey: d.identityKey,
        signingKey: d.signingKey,
      })),
    });
  } catch (error) {
    console.error('Peer devices error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/v1/keys/:userId/device/:deviceId
 * Fetch one device bundle and ATOMICALLY consume one unused one-time pre-key.
 *
 * Uses arrayFilters: the update marks the FIRST unused pre-key used, and the
 * operation is serialized per document, so two concurrent fetches each receive a
 * DISTINCT one-time pre-key (no reuse). `new: false` returns the pre-update doc
 * so we can read which keyId was consumed.
 */
router.get('/:userId/device/:deviceId', authenticate, async (req, res) => {
  try {
    const { userId, deviceId } = req.params;
    if (!/^[0-9a-f]{24}$/i.test(userId)) {
      return res.status(400).json({ error: 'Invalid userId.' });
    }
    if (!isUuid(deviceId)) {
      return res.status(400).json({ error: 'deviceId must be a UUIDv4.' });
    }
    if (String(userId) === req.user.userId) {
      return res.status(400).json({ error: 'Use /keys/me for your own devices.' });
    }

    // F4: authorization — friendship required to fetch a peer's bundle.
    const me = await User.findById(req.user.userId).lean();
    const isFriend = me.friends.some(
      (f) => String(f.userId) === String(userId) && f.status === 'accepted'
    );
    if (!isFriend) {
      return res.status(403).json({ error: 'Not authorized to view this user\'s device.' });
    }

    // Consume exactly ONE unused one-time pre-key, serialized and race-free.
    // Loop: read the lowest-unused keyId, then atomically mark THAT exact
    // keyId used. If another request grabbed it in between, the update matches
    // 0 docs and we re-read. This guarantees every fetch returns a distinct OTP
    // even under full concurrency.
    let bundle = null;
    for (let attempt = 0; attempt < 5; attempt++) {
      const snapshot = await DeviceBundle.findOne(
        { userId, deviceId, revokedAt: null },
        'identityKey signingKey signedPreKey oneTimePreKeys'
      ).lean();

      if (!snapshot) {
        return res.status(404).json({ error: 'Device key bundle not found.' });
      }

      const unused = snapshot.oneTimePreKeys
        .filter((k) => !k.used)
        .sort((a, b) => a.keyId - b.keyId);

      if (unused.length === 0) {
        // OTPs exhausted — return the bundle without a one-time pre-key.
        return res.json({
          deviceId: snapshot.deviceId,
          identityKey: snapshot.identityKey,
          signingKey: snapshot.signingKey,
          signedPreKey: snapshot.signedPreKey,
          oneTimePreKey: null,
        });
      }

      const target = unused[0]; // lowest unused keyId

      const updated = await DeviceBundle.findOneAndUpdate(
        { userId, deviceId, revokedAt: null, 'oneTimePreKeys': { $elemMatch: { keyId: target.keyId, used: false } } },
        { $set: { 'oneTimePreKeys.$.used': true } },
        { new: true }
      );

      if (updated) {
        bundle = updated;
        return res.json({
          deviceId: bundle.deviceId,
          identityKey: bundle.identityKey,
          signingKey: bundle.signingKey,
          signedPreKey: bundle.signedPreKey,
          oneTimePreKey: { keyId: target.keyId, publicKey: target.publicKey },
        });
      }
      // Race: another request consumed `target` first — retry with the next.
    }

    // Unlikely (high churn); degrade to bundle-without-OTP rather than error.
    const fallback = await DeviceBundle.findOne({ userId, deviceId, revokedAt: null }).lean();
    if (!fallback) {
      return res.status(404).json({ error: 'Device key bundle not found.' });
    }
    return res.json({
      deviceId: fallback.deviceId,
      identityKey: fallback.identityKey,
      signingKey: fallback.signingKey,
      signedPreKey: fallback.signedPreKey,
      oneTimePreKey: null,
    });
  } catch (error) {
    console.error('Device key fetch error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
