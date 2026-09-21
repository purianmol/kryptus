/* eslint-disable no-console */
/**
 * One-off migration: legacy (pre-Phase-1) data -> new per-device format.
 *
 *   PublicKeyBundle -> DeviceBundle  (deviceId = 'legacy-' + sha256(identityKey).slice(0,16))
 *   Message         -> LogicalMessage + MessageEnvelope (kdfVersion 0)
 *
 * Idempotent: deterministic keys + existence checks mean re-running is a no-op.
 * Safe: run against a snapshot or in a maintenance window on the replica set.
 *
 * Usage:
 *   node scripts/migrate-device-bundles.js [--dry-run]
 */
require('dotenv').config();
const mongoose = require('mongoose');
const crypto = require('crypto');

const PublicKeyBundle = require('../src/models/PublicKeyBundle');
const DeviceBundle = require('../src/models/DeviceBundle');
const Message = require('../src/models/Message');
const LogicalMessage = require('../src/models/LogicalMessage');
const MessageEnvelope = require('../src/models/MessageEnvelope');

const DRY_RUN = process.argv.includes('--dry-run');

/** Canonical conversation key: sorted `${min}:${max}` */
function conversationKey(a, b) {
  const [x, y] = [String(a), String(b)].sort();
  return `${x}:${y}`;
}

/** Deterministic legacy deviceId for a legacy public key bundle. */
function legacyDeviceId(identityKey) {
  const h = crypto.createHash('sha256').update(identityKey).digest('hex');
  return `legacy-${h.slice(0, 16)}`;
}

async function migrateBundles() {
  const legacy = await PublicKeyBundle.find().lean();
  let created = 0;
  let skipped = 0;

  for (const b of legacy) {
    const deviceId = legacyDeviceId(b.identityKey);
    const exists = await DeviceBundle.exists({ userId: b.userId, deviceId });
    if (exists) {
      skipped += 1;
      continue;
    }

    const doc = {
      userId: b.userId,
      deviceId,
      identityKey: b.identityKey,
      signingKey: b.signingKey || b.identityKey, // legacy bundles have no signingKey; identity key is the fallback binding
      signedPreKey: b.signedPreKey,
      oneTimePreKeys: b.oneTimePreKeys || [],
      legacy: true,
      createdAt: b.updatedAt || b.createdAt || new Date(),
    };
    if (b.encryptedPrivateKeyBackup && b.encryptedPrivateKeyBackup.ciphertext) {
      doc.encryptedPrivateKeyBackup = {
        ciphertext: b.encryptedPrivateKeyBackup.ciphertext,
        iv: b.encryptedPrivateKeyBackup.iv,
        salt: b.encryptedPrivateKeyBackup.salt,
        version: 1,
      };
    }

    if (!DRY_RUN) {
      await DeviceBundle.create(doc);
    }
    created += 1;
  }

  console.log(
    `[bundles] legacy=${legacy.length} created=${created} skipped=${skipped}${DRY_RUN ? ' (dry-run)' : ''}`
  );
}

async function migrateMessages() {
  const legacy = await Message.find().sort({ createdAt: 1, messageId: 1 }).lean();
  let createdLog = 0;
  let createdEnv = 0;
  let skipped = 0;

  // seq must be allocated per-conversation in (createdAt, messageId) order.
  const counters = new Map(); // conversationId -> next seq
  const bundleByUser = new Map(); // userId -> { deviceId, identityKey } (first legacy bundle seen)

  for (const m of legacy) {
    const conv = conversationKey(m.senderId, m.recipientId);

    const logicalExists = await LogicalMessage.exists({ _id: m.messageId });
    if (logicalExists) {
      skipped += 1;
      continue;
    }

    const seq = (counters.get(conv) || 0) + 1;
    counters.set(conv, seq);

    if (!DRY_RUN) {
      await LogicalMessage.create({
        _id: m.messageId,
        conversationId: conv,
        senderId: m.senderId,
        recipientId: m.recipientId,
        seq,
        createdAt: m.createdAt,
      });

      // Resolve sender/recipient legacy deviceIds from the migrated bundles.
      const senderBundle = await DeviceBundle.findOne({ userId: m.senderId, legacy: true }).lean();
      const recipientBundle = await DeviceBundle.findOne({ userId: m.recipientId, legacy: true }).lean();

      await MessageEnvelope.create({
        _id: `${m.messageId}:legacy`,
        messageId: m.messageId,
        conversationId: conv,
        senderId: m.senderId,
        recipientId: m.recipientId,
        senderDeviceId: senderBundle ? senderBundle.deviceId : 'legacy',
        recipientDeviceId: recipientBundle ? recipientBundle.deviceId : null,
        ciphertext: m.ciphertext,
        iv: m.iv,
        kdfVersion: 0,
        status: m.status || 'QUEUED',
        createdAt: m.createdAt,
      });
    }
    createdLog += 1;
    createdEnv += 1;
  }

  console.log(
    `[messages] legacy=${legacy.length} logicalCreated=${createdLog} envelopeCreated=${createdEnv} skipped=${skipped}${DRY_RUN ? ' (dry-run)' : ''}`
  );
}

if (require.main === module) {
  run().catch((err) => {
    console.error('Migration failed:', err);
    process.exit(1);
  });
}

module.exports = { migrateBundles, migrateMessages, legacyDeviceId, conversationKey };

