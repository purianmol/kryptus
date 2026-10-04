const Message = require('../models/Message');
const LogicalMessage = require('../models/LogicalMessage');
const MessageEnvelope = require('../models/MessageEnvelope');

/**
 * Dual-read (Phase 3 §5.2): while USE_DEVICE_BUNDLES is on, history/pending
 * return BOTH legacy rows (Message, kdfVersion 0, "legacy" device) and new rows
 * (LogicalMessage + MessageEnvelope), merged by (seq, createdAt). Rollback-safe:
 * both read paths stay alive, so no message is lost when the flag flips.
 */

const DUAL_READ_ENABLED = () => process.env.USE_DEVICE_BUNDLES === 'true';

/** Canonical conversation key. */
function conversationKey(a, b) {
  const [x, y] = [String(a), String(b)].sort();
  return `${x}:${y}`;
}

/** Sort/merge two message lists by (seq ?? createdAt), then createdAt. */
function mergeBySeq(a, b) {
  return [...a, ...b].sort((x, y) => {
    const xs = x.seq ?? Number.NaN;
    const ys = y.seq ?? Number.NaN;
    if (Number.isFinite(xs) && Number.isFinite(ys) && xs !== ys) return xs - ys;
    return new Date(x.createdAt) - new Date(y.createdAt);
  });
}

/**
 * History for a (userId, peerId) conversation.
 * Returns rows shaped { messageId, seq, senderId, recipientId, senderDeviceId,
 * ciphertext, iv, kdfVersion, status, createdAt }.
 */
async function historyFor(userId, peerId, deviceId) {
  const conv = conversationKey(userId, peerId);
  const newRows = await (async () => {
    const logicals = await LogicalMessage.find({ conversationId: conv })
      .sort({ seq: 1, createdAt: 1 })
      .lean();
    if (logicals.length === 0) return [];
    const envelopes = await MessageEnvelope.find({ conversationId: conv }).lean();

    return logicals.map((l) => {
      // F3: this device gets ITS envelope (delivery for received, self_sync for
      // sent). v1 legacy envelopes (recipientDeviceId null) are device-agnostic.
      const env =
        envelopes.find((e) => e.messageId === l._id && e.recipientDeviceId === deviceId) ||
        envelopes.find((e) => e.messageId === l._id && e.recipientDeviceId == null) ||
        envelopes.find((e) => e.messageId === l._id) ||
        {};
      return {
        messageId: l._id,
        seq: l.seq,
        senderId: l.senderId.toString(),
        recipientId: l.recipientId.toString(),
        senderDeviceId: env.senderDeviceId || 'legacy',
        recipientDeviceId: env.recipientDeviceId || null,
        purpose: env.purpose || 'delivery',
        ciphertext: env.ciphertext,
        iv: env.iv,
        ephemeralKey: env.ephemeralKey || null,
        signedPreKeyId: env.signedPreKeyId ?? null,
        oneTimePreKeyId: env.oneTimePreKeyId ?? null,
        kdfVersion: env.kdfVersion,
        status: env.status,
        createdAt: l.createdAt,
      };
    });
  })();

  const legacyRows = await (async () => {
    const rows = await Message.find({
      $or: [
        { senderId: userId, recipientId: peerId },
        { senderId: peerId, recipientId: userId },
      ],
    })
      .sort({ createdAt: 1 })
      .lean();
    return rows.map((m) => ({
      messageId: m.messageId,
      seq: null, // legacy has no per-conversation seq
      senderId: m.senderId.toString(),
      recipientId: m.recipientId.toString(),
      senderDeviceId: 'legacy',
      ciphertext: m.ciphertext,
      iv: m.iv,
      kdfVersion: 0,
      status: m.status,
      createdAt: m.createdAt,
    }));
  })();

  // Only include legacy rows that weren't already backfilled to the new format
  // (migrated rows exist in BOTH; dedup by messageId keeps the new-format one).
  const migratedIds = new Set(newRows.map((r) => r.messageId));
  const legacyOnly = legacyRows.filter((r) => !migratedIds.has(r.messageId));

  return mergeBySeq(newRows, legacyOnly);
}

/**
 * Pending (undelivered) envelopes for a recipient DEVICE.
 * F3: scoped to the authenticated device — never returns another device's
 * envelopes. Legacy QUEUED rows included while dual-read is enabled.
 */
async function pendingFor(userId, deviceId) {
  const newRows = await MessageEnvelope.find({
    recipientId: userId,
    recipientDeviceId: deviceId || null,
    status: 'QUEUED',
  })
    .sort({ createdAt: 1, _id: 1 })
    .lean();

  const logicals = await LogicalMessage.find({
    _id: { $in: newRows.map((e) => e.messageId) },
  }).lean();
  const logicalById = new Map(logicals.map((m) => [m._id, m]));

  const newFormatted = newRows.map((env) => {
    const logical = logicalById.get(env.messageId) || {};
    return {
      messageId: env.messageId,
      envelopeId: env._id,
      seq: logical.seq,
      senderId: logical.senderId ? logical.senderId.toString() : null,
      senderDeviceId: env.senderDeviceId,
      recipientDeviceId: env.recipientDeviceId,
      ciphertext: env.ciphertext,
      iv: env.iv,
      ephemeralKey: env.ephemeralKey || null,
      signedPreKeyId: env.signedPreKeyId ?? null,
      oneTimePreKeyId: env.oneTimePreKeyId ?? null,
      kdfVersion: env.kdfVersion,
      status: env.status,
      createdAt: env.createdAt,
    };
  });

  let legacyRows = [];
  if (DUAL_READ_ENABLED()) {
    legacyRows = (await Message.find({ recipientId: userId, status: 'QUEUED' })
      .sort({ createdAt: 1 })
      .lean()).map((m) => ({
        messageId: m.messageId,
        envelopeId: `${m.messageId}:legacy`,
        seq: null,
        senderId: m.senderId.toString(),
        senderDeviceId: 'legacy',
        recipientDeviceId: null,
        ciphertext: m.ciphertext,
        iv: m.iv,
        kdfVersion: 0,
        status: m.status,
        createdAt: m.createdAt,
      }));
  }

  const migratedIds = new Set(newFormatted.map((r) => r.messageId));
  const legacyOnly = legacyRows.filter((r) => !migratedIds.has(r.messageId));

  return [...legacyOnly, ...newFormatted];
}

module.exports = { historyFor, pendingFor, DUAL_READ_ENABLED };
