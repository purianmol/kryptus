const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/authenticate');
const LogicalMessage = require('../models/LogicalMessage');
const MessageEnvelope = require('../models/MessageEnvelope');

/**
 * GET /api/messages/pending
 * Fallback fetch of all queued (undelivered) envelopes for the authenticated user.
 * Used when the Socket.io flush on reconnect was missed.
 */
router.get('/pending', authenticate, async (req, res) => {
  try {
    const envelopes = await MessageEnvelope.find({
      recipientId: req.user.userId,
      status: 'QUEUED',
    })
      .sort({ createdAt: 1, _id: 1 })
      .lean();

    const logicals = await LogicalMessage.find({
      _id: { $in: envelopes.map((e) => e.messageId) },
    }).lean();
    const logicalById = new Map(logicals.map((m) => [m._id, m]));

    const messages = envelopes.map((env) => {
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
        kdfVersion: env.kdfVersion,
        status: env.status,
        createdAt: env.createdAt,
      };
    });

    res.json({ messages });
  } catch (error) {
    console.error('Pending messages error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/messages/history/:peerId
 * Fetch full conversation history between the authenticated user and a peer.
 * Logical messages ordered by (seq, createdAt); envelopes joined in.
 * Phase 0 has one envelope per logical message.
 */
router.get('/history/:peerId', authenticate, async (req, res) => {
  try {
    const { peerId } = req.params;
    const userId = req.user.userId;

    const [x, y] = [String(userId), String(peerId)].sort();
    const conversationId = `${x}:${y}`;

    const logicals = await LogicalMessage.find({ conversationId })
      .sort({ seq: 1, createdAt: 1 })
      .lean();

    if (logicals.length === 0) {
      return res.json({ messages: [] });
    }

    const envelopes = await MessageEnvelope.find({
      conversationId,
    }).lean();
    const envelopeByMessageId = new Map();
    for (const env of envelopes) {
      if (!envelopeByMessageId.has(env.messageId)) envelopeByMessageId.set(env.messageId, env);
    }

    const messages = logicals.map((logical) => {
      const env = envelopeByMessageId.get(logical._id) || {};
      return {
        messageId: logical._id,
        seq: logical.seq,
        senderId: logical.senderId.toString(),
        recipientId: logical.recipientId.toString(),
        senderDeviceId: env.senderDeviceId || 'legacy',
        ciphertext: env.ciphertext,
        iv: env.iv,
        kdfVersion: env.kdfVersion,
        status: env.status,
        createdAt: logical.createdAt,
      };
    });

    res.json({ messages });
  } catch (error) {
    console.error('History fetch error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/messages/ack
 * Acknowledge receipt of messages (mark envelopes as DELIVERED).
 * Accepts an array of messageIds.
 */
router.post('/ack', authenticate, async (req, res) => {
  try {
    const { messageIds } = req.body;

    if (!Array.isArray(messageIds) || messageIds.length === 0) {
      return res.status(400).json({ error: 'messageIds array is required.' });
    }

    if (messageIds.length > 200) {
      return res.status(400).json({ error: 'messageIds array is too large (max 200).' });
    }

    await MessageEnvelope.updateMany(
      {
        messageId: { $in: messageIds },
        recipientId: req.user.userId,
        status: 'QUEUED',
      },
      { $set: { status: 'DELIVERED', deliveredAt: new Date() } }
    );

    res.json({ message: 'Messages acknowledged.' });
  } catch (error) {
    console.error('Ack messages error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
