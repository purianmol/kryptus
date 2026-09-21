const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/authenticate');
const MessageEnvelope = require('../models/MessageEnvelope');
const { historyFor, pendingFor } = require('../utils/history');

/**
 * GET /api/messages/pending
 * Fallback fetch of queued (undelivered) envelopes for the authenticated user.
 * Dual-read: includes legacy QUEUED rows while USE_DEVICE_BUNDLES is enabled.
 */
router.get('/pending', authenticate, async (req, res) => {
  try {
    const messages = await pendingFor(req.user.userId);
    res.json({ messages });
  } catch (error) {
    console.error('Pending messages error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/messages/history/:peerId
 * Fetch full conversation history with a peer, merged legacy + new-format rows.
 * Ordered by (seq, createdAt).
 */
router.get('/history/:peerId', authenticate, async (req, res) => {
  try {
    const { peerId } = req.params;
    const messages = await historyFor(req.user.userId, peerId);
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
    console.error('Ack error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
