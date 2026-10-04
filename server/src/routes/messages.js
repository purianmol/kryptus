const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/authenticate');
const DeviceBundle = require('../models/DeviceBundle');
const MessageEnvelope = require('../models/MessageEnvelope');
const { historyFor, pendingFor } = require('../utils/history');

/**
 * Resolve the authenticated device (from JWT) and verify it is registered,
 * owned by the user, and not revoked. F3: deviceId is NEVER taken from a query
 * param without this check.
 */
async function requireDevice(req, res) {
  const deviceId = req.user?.deviceId;
  if (!deviceId) {
    res.status(401).json({ error: 'No authenticated device. Sign in with a device.' });
    return null;
  }
  const bundle = await DeviceBundle.findOne({
    userId: req.user.userId,
    deviceId,
    revokedAt: null,
  }).lean();
  if (!bundle) {
    res.status(403).json({ error: 'Device is not registered or was revoked.' });
    return null;
  }
  return deviceId;
}

/**
 * GET /api/messages/pending
 * Device-specific fallback fetch of queued envelopes for the authenticated device.
 */
router.get('/pending', authenticate, async (req, res) => {
  try {
    const deviceId = await requireDevice(req, res);
    if (!deviceId) return;
    const messages = await pendingFor(req.user.userId, deviceId);
    res.json({ messages });
  } catch (error) {
    console.error('Pending messages error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/messages/history/:peerId
 * Device-specific conversation history: the requesting device gets only its own
 * envelope per logical message.
 */
router.get('/history/:peerId', authenticate, async (req, res) => {
  try {
    const { peerId } = req.params;
    const deviceId = await requireDevice(req, res);
    if (!deviceId) return;
    const messages = await historyFor(req.user.userId, peerId, deviceId);
    res.json({ messages });
  } catch (error) {
    console.error('History fetch error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/messages/ack
 * Acknowledge receipt — marks only the authenticated device's envelopes DELIVERED.
 */
router.post('/ack', authenticate, async (req, res) => {
  try {
    const deviceId = await requireDevice(req, res);
    if (!deviceId) return;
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
        recipientDeviceId: deviceId,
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
