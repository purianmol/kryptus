const jwt = require('jsonwebtoken');
const { ObjectId } = require('mongoose').Types;
const LogicalMessage = require('../models/LogicalMessage');
const MessageEnvelope = require('../models/MessageEnvelope');
const Counter = require('../models/Counter');
const User = require('../models/User');
const { runInTransaction } = require('../utils/transaction');

/**
 * Socket.io Gateway
 *
 * Responsibilities:
 * - JWT authentication on handshake (supports JWT_SECRET_PREVIOUS rotation)
 * - userId <-> socketId connection registry
 * - Real-time message routing (online relay or offline persist)
 * - Persist-then-relay: messages are committed to Mongo BEFORE the recipient
 *   is notified, and msg_sent is only emitted after a durable write
 * - Flush queued messages on reconnect
 * - Broadcast online/offline user status
 *
 * Phase 0 note: the send path creates one LogicalMessage (with a monotonic,
 * per-conversation seq) and one MessageEnvelope (recipientDeviceId = null,
 * senderDeviceId = 'legacy'). Device fan-out lands in Phase 2/5; the ordering
 * and dedup primitives are live from Phase 0.
 */

// In-memory connection registry: Map<userId, socketId>
const connectionRegistry = new Map();

/**
 * Get array of currently online user IDs
 */
function getOnlineUsers() {
  return Array.from(connectionRegistry.keys());
}

/**
 * Canonical conversation key: sorted `${min(senderId,recipientId)}:${max(...)}`
 */
function conversationKey(a, b) {
  const [x, y] = [String(a), String(b)].sort();
  return `${x}:${y}`;
}

/**
 * Initialize Socket.io gateway on the given io instance
 */
function initializeGateway(io) {
  // ── Authentication middleware ──
  // Verify JWT before allowing WebSocket connection. Accepts the current or
  // the previous (rotation) secret.
  io.use((socket, next) => {
    const token = socket.handshake.auth.token;

    if (!token) {
      return next(new Error('Authentication required.'));
    }

    let decoded = null;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch (err) {
      if (process.env.JWT_SECRET_PREVIOUS) {
        try {
          decoded = jwt.verify(token, process.env.JWT_SECRET_PREVIOUS);
        } catch (prevErr) {
          return next(new Error('Invalid or expired token.'));
        }
      } else {
        return next(new Error('Invalid or expired token.'));
      }
    }

    socket.userId = decoded.userId;
    socket.username = decoded.username;
    next();
  });

  io.on('connection', (socket) => {
    const { userId, username } = socket;
    console.log(`🟢 Connected: ${username} (${userId})`);

    // ── Register connection ──
    connectionRegistry.set(userId, socket.id);

    // Broadcast updated online users to all clients
    io.emit('users_online', getOnlineUsers());

    // ── send_message handler (registered FIRST so emits are never missed) ──
    socket.on('send_message', async (data) => {
      try {
        const {
          recipientId,
          messageId,
          ciphertext,
          iv,
          senderDeviceId,
          recipientDeviceId,
          ephemeralKey,
          signedPreKeyId,
          oneTimePreKeyId,
          kdfVersion,
        } = data;

        if (!recipientId || !messageId || !ciphertext || !iv) {
          return socket.emit('error_message', {
            error: 'Missing required fields: recipientId, messageId, ciphertext, iv',
          });
        }

        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(messageId)) {
          return socket.emit('error_message', {
            error: 'Invalid messageId format. Expected a UUIDv4.',
          });
        }

        const conversationId = conversationKey(userId, recipientId);
        // Phase 4: envelopes are addressed per recipient device.
        const envDevice = recipientDeviceId || 'legacy';
        const envelopeId = `${messageId}:${envDevice}`;

        // ── Persist-then-relay: durable write first, notify after ──
        const { seq, alreadyExisting } = await runInTransaction(async (session) => {
          const existing = await LogicalMessage.findById(messageId).session(session);
          if (existing) {
            return { seq: existing.seq, alreadyExisting: true };
          }

          // Allocate a monotonic per-conversation sequence number (atomic $inc).
          const counter = await Counter.findByIdAndUpdate(
            conversationId,
            { $inc: { value: 1 } },
            { session, new: true, upsert: true, setDefaultsOnInsert: true }
          );
          const seq = counter.value;

          await LogicalMessage.create(
            [{ _id: messageId, conversationId, senderId: userId, recipientId, seq }],
            { session }
          );

          // Phase 4: one envelope per (message, recipient device), carrying the
          // X3DH session material (kdfVersion 1) or legacy identity-ECDH (0).
          await MessageEnvelope.create(
            [{
              _id: envelopeId,
              messageId,
              conversationId,
              senderId: userId,
              recipientId,
              senderDeviceId: senderDeviceId || 'legacy',
              recipientDeviceId: recipientDeviceId || null,
              ciphertext,
              iv,
              ephemeralKey: ephemeralKey || undefined,
              signedPreKeyId: signedPreKeyId || undefined,
              oneTimePreKeyId: oneTimePreKeyId || undefined,
              kdfVersion: kdfVersion || 0,
              status: 'QUEUED',
            }],
            { session }
          );

          return { seq };
        });

        // ── Relay only AFTER durable write ──
        const recipientSocketId = connectionRegistry.get(recipientId);
        if (recipientSocketId) {
          io.to(recipientSocketId).emit('receive_message', {
            messageId,
            seq,
            envelopeId,
            senderId: userId,
            senderDeviceId: senderDeviceId || 'legacy',
            recipientDeviceId: recipientDeviceId || null,
            ciphertext,
            iv,
            ephemeralKey: ephemeralKey || undefined,
            signedPreKeyId: signedPreKeyId || undefined,
            oneTimePreKeyId: oneTimePreKeyId || undefined,
            kdfVersion: kdfVersion || 0,
            createdAt: new Date(),
          });
        }

        // Confirm to sender that message was durably accepted
        socket.emit('msg_sent', { messageId, seq, alreadyExisting, envelopeId });
      } catch (error) {
        console.error('send_message error:', error);
        socket.emit('error_message', { error: 'Failed to send message.' });
      }
    });

    // ── msg_ack handler ──
    // Recipient confirms they received and decrypted an envelope. The ack
    // carries the envelopeId (per-message + recipient device), so delivery
    // state is tracked per device — not just per message.
    socket.on('msg_ack', async (data) => {
      try {
        const { messageId, envelopeId } = data;
        if (!messageId) return;

        const envId = envelopeId || `${messageId}:legacy`;

        const envelope = await MessageEnvelope.findOneAndUpdate(
          { _id: envId, messageId, status: 'QUEUED' },
          { status: 'DELIVERED', deliveredAt: new Date() },
          { new: true }
        );

        if (envelope) {
          // Notify sender that the message was delivered
          const logical = await LogicalMessage.findById(messageId).lean();
          if (logical) {
            const senderSocketId = connectionRegistry.get(logical.senderId.toString());
            if (senderSocketId) {
              io.to(senderSocketId).emit('msg_delivered', { messageId, envelopeId: envId });
            }
          }
        }
      } catch (error) {
        console.error('msg_ack error:', error);
      }
    });

    // ── typing indicators ──
    socket.on('typing_start', (data) => {
      const { recipientId } = data;
      const recipientSocketId = connectionRegistry.get(recipientId);
      if (recipientSocketId) {
        io.to(recipientSocketId).emit('typing_start', { userId });
      }
    });

    socket.on('typing_stop', (data) => {
      const { recipientId } = data;
      const recipientSocketId = connectionRegistry.get(recipientId);
      if (recipientSocketId) {
        io.to(recipientSocketId).emit('typing_stop', { userId });
      }
    });

    // ── disconnect handler ──
    socket.on('disconnect', async () => {
      console.log(`🔴 Disconnected: ${username} (${userId})`);

      connectionRegistry.delete(userId);

      // Update last seen (best-effort; connection may already be tearing down)
      await User.findByIdAndUpdate(userId, { lastSeenAt: new Date() }).catch(() => {});

      // Broadcast updated online users
      io.emit('users_online', getOnlineUsers());
    });

    // ── Flush queued messages on connect (fire-and-forget, AFTER handlers) ──
    (async () => {
      try {
        const queuedEnvelopes = await MessageEnvelope.find({
          recipientId: userId,
          status: 'QUEUED',
        })
          .sort({ createdAt: 1, _id: 1 })
          .lean();

        if (queuedEnvelopes.length > 0) {
          const messageIds = queuedEnvelopes.map((e) => e.messageId);
          const logicals = await LogicalMessage.find({ _id: { $in: messageIds } })
            .lean();

          const logicalById = new Map(logicals.map((m) => [m._id, m]));

          for (const env of queuedEnvelopes) {
            const logical = logicalById.get(env.messageId) || {};
            socket.emit('receive_message', {
              messageId: env.messageId,
              seq: logical.seq,
              envelopeId: env._id,
              senderId: logical.senderId ? logical.senderId.toString() : userId,
              senderDeviceId: env.senderDeviceId,
              recipientDeviceId: env.recipientDeviceId || null,
              ciphertext: env.ciphertext,
              iv: env.iv,
              ephemeralKey: env.ephemeralKey || null,
              signedPreKeyId: env.signedPreKeyId ?? null,
              oneTimePreKeyId: env.oneTimePreKeyId ?? null,
              kdfVersion: env.kdfVersion,
              createdAt: env.createdAt,
            });
          }
          console.log(`📨 Flushed ${queuedEnvelopes.length} queued messages to ${username}`);
        }
      } catch (error) {
        console.error('Flush error:', error);
      }
    })();
  });
}

module.exports = { initializeGateway, getOnlineUsers };
