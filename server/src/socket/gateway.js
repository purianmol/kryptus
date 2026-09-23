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

// In-memory connection registry: Map<userId, Map<deviceId, Set<socketId>>>
const connectionRegistry = new Map();
const MIN_PROTO_VERSION = 1;

/**
 * Get the online presence map: userId -> array of online deviceIds.
 */
function getOnlineUsers() {
  const out = {};
  for (const [userId, devices] of connectionRegistry) {
    out[userId] = Array.from(devices.keys());
  }
  return out;
}

/**
 * Register a socket under (userId, deviceId).
 */
function registerSocket(socket) {
  const { userId, deviceId } = socket;
  if (!connectionRegistry.has(userId)) connectionRegistry.set(userId, new Map());
  const devices = connectionRegistry.get(userId);
  if (!devices.has(deviceId)) devices.set(deviceId, new Set());
  devices.get(deviceId).add(socket.id);
}

/**
 * Remove a socket from the registry.
 */
function unregisterSocket(socket) {
  const { userId, deviceId } = socket;
  const devices = connectionRegistry.get(userId);
  if (!devices) return;
  const sockets = devices.get(deviceId);
  if (sockets) {
    sockets.delete(socket.id);
    if (sockets.size === 0) devices.delete(deviceId);
  }
  if (devices.size === 0) connectionRegistry.delete(userId);
}

/**
 * Presence batching: coalesce users_online broadcasts (1s) and debounce
 * lastSeenAt writes (30s) to avoid broadcast storms / DB churn.
 */
let presenceBroadcastTimer = null;
let lastSeenTimers = new Map(); // userId -> timer

function schedulePresenceBroadcast(io) {
  if (presenceBroadcastTimer) return;
  presenceBroadcastTimer = setTimeout(() => {
    presenceBroadcastTimer = null;
    io.emit('users_online', getOnlineUsers());
  }, 1000);
}

function debounceLastSeen(userId) {
  if (lastSeenTimers.has(userId)) return;
  lastSeenTimers.set(
    userId,
    setTimeout(async () => {
      lastSeenTimers.delete(userId);
      await User.findByIdAndUpdate(userId, { lastSeenAt: new Date() }).catch(() => {});
    }, 30000)
  );
}

/**
 * Canonical conversation key: sorted `${min(senderId,recipientId)}:${max(...)}`
 */
function conversationKey(a, b) {
  const [x, y] = [String(a), String(b)].sort();
  return `${x}:${y}`;
}

// Store the io instance so REST routes can emit socket events (device events).
let gatewayIo = null;

/**
 * Emit a device event to ALL sockets of a user EXCEPT the one identified by
 * `exceptSocketId` (the registering/revoking socket itself).
 */
function emitDeviceEvent(userId, exceptSocketId, event, payload) {
  if (!gatewayIo) return;
  const devices = connectionRegistry.get(userId);
  if (!devices) return;
  for (const sockets of devices.values()) {
    for (const socketId of sockets) {
      if (socketId === exceptSocketId) continue;
      gatewayIo.to(socketId).emit(event, payload);
    }
  }
}

/**
 * Initialize Socket.io gateway on the given io instance
 */
function initializeGateway(io) {
  gatewayIo = io;
  // ── Authentication middleware ──
  // Verify JWT before allowing WebSocket connection. Accepts the current or
  // the previous (rotation) secret. Also binds deviceId + protoVersion.
  io.use((socket, next) => {
    const token = socket.handshake.auth.token;
    const deviceId = socket.handshake.auth.deviceId || null;
    const protoVersion = socket.handshake.auth.protoVersion || 0;

    if (!token) {
      return next(new Error('Authentication required.'));
    }
    if (protoVersion < MIN_PROTO_VERSION) {
      return next(new Error('upgrade_required'));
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
    socket.deviceId = deviceId;
    next();
  });

  io.on('connection', (socket) => {
    const { userId, username, deviceId } = socket;
    console.log(`🟢 Connected: ${username} (${userId}) device=${deviceId || '?'}`);

    // ── Register connection (multi-device) ──
    registerSocket(socket);

    // Debounced lastSeen write + batched presence broadcast.
    debounceLastSeen(userId);
    schedulePresenceBroadcast(io);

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

    // ── send_message relay (AFTER durable write) ──
        // Fan out to ALL of the recipient's online devices (Phase 5 §7.2).
        const recipientDevices = connectionRegistry.get(recipientId);
        if (recipientDevices) {
          for (const sockets of recipientDevices.values()) {
            for (const socketId of sockets) {
              io.to(socketId).emit('receive_message', {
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
          }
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
          // Notify sender that the message was delivered (all sender devices).
          const logical = await LogicalMessage.findById(messageId).lean();
          if (logical) {
            const senderDevices = connectionRegistry.get(logical.senderId.toString());
            if (senderDevices) {
              for (const sockets of senderDevices.values()) {
                for (const socketId of sockets) {
                  io.to(socketId).emit('msg_delivered', { messageId, envelopeId: envId });
                }
              }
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
      const recipientDevices = connectionRegistry.get(recipientId);
      if (recipientDevices) {
        for (const sockets of recipientDevices.values()) {
          for (const socketId of sockets) {
            io.to(socketId).emit('typing_start', { userId });
          }
        }
      }
    });

    socket.on('typing_stop', (data) => {
      const { recipientId } = data;
      const recipientDevices = connectionRegistry.get(recipientId);
      if (recipientDevices) {
        for (const sockets of recipientDevices.values()) {
          for (const socketId of sockets) {
            io.to(socketId).emit('typing_stop', { userId });
          }
        }
      }
    });

    // ── disconnect handler ──
    socket.on('disconnect', async () => {
      console.log(`🔴 Disconnected: ${username} (${userId}) device=${deviceId || '?'}`);

      unregisterSocket(socket);

      // Debounced lastSeen write + batched presence broadcast.
      debounceLastSeen(userId);
      schedulePresenceBroadcast(io);
    });

    // ── Flush queued messages on connect (fire-and-forget, AFTER handlers) ──
    // Only this connecting device's envelopes are flushed.
    (async () => {
      try {
        const queuedEnvelopes = await MessageEnvelope.find({
          recipientId: userId,
          recipientDeviceId: deviceId || null,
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

module.exports = { initializeGateway, getOnlineUsers, emitDeviceEvent };
