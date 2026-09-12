const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * LogicalMessage — one user-visible message.
 *
 * Ordering (seq) is a property of the logical message, allocated once,
 * server-side, inside the send transaction. MessageEnvelope rows reference
 * this by _id (the client-generated UUIDv4 messageId).
 */
const LogicalMessageSchema = new Schema({
  _id: {
    type: String,
    required: true,
    // client-generated UUIDv4 (crypto.randomUUID on the client)
  },
  conversationId: {
    type: String,
    required: true,
    // sorted `${min(senderId,recipientId)}:${max(...)}` — canonical conversation key
  },
  senderId: {
    type: Schema.Types.ObjectId,
    ref: 'User',
    required: true,
  },
  recipientId: {
    type: Schema.Types.ObjectId,
    ref: 'User',
    required: true,
  },
  seq: {
    type: Number,
    required: true,
    // strictly monotonic per conversation, allocated from the Counter collection
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

// Canonical order + uniqueness per conversation (exactly one seq per logical message).
LogicalMessageSchema.index({ conversationId: 1, seq: 1 }, { unique: true });
// Efficient history queries per sender/recipient pair.
LogicalMessageSchema.index({ senderId: 1, recipientId: 1, createdAt: 1 });
// Retention: ciphertext metadata is retained 365 days for cross-device sync.
LogicalMessageSchema.index({ createdAt: 1 }, { expireAfterSeconds: 365 * 24 * 60 * 60 });

module.exports = mongoose.model('LogicalMessage', LogicalMessageSchema);
