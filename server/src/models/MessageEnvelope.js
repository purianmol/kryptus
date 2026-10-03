const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * MessageEnvelope — the per-device ciphertext for one logical message.
 *
 * In Phase 0 there is exactly one envelope per logical message
 * (recipientDeviceId = null, senderDeviceId = 'legacy'). Phase 2/5 introduce
 * real device ids and fan-out (one envelope per recipient device + the
 * sender's other devices). The two-collection split, seq, conversationId and
 * envelope-level dedup are all live from Phase 0.
 */
const MessageEnvelopeSchema = new Schema({
  _id: {
    type: String,
    required: true,
    // envelopeId = `${messageId}:${recipientDeviceId}` — deterministic, idempotent
  },
  messageId: {
    type: String,
    ref: 'LogicalMessage',
    required: true,
  },
  conversationId: {
    type: String,
    required: true,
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
  senderDeviceId: {
    type: String,
    required: true,
  },
  // 'delivery' = recipient-device envelope; 'self_sync' = sender's other device.
  purpose: {
    type: String,
    enum: ['delivery', 'self_sync'],
    default: 'delivery',
  },
  recipientDeviceId: {
    type: String,
    default: null, // null = legacy/format-0 placeholder (Phase 1+ backfill)
  },
  ciphertext: {
    type: String,
    required: true,
    // base64 encrypted payload — server cannot read it
  },
  iv: {
    type: String,
    required: true,
    // base64 nonce
  },
  ephemeralKey: String, // reserved Phase 4 (X3DH sender ephemeral public key)
  signedPreKeyId: Number, // reserved Phase 4
  oneTimePreKeyId: Number, // reserved Phase 4
  kdfVersion: {
    type: Number,
    default: 0, // 0 in Phase 0; 1 from Phase 4 (X3DH)
  },
  status: {
    type: String,
    enum: ['QUEUED', 'DELIVERED'],
    default: 'QUEUED',
  },
  deliveredAt: Date,
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

// Exactly one envelope per (message, recipient device); idempotent re-sends.
MessageEnvelopeSchema.index({ messageId: 1, recipientDeviceId: 1 }, { unique: true });
// Efficient queued-message flush per recipient device.
MessageEnvelopeSchema.index({ recipientId: 1, recipientDeviceId: 1, status: 1, createdAt: 1 });
// History lookup by conversation.
MessageEnvelopeSchema.index({ conversationId: 1, createdAt: 1 });

module.exports = mongoose.model('MessageEnvelope', MessageEnvelopeSchema);
