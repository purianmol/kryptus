const mongoose = require('mongoose');
const { Schema } = mongoose;

const SessionSchema = new Schema({
  userId: {
    type: Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true,
  },
  refreshTokenHash: {
    type: String,
    required: true,
  },
  // Holds the previous refresh-token hash so a reused (rotated) token can be
  // recognized as theft. Rotated tokens are matched against this field.
  previousRefreshTokenHash: {
    type: String,
  },
  deviceId: {
    type: String,
  },
  // SHA-256 of the per-device token issued by POST /api/v1/devices.
  deviceTokenHash: {
    type: String,
  },
  userAgent: {
    type: String,
  },
  issuedAt: {
    type: Date,
    default: Date.now,
  },
  expiresAt: {
    type: Date,
    required: true,
  },
  revoked: {
    type: Boolean,
    default: false,
  },
  revokedReason: {
    type: String, // 'logout' | 'token_reuse'
  },
});

// Lookup by refresh token hash — the hot path for refresh/logout.
SessionSchema.index({ refreshTokenHash: 1, revoked: 1 });
// Session listing / takeover revocation by user.
SessionSchema.index({ userId: 1, revoked: 1 });
// TTL index — MongoDB automatically purges expired session documents
SessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('Session', SessionSchema);
