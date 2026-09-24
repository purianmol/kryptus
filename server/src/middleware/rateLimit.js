const rateLimit = require('express-rate-limit');

// Strict rate limit for auth endpoints — prevents brute-force attacks
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20, // max 20 requests per window per IP
  message: { error: 'Too many authentication attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Rate limit for key upload — prevents pre-key exhaustion attacks
const keyUploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: 'Too many key upload requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// General API rate limit
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Backup-fetch brute-force protection: encrypted backups are fetchable by
// authenticated users; this caps online brute-force of the passphrase.
const backupLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20, // 20 backup fetches / 15 min / (IP,userId) pair
  keyGenerator: (req) => `${req.ip}|${req.user?.userId || 'anon'}`,
  message: { error: 'Too many backup fetch attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

module.exports = { authLimiter, keyUploadLimiter, apiLimiter, backupLimiter };
