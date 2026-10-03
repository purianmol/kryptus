const rateLimit = require('express-rate-limit');

// In tests, many suites share one IP (127.0.0.1) and register many users, so
// raise the limits to avoid false 429s. Production limits are unchanged.
const isTest = process.env.NODE_ENV === 'test';
const testMax = (n) => (isTest ? 10_000 : n);

// Strict rate limit for auth endpoints — prevents brute-force attacks
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: testMax(20), // max 20 requests per window per IP (10k in tests)
  message: { error: 'Too many authentication attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Rate limit for key upload — prevents pre-key exhaustion attacks
const keyUploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: testMax(30),
  message: { error: 'Too many key upload requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// General API rate limit
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: testMax(100),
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
