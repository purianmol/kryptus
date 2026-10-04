const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const crypto = require('crypto');
const User = require('../models/User');
const Session = require('../models/Session');

/**
 * Generate JWT access token (short-lived, stateless).
 * deviceId is bound into the token so REST endpoints have authenticated
 * device context (F3) without trusting a client-supplied query parameter.
 */
function generateAccessToken(user, deviceId) {
  return jwt.sign(
    {
      userId: user._id.toString(),
      username: user.username,
      deviceId: deviceId || undefined,
    },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRY || '15m' }
  );
}

/**
 * Generate opaque refresh token + create Session in DB.
 * deviceId / deviceTokenHash are optional (Phase 1 device binding); when the
 * client provides them, the session row is bound to that device so the
 * /api/v1/devices/:deviceId PATCH can verify the per-device token.
 */
async function createSession(user, userAgent, { deviceId, deviceTokenHash } = {}) {
  const refreshToken = crypto.randomBytes(64).toString('hex');
  const refreshTokenHash = crypto
    .createHash('sha256')
    .update(refreshToken)
    .digest('hex');

  const expiresAt = new Date();
  const days = parseInt(process.env.REFRESH_EXPIRY_DAYS) || 7;
  expiresAt.setDate(expiresAt.getDate() + days);

  await Session.create({
    userId: user._id,
    refreshTokenHash,
    userAgent: userAgent || 'unknown',
    expiresAt,
    deviceId: deviceId || undefined,
    deviceTokenHash: deviceTokenHash || undefined,
  });

  return refreshToken;
}

/**
 * POST /api/auth/register
 * Create account, return access JWT + refresh token
 */
router.post('/register', async (req, res) => {
  try {
    const { username, password, deviceId } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    // Check if username already exists
    const existingUser = await User.findOne({ username });
    if (existingUser) {
      return res.status(409).json({ error: 'Username already taken.' });
    }

    // Hash password with Argon2id (OWASP recommended)
    const passwordHash = await argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 65536, // 64 MB
      timeCost: 3,
      parallelism: 4,
    });

    const user = await User.create({ username, passwordHash });

    // Optional Phase 1 device binding: client sends deviceId on register so the
    // session row carries the device; the per-device token is issued separately
    // via POST /api/v1/devices.
    const accessToken = generateAccessToken(user, deviceId);
    const refreshToken = await createSession(user, req.headers['user-agent'], { deviceId });

    res.status(201).json({
      message: 'Registration successful.',
      user: user.toJSON(),
      accessToken,
      refreshToken,
    });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/auth/login
 * Authenticate, return access JWT + refresh token
 */
router.post('/login', async (req, res) => {
  try {
    const { username, password, deviceId } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const isPasswordValid = await argon2.verify(user.passwordHash, password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    // Update last seen
    user.lastSeenAt = new Date();
    await user.save();

    const accessToken = generateAccessToken(user, deviceId);
    const refreshToken = await createSession(user, req.headers['user-agent'], { deviceId });

    res.json({
      message: 'Login successful.',
      user: user.toJSON(),
      accessToken,
      refreshToken,
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/auth/refresh
 * Rotate the access JWT AND the refresh token against a valid Session.
 *
 * Rotation: each refresh issues a new refresh token and stores its hash,
 * invalidating the presented one. Reuse of a rotated (revoked) token is treated
 * as theft: all of the user's sessions are revoked.
 */
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required.' });
    }

    const refreshTokenHash = crypto
      .createHash('sha256')
      .update(refreshToken)
      .digest('hex');

    // Find by current hash OR previous (rotated) hash.
    // - Matching current hash → normal rotation.
    // - Matching previous hash → the OLD token is being reused → theft.
    let session = await Session.findOne({
      refreshTokenHash,
      revoked: false,
      expiresAt: { $gt: new Date() },
    });

    if (!session) {
      const reused = await Session.findOne({
        previousRefreshTokenHash: refreshTokenHash,
        revoked: false,
        expiresAt: { $gt: new Date() },
      });

      if (reused) {
        // Rotated-token reuse → revoke the whole session family.
        await Session.updateMany(
          { userId: reused.userId, revoked: false },
          { $set: { revoked: true, revokedReason: 'token_reuse' } }
        );
        console.warn('🛑 Refresh token reuse detected — all sessions revoked for user:', reused.userId);
        return res.status(401).json({ error: 'Invalid or expired refresh token.' });
      }

      return res.status(401).json({ error: 'Invalid or expired refresh token.' });
    }

    const user = await User.findById(session.userId);
    if (!user) {
      return res.status(401).json({ error: 'User not found.' });
    }

    // ── Rotate: issue a new refresh token, store its hash, and keep the
    //    old hash in previousRefreshTokenHash for reuse detection ──
    const newRefreshToken = crypto.randomBytes(64).toString('hex');
    const newRefreshTokenHash = crypto
      .createHash('sha256')
      .update(newRefreshToken)
      .digest('hex');

    session.previousRefreshTokenHash = session.refreshTokenHash;
    session.refreshTokenHash = newRefreshTokenHash;
    session.issuedAt = new Date();
    await session.save();

    const accessToken = generateAccessToken(user, session.deviceId);

    res.json({
      accessToken,
      refreshToken: newRefreshToken,
      user: user.toJSON(),
    });
  } catch (error) {
    console.error('Refresh error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/auth/logout
 * Revoke the current Session
 */
router.post('/logout', async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required.' });
    }

    const refreshTokenHash = crypto
      .createHash('sha256')
      .update(refreshToken)
      .digest('hex');

    const session = await Session.findOneAndUpdate(
      { refreshTokenHash },
      { revoked: true, revokedReason: 'logout' }
    );

    if (!session) {
      return res.status(404).json({ error: 'Session not found.' });
    }

    res.json({ message: 'Logged out successfully.' });
  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
