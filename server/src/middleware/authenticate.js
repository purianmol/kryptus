const jwt = require('jsonwebtoken');

/**
 * JWT authentication middleware.
 * Extracts Bearer token from Authorization header, verifies it (accepting the
 * current or the previous rotation secret), and attaches decoded user info.
 */
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }

  const token = authHeader.split(' ')[1];

  let decoded = null;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    if (process.env.JWT_SECRET_PREVIOUS) {
      try {
        decoded = jwt.verify(token, process.env.JWT_SECRET_PREVIOUS);
      } catch (prevErr) {
        return handleJwtError(prevErr, res);
      }
    } else {
      return handleJwtError(err, res);
    }
  }

  req.user = {
    userId: decoded.userId,
    username: decoded.username,
    deviceId: decoded.deviceId || null, // F3: authenticated device context
  };
  next();
};

function handleJwtError(error, res) {
  if (error.name === 'TokenExpiredError') {
    return res.status(401).json({ error: 'Token expired. Please refresh.' });
  }
  return res.status(401).json({ error: 'Invalid token.' });
}

module.exports = authenticate;
