/**
 * Security headers (Phase 6 §8.1).
 * CSP + anti-sniffing + referrer policy to shrink the XSS surface that could
 * read in-memory keys (device keys are memory-only; this protects the rest).
 */
const securityHeaders = (req, res, next) => {
  // No inline scripts in production builds (Vite emits external JS only).
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'", // CSS-in-JS needs inline styles in dev/build
      "img-src 'self' data: https:",
      "connect-src 'self' wss: https:",
      "object-src 'none'",
      "base-uri 'self'",
    ].join('; ')
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '0'); // CSP is the modern control
  next();
};

module.exports = { securityHeaders };
