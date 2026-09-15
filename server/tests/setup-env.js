const fs = require('fs');
const os = require('os');
const path = require('path');

// Test environment bootstrap — must run before any module that reads process.env.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_secret_0123456789abcdef0123456789abcdef';
process.env.JWT_EXPIRY = '15m';
process.env.REFRESH_EXPIRY_DAYS = '7';
process.env.PORT = '5999';

// Read the shared replica-set URI written by globalSetup.
const uriFile = path.join(os.tmpdir(), 'kryptus-mongo-uri.txt');
if (fs.existsSync(uriFile)) {
  process.env.MONGO_URI = fs.readFileSync(uriFile, 'utf8').trim();
}
