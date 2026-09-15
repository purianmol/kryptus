const mongoose = require('mongoose');
const fs = require('fs');
const os = require('os');
const path = require('path');

let uri;

/**
 * Resolve the shared replica-set URI (started by globalSetup).
 * Each test suite connects mongoose to it; suites share one mongod so primary
 * election completes once and suites don't starve each other.
 */
async function startReplSetMongo() {
  const file = path.join(os.tmpdir(), 'kryptus-mongo-uri.txt');
  if (!fs.existsSync(file)) {
    throw new Error('Shared Mongo URI file missing. globalSetup must have run.');
  }
  uri = fs.readFileSync(file, 'utf8').trim();
  process.env.MONGO_URI = uri;
  return uri;
}

function getUri() {
  if (!uri) throw new Error('Mongo not started. Call startReplSetMongo() first.');
  return uri;
}

async function stopMongo() {
  // The shared replset is stopped in globalTeardown; nothing to do per-suite.
  uri = null;
}

module.exports = { startReplSetMongo, stopMongo, getUri };
