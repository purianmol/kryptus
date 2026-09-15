const fs = require('fs');
const os = require('os');
const path = require('path');
const { MongoMemoryReplSet } = require('mongodb-memory-server');

/**
 * Jest globalSetup — starts ONE replica-set mongod shared by all test suites.
 * Writes the URI to a temp file that each worker reads in setup-env.js.
 * Avoids spawning one mongod per suite (which starves primary election).
 */
module.exports = async function globalSetup() {
  // Use an explicit, writable tmp dir and disable FTDC (full-time diagnostic
  // data capture) — writing metrics to a fresh /tmp subdir can fail on some
  // systems and crash mongod during replSetInitiate.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kryptus-mongo-'));
  process.env.KRYPTUS_MONGO_TMPDIR = tmpDir;

  const replSet = await MongoMemoryReplSet.create({
    replSet: {
      count: 1,
      // instanceOpts in MongoMemoryReplSet is an ARRAY of per-member options;
      // spread the spawn args into each member.
      instanceOpts: [
        {
          args: ['--setParameter', 'enableDiagnosticDataCapture=false'],
        },
      ],
    },
    // Pin to a mongod binary compatible with the bundled driver (7.10).
    binary: { version: '8.0.6' },
  });
  const uri = replSet.getUri();

  // Wait for a primary to be elected before tests run.
  await replSet.waitUntilRunning();

  const file = path.join(os.tmpdir(), 'kryptus-mongo-uri.txt');
  fs.writeFileSync(file, uri, 'utf8');

  globalThis.__KRYPTUS_MONGODB__ = replSet;
};
