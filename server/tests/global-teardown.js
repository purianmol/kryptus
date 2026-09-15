const fs = require('fs');
const os = require('os');
const path = require('path');

/**
 * Jest globalTeardown — stops the shared replica-set mongod and removes temp dirs.
 */
module.exports = async function globalTeardown() {
  const replSet = globalThis.__KRYPTUS_MONGODB__;
  if (replSet) {
    await replSet.stop();
    globalThis.__KRYPTUS_MONGODB__ = undefined;
  }
  const uriFile = path.join(os.tmpdir(), 'kryptus-mongo-uri.txt');
  if (fs.existsSync(uriFile)) fs.unlinkSync(uriFile);
  const tmpDir = process.env.KRYPTUS_MONGO_TMPDIR;
  if (tmpDir && fs.existsSync(tmpDir)) {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) { /* best-effort */ }
  }
};
