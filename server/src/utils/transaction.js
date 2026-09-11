const mongoose = require('mongoose');

/**
 * Run `fn(session)` inside a MongoDB multi-document transaction.
 *
 * Uses ClientSession.withTransaction, which retries the callback on transient
 * errors (e.g. TransientTransactionError, WriteConflict) and commits atomically.
 *
 * Requires a replica-set deployment (Atlas free tier qualifies). For standalone
 * single-node MongoDB this will throw — see config/env.js which enforces the
 * replica-set requirement in production.
 *
 * @template T
 * @param {(session: import('mongoose').ClientSession) => Promise<T>} fn
 * @returns {Promise<T>}
 */
async function runInTransaction(fn) {
  const session = await mongoose.startSession();
  try {
    let result;
    await session.withTransaction(async () => {
      result = await fn(session);
    });
    return result;
  } finally {
    await session.endSession();
  }
}

module.exports = { runInTransaction };
