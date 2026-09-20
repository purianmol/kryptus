/**
 * Conversation cache (Phase 2 §4.3): localStorage stores ONLY ciphertext +
 * metadata, never decrypted message text. Decrypted text exists only in memory
 * during render.
 *
 * These helpers are pure so they are unit-testable.
 */

/**
 * Project an in-memory conversation map (which may carry decrypted `text`)
 * into the ciphertext-only shape that may be persisted.
 *
 * @param {Object<string, Array<object>>} conversations
 *   conversations[peerId] = [{ id, senderId, text, ciphertext, iv, seq,
 *                             timestamp, status, kdfVersion, senderDeviceId }]
 * @returns {Object<string, Array<object>>} ciphertext-only (no `text`)
 */
export function toCiphertextCache(conversations) {
  const out = {};
  for (const [peerId, msgs] of Object.entries(conversations || {})) {
    out[peerId] = (msgs || []).map((m) => {
      const { text, failed, ...meta } = m; // strip decrypted text and derived flags
      return {
        ...meta,
        // `failed` is derived/transient — not part of the durable cache.
      };
    });
  }
  return out;
}

/**
 * Parse a persisted ciphertext-only cache back into in-memory message objects.
 * Restored messages have no `text`; callers that have keys in memory should
 * re-decrypt on open (the server history is the source of truth).
 *
 * @param {string} raw - JSON string from localStorage
 * @returns {Object<string, Array<object>>}
 */
export function fromCiphertextCache(raw) {
  if (!raw || typeof raw !== 'string') return {};
  try {
    return JSON.parse(raw) || {};
  } catch {
    return {};
  }
}

/**
 * True if a conversation map contains any decrypted `text` that must NOT be
 * persisted (used as a safety guard in the save path).
 */
export function containsPlaintext(conversations) {
  for (const msgs of Object.values(conversations || {})) {
    for (const m of msgs || []) {
      if (typeof m.text === 'string') return true;
    }
  }
  return false;
}
