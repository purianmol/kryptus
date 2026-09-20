import { describe, it, expect } from 'vitest';
import { toCiphertextCache, fromCiphertextCache, containsPlaintext } from '../conversationCache';

describe('conversationCache (ciphertext-only)', () => {
  const msgs = {
    peer1: [
      {
        id: 'a',
        senderId: 'me',
        text: 'TOP-SECRET PLAINTEXT',
        ciphertext: 'ct-a',
        iv: 'iv-a',
        seq: 1,
        timestamp: '2026-01-01T00:00:00Z',
        status: 'sent',
        failed: true,
      },
    ],
    peer2: [],
  };

  it('strips decrypted text and derived flags from the persisted shape', () => {
    const cached = toCiphertextCache(msgs);
    const m = cached.peer1[0];
    expect(m).not.toHaveProperty('text');
    expect(m).not.toHaveProperty('failed');
    expect(m).toHaveProperty('ciphertext', 'ct-a');
    expect(m).toHaveProperty('iv', 'iv-a');
    expect(m).toHaveProperty('seq', 1);
    expect(m).toHaveProperty('timestamp');
  });

  it('round-trips through JSON without plaintext', () => {
    const raw = JSON.stringify(toCiphertextCache(msgs));
    expect(raw).not.toContain('TOP-SECRET PLAINTEXT');
    const back = fromCiphertextCache(raw);
    expect(back.peer1[0].ciphertext).toBe('ct-a');
  });

  it('fromCiphertextCache tolerates bad JSON', () => {
    expect(fromCiphertextCache('not json')).toEqual({});
    expect(fromCiphertextCache(null)).toEqual({});
  });

  it('containsPlaintext detects plaintext that must not be persisted', () => {
    expect(containsPlaintext(msgs)).toBe(true);
    expect(containsPlaintext(toCiphertextCache(msgs))).toBe(false);
  });
});
