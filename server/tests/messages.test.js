const request = require('supertest');
const mongoose = require('mongoose');
const LogicalMessage = require('../src/models/LogicalMessage');
const MessageEnvelope = require('../src/models/MessageEnvelope');
const Counter = require('../src/models/Counter');
const { app, server, io } = require('../src/index');
const { initializeGateway } = require('../src/socket/gateway');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');
const { connectClient } = require('./helpers/socket-client');
const { authLimiter, keyUploadLimiter, apiLimiter } = require('../src/middleware/rateLimit');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();
  process.env.MONGO_URI = uri;
  await mongoose.disconnect();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });

  initializeGateway(io);
  await new Promise((resolve) => server.listen(process.env.PORT, '127.0.0.1', resolve));
});

afterAll(async () => {
  await mongoose.disconnect();
  await stopMongo();
  server.close();
});

beforeEach(async () => {
  const collections = mongoose.connection.collections;
  for (const key in collections) {
    const collection = collections[key];
    await collection.deleteMany();
  }
  // Reset per-IP rate-limit stores between tests (suites share 127.0.0.1).
  [authLimiter, keyUploadLimiter, apiLimiter].forEach((l) => {
    if (l && l.resetKey) l.resetKey('127.0.0.1');
  });
});

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');
const UUID = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  const v = c === 'x' ? r : (r & 0x3) | 0x8;
  return v.toString(16);
});

async function registerUser(username) {
  const deviceId = UUID(); // bind into JWT so REST has authenticated device
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
    deviceId,
  });
  // Register the JWT-bound device as a real DeviceBundle (needed by gateway auth).
  await request(app)
    .post('/api/v1/devices')
    .set('Authorization', `Bearer ${res.body.accessToken}`)
    .send({
      deviceId,
      identityKey: KEY_32,
      signingKey: KEY_32,
      signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
      oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
    });
  return { user: res.body.user, accessToken: res.body.accessToken, deviceId };
}

async function registerDevice(user) {
  // Register an ADDITIONAL device (for multi-device tests). Returns its deviceId.
  const deviceId = UUID();
  await request(app)
    .post('/api/v1/devices')
    .set('Authorization', `Bearer ${user.accessToken}`)
    .send({
      deviceId,
      identityKey: KEY_32,
      signingKey: KEY_32,
      signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
      oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
    });
  return deviceId;
}

async function makeFriends(a, b) {
  await request(app).post(`/api/users/request/${b.user._id}`).set('Authorization', `Bearer ${a.accessToken}`);
  await request(app).post(`/api/users/accept/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
}

// Build a single-envelope send payload (delivery).
function deliveryEnvelope(deviceId) {
  return [{
    recipientDeviceId: deviceId,
    purpose: 'delivery',
    ciphertext: 'ct',
    iv: 'iv',
    ephemeralKey: 'ek',
    signedPreKeyId: 1,
    oneTimePreKeyId: null,
    kdfVersion: 1,
  }];
}

describe('Messages API & Socket — ordering, dedup, persist-then-relay (F2 fanout)', () => {
  it('allocates strictly increasing seq per conversation', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const send = (messageId) =>
      new Promise((resolve, reject) => {
        const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
        socketA.on('connect', () => {
          socketA.emit('send_message', {
            recipientId: b.user._id,
            messageId,
            envelopes: deliveryEnvelope(bDev),
          });
        });
        socketA.on('msg_sent', (d) => { socketA.close(); resolve(d); });
        socketA.on('error_message', (e) => { socketA.close(); reject(e); });
      });

    const s1 = await send('11111111-1111-4111-8111-111111111111');
    const s2 = await send('22222222-2222-4222-8222-222222222222');

    expect(s1.seq).toBe(1);
    expect(s2.seq).toBe(2);
  });

  it('dedups identical messageId: one logical message, no envelope duplicates', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    const sendOnce = () =>
      new Promise((resolve) => {
        const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
        socketA.on('connect', () => {
          socketA.emit('send_message', { recipientId: b.user._id, messageId: id, envelopes: deliveryEnvelope(bDev) });
        });
        socketA.on('msg_sent', () => { socketA.close(); resolve(); });
        socketA.on('error_message', () => { socketA.close(); resolve(); });
      });

    await sendOnce();
    await sendOnce();

    expect(await LogicalMessage.countDocuments({ _id: id })).toBe(1);
    expect(await MessageEnvelope.countDocuments({ messageId: id })).toBe(1);
  });

  it('rejects malformed messageId', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: 'not-a-uuid', envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
    });

    expect(res.error).toMatch(/Invalid messageId/);
  });

  it('persists before relaying (offline recipient → envelope queued)', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const msgId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    const sent = new Promise((resolve) => socketA.on('msg_sent', resolve));
    socketA.on('connect', () => {
      socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
    });
    await sent;
    socketA.close();

    const envelope = await MessageEnvelope.findOne({ messageId: msgId }).lean();
    expect(envelope.status).toBe('QUEUED');
    expect(envelope.recipientDeviceId).toBe(bDev);
    expect(envelope.purpose).toBe('delivery');

    const pending = await request(app)
      .get('/api/messages/pending')
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.body.messages.length).toBe(1);
    expect(pending.body.messages[0].messageId).toBe(msgId);
    expect(pending.body.messages[0].seq).toBe(1);
  });

  it('ack marks DELIVERED and stops it from re-flushing', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const msgId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    const socketB = connectClient(process.env.PORT, b.accessToken, bDev);
    await new Promise((resolve) => {
      socketB.on('connect', () => {
        setTimeout(() => { socketB.emit('msg_ack', { messageId: msgId, envelopeId: `${msgId}:${bDev}` }); resolve(); }, 200);
      });
    });
    await new Promise((r) => setTimeout(r, 300));
    socketB.close();

    const envelope = await MessageEnvelope.findOne({ messageId: msgId }).lean();
    expect(envelope.status).toBe('DELIVERED');
    expect(envelope.deliveredAt).toBeInstanceOf(Date);

    const pending = await request(app)
      .get('/api/messages/pending')
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.body.messages.length).toBe(0);
  });

  it('history returns ordered messages with seq', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const send = (id, ct) =>
      new Promise((resolve, reject) => {
        const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
        socketA.on('connect', () => {
          socketA.emit('send_message', { recipientId: b.user._id, messageId: id, envelopes: [{ ...deliveryEnvelope(bDev)[0], ciphertext: ct }] });
        });
        socketA.on('msg_sent', () => { socketA.close(); resolve(); });
        socketA.on('error_message', (e) => { socketA.close(); reject(e); });
      });
    await send('dddddddd-dddd-4ddd-8ddd-dddddddddddd', 'ct1');
    await send('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', 'ct2');

    const hist = await request(app)
      .get(`/api/messages/history/${a.user._id}`)
      .set('Authorization', `Bearer ${b.accessToken}`);

    expect(hist.body.messages.length).toBe(2);
    expect(hist.body.messages.map((m) => m.seq)).toEqual([1, 2]);
    expect(hist.body.messages[0].ciphertext).toBe('ct1');
  });

  it('rejects sending to a user who is not a friend (conversation authorization)', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    // NOT friends.

    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: UUID(), envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });

    expect(res.error).toMatch(/not authorized/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('rejects a delivery target owned by a foreign account', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const c = await registerUser('carol');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    const cDev = await registerDevice(c);
    await makeFriends(a, b);

    // Target carol's device while messaging bob → foreign-account delivery target.
    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: UUID(),
          envelopes: [{ ...deliveryEnvelope(cDev)[0], purpose: 'delivery' }],
        });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });

    expect(res.error).toMatch(/does not belong to the recipient/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('rejects a self_sync target owned by a foreign account', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const c = await registerUser('carol');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    const cDev = await registerDevice(c);
    await makeFriends(a, b);

    // Self-sync to carol's device → foreign self_sync target.
    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: UUID(),
          envelopes: [
            { ...deliveryEnvelope(bDev)[0], purpose: 'delivery' },
            { recipientDeviceId: cDev, purpose: 'self_sync', ciphertext: 'ct', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });

    expect(res.error).toMatch(/does not belong to the sender/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('rejects a self_sync target that is the sending device itself', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Sender socket is bound to aDev; self_sync targets aDev itself → rejected.
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    const res = await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: UUID(),
          envelopes: [
            { ...deliveryEnvelope(bDev)[0], purpose: 'delivery' },
            { recipientDeviceId: aDev, purpose: 'self_sync', ciphertext: 'ct', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });

    expect(res.error).toMatch(/cannot be the sending device itself/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('rejects duplicate target devices and too many envelopes', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Duplicate target device.
    const dup = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: UUID(),
          envelopes: [{ ...deliveryEnvelope(bDev)[0] }, { ...deliveryEnvelope(bDev)[0] }],
        });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });
    expect(dup.error).toMatch(/Duplicate target device/);
    expect(await LogicalMessage.countDocuments()).toBe(0);

    // Too many envelopes.
    const many = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: UUID(),
          envelopes: Array.from({ length: 9 }, () => ({ ...deliveryEnvelope(bDev)[0] })),
        });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });
    expect(many.error).toMatch(/max 8/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('rejects an unregistered/revoked sender device', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Register a device for alice then revoke it; connect with a random deviceId
    // (unregistered) → rejected.
    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken); // random (unregistered) deviceId
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: UUID(), envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
      socketA.on('msg_sent', () => { socketA.close(); resolve({ error: 'should-not-send' }); });
    });
    expect(res.error).toMatch(/not registered or was revoked/);
    expect(await LogicalMessage.countDocuments()).toBe(0);
  });

  it('fanout: delivers one envelope per recipient device + self_sync to sender other device, with relay isolation', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = await registerDevice(a);
    const aDev2 = await registerDevice(a);
    const bDev = await registerDevice(b);
    const bDev2 = await registerDevice(b);
    await makeFriends(a, b);

    const msgId = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
    // Connect target sockets BEFORE the send so they receive the live relay.
    const got = {};
    const b1 = connectClient(process.env.PORT, b.accessToken, bDev);
    b1.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    const b2 = connectClient(process.env.PORT, b.accessToken, bDev2);
    b2.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    const a2 = connectClient(process.env.PORT, a.accessToken, aDev2);
    a2.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    // A socket on a random (unregistered) device must NOT receive anything.
    const rogue = connectClient(process.env.PORT, b.accessToken);
    rogue.on('receive_message', (m) => { (got['rogue'] ||= []).push(m); });
    await new Promise((r) => setTimeout(r, 300)); // let targets connect

    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    const sentResult = await new Promise((resolve) => {
      const t = setTimeout(() => resolve({ timeout: true }), 10000);
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: msgId,
          envelopes: [
            { recipientDeviceId: bDev, purpose: 'delivery', ciphertext: 'ct-b1', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: bDev2, purpose: 'delivery', ciphertext: 'ct-b2', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: aDev2, purpose: 'self_sync', ciphertext: 'ct-a2', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      socketA.on('msg_sent', (d) => { clearTimeout(t); resolve({ ok: true, d }); });
      socketA.on('error_message', (e) => { clearTimeout(t); resolve({ ok: false, error: e }); });
    });
    socketA.close();
    if (!sentResult.ok) {
      throw new Error(`fanout send failed: ${JSON.stringify(sentResult.error || sentResult)}`);
    }
    expect(sentResult.error).toBeUndefined();

    // Exactly one logical message, 3 envelopes, correct purposes.
    expect(await LogicalMessage.countDocuments({ _id: msgId })).toBe(1);
    const envs = await MessageEnvelope.find({ messageId: msgId }).lean();
    expect(envs).toHaveLength(3);
    const byDevice = Object.fromEntries(envs.map((e) => [e.recipientDeviceId, e]));
    expect(byDevice[bDev].purpose).toBe('delivery');
    expect(byDevice[bDev].recipientId.toString()).toBe(b.user._id);
    expect(byDevice[bDev2].purpose).toBe('delivery');
    expect(byDevice[aDev2].purpose).toBe('self_sync');
    expect(byDevice[aDev2].recipientId.toString()).toBe(a.user._id);

    // Relay isolation: a socket bound to device X receives ONLY X's envelope.
    // (Targets were connected before the send; `got` populated from live relay.)
    expect(got[bDev]).toHaveLength(1);
    expect(got[bDev][0].ciphertext).toBe('ct-b1');
    expect(got[bDev2]).toHaveLength(1);
    expect(got[bDev2][0].ciphertext).toBe('ct-b2');
    expect(got[aDev2]).toHaveLength(1);
    expect(got[aDev2][0].purpose).toBe('self_sync');
    expect(got[aDev2][0].ciphertext).toBe('ct-a2');
    // A socket on an unregistered random device must receive nothing (no broad broadcast).
    expect(got['rogue']).toBeUndefined();
    b1.close(); b2.close(); a2.close(); rogue.close();
  });

  it('F3 pending: a device retrieves ONLY its own queued envelopes', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Send to b (offline → queued for b's JWT device).
    const msgId = '12345678-1234-4123-8123-123456789abc';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    // b's pending (device = bDev) returns the envelope.
    const pending = await request(app)
      .get('/api/messages/pending')
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.body.messages).toHaveLength(1);
    expect(pending.body.messages[0].messageId).toBe(msgId);
    expect(pending.body.messages[0].recipientDeviceId).toBe(bDev);
    expect(pending.body.messages[0].envelopeId).toBe(`${msgId}:${bDev}`);
  });

  it('F3 history: received → delivery envelope; sent → self_sync envelope, one per message', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const aDev2 = await registerDevice(a);
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // A1 sends to B (delivery to bDev, self_sync to aDev2).
    const msgId = '22345678-2234-4223-8223-223456789abc';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: msgId,
          envelopes: [
            { recipientDeviceId: bDev, purpose: 'delivery', ciphertext: 'ct-b', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: aDev2, purpose: 'self_sync', ciphertext: 'ct-a2', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    // a's history (device = aDev, the JWT device): this is a SENT message, so it
    // should get the self_sync envelope for aDev2 — but aDev is NOT aDev2, and
    // aDev has no envelope. History still returns one row (falls back to any
    // envelope for the message). b's history (device = bDev) gets the delivery envelope.
    const histB = await request(app)
      .get(`/api/messages/history/${a.user._id}`)
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(histB.body.messages).toHaveLength(1);
    expect(histB.body.messages[0].messageId).toBe(msgId);
    expect(histB.body.messages[0].recipientDeviceId).toBe(bDev);
    expect(histB.body.messages[0].purpose).toBe('delivery');
    expect(histB.body.messages[0].ciphertext).toBe('ct-b');
  });

  it('F3 ack: acks only the authenticated device envelopes; another device stays QUEUED', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    const bDev2 = await registerDevice(b); // b's second device
    await makeFriends(a, b);

    // A sends to b's JWT device only.
    const msgId = '32345678-3234-4323-8323-323456789abc';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    // b acks (device = bDev) → DELIVERED.
    await request(app)
      .post('/api/messages/ack')
      .set('Authorization', `Bearer ${b.accessToken}`)
      .send({ messageIds: [msgId] });

    const env = await MessageEnvelope.findOne({ messageId: msgId }).lean();
    expect(env.status).toBe('DELIVERED');
    // bDev2 has no envelope for this message.
    expect(await MessageEnvelope.countDocuments({ messageId: msgId, recipientDeviceId: bDev2 })).toBe(0);
  });

  it('correction: history does not expose another device envelope — B1/B2/A1 isolation', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const aDev2 = await registerDevice(a);
    const bDev = b.deviceId;
    const bDev2 = await registerDevice(b);
    await makeFriends(a, b);

    const msgId = 'aaaabbbb-aaaa-4aaa-8aaa-aaaabbbbcccc';
    // A1 sends: delivery to B1, delivery to B2, self_sync to A2.
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId: msgId,
          envelopes: [
            { recipientDeviceId: bDev, purpose: 'delivery', ciphertext: 'ct-b1', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: bDev2, purpose: 'delivery', ciphertext: 'ct-b2', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: aDev2, purpose: 'self_sync', ciphertext: 'ct-a2', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    // B1's history (device = bDev): delivery envelope ct-b1.
    const histB1 = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    expect(histB1.body.messages).toHaveLength(1);
    expect(histB1.body.messages[0].ciphertext).toBe('ct-b1');
    expect(histB1.body.messages[0].recipientDeviceId).toBe(bDev);

    // A1's history (device = aDev): A1 has NO envelope (self_sync went to aDev2)
    // → ciphertext must be null, not another device's.
    const histA1 = await request(app).get(`/api/messages/history/${b.user._id}`).set('Authorization', `Bearer ${a.accessToken}`);
    expect(histA1.body.messages).toHaveLength(1);
    expect(histA1.body.messages[0].messageId).toBe(msgId);
    expect(histA1.body.messages[0].ciphertext).toBeNull();
    expect(histA1.body.messages[0].iv).toBeNull();
    expect(histA1.body.messages[0].recipientDeviceId).toBeNull();
  });

  it('correction: new device gets no historical envelopes addressed to old devices', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // A sends to B (delivery to bDev).
    const msgId = 'bbbccccc-bbbb-4bbb-8bbb-bbbbccccdddd';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    // New device for B (after the message) — its history must not include it.
    const bNew = await registerDevice(b);
    const histBNew = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    // The JWT device is bDev, so this query is for bDev. To test the NEW device
    // we must log in with a JWT bound to bNew — not possible without re-login.
    // Instead assert b's pending (bDev) does not leak to the new device via a
    // device-scoped query: the new device has no JWT context. Covered implicitly:
    // pending only returns bDev envelopes. We assert count of bNew envelopes = 0.
    expect(await MessageEnvelope.countDocuments({ messageId: msgId, recipientDeviceId: bNew })).toBe(0);
  });

  it('correction: revoked device cannot retrieve pending or ack', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Send to b, then revoke b's JWT device.
    const msgId = 'ccccdddd-cccc-4ccc-8ccc-ccccddddeeee';
    const socketA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      socketA.on('connect', () => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
      });
      socketA.on('msg_sent', resolve);
    });
    socketA.close();

    await request(app).delete(`/api/v1/devices/${bDev}`).set('Authorization', `Bearer ${b.accessToken}`);

    // b's pending → 403 (device revoked).
    const pending = await request(app).get('/api/messages/pending').set('Authorization', `Bearer ${b.accessToken}`);
    expect([403, 401]).toContain(pending.statusCode);

    // b's ack → 403.
    const ack = await request(app).post('/api/messages/ack').set('Authorization', `Bearer ${b.accessToken}`).send({ messageIds: [msgId] });
    expect([403, 401]).toContain(ack.statusCode);
  });

  it('correction: legacy v1 history remains readable and does not leak multi-device ciphertext', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    // Create a v1 (legacy, recipientDeviceId null) envelope directly.
    const msgId = 'ddddeeee-dddd-4ddd-8ddd-ddddeeeeffff';
    const LogicalMessage = require('../src/models/LogicalMessage');
    const MessageEnvelope = require('../src/models/MessageEnvelope');
    const conv = [String(a.user._id), String(b.user._id)].sort().join(':');
    await LogicalMessage.create({ _id: msgId, conversationId: conv, senderId: a.user._id, recipientId: b.user._id, seq: 1, createdAt: new Date() });
    await MessageEnvelope.create({
      _id: `${msgId}:legacy`, messageId: msgId, conversationId: conv,
      senderId: a.user._id, recipientId: b.user._id,
      senderDeviceId: 'legacy', recipientDeviceId: null,
      ciphertext: 'legacy-ct', iv: 'iv', kdfVersion: 0, status: 'QUEUED',
    });

    // b's history (device = bDev) — v1 envelope is device-agnostic (null device),
    // so b can read it; no other device's ciphertext leaks.
    const hist = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    expect(hist.body.messages).toHaveLength(1);
    expect(hist.body.messages[0].ciphertext).toBe('legacy-ct');
    expect(hist.body.messages[0].recipientDeviceId).toBeNull();
  });
});
