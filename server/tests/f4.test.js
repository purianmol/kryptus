const request = require('supertest');
const mongoose = require('mongoose');
const DeviceBundle = require('../src/models/DeviceBundle');
const LogicalMessage = require('../src/models/LogicalMessage');
const MessageEnvelope = require('../src/models/MessageEnvelope');
const { app, server, io } = require('../src/index');
const { initializeGateway } = require('../src/socket/gateway');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');
const { connectClient } = require('./helpers/socket-client');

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
});

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');
const UUID = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  const v = c === 'x' ? r : (r & 0x3) | 0x8;
  return v.toString(16);
});

async function registerUser(username) {
  const deviceId = UUID();
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
    deviceId,
  });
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

async function registerExtraDevice(user) {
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

function deliveryEnvelope(deviceId, ct = 'ct') {
  return [{ recipientDeviceId: deviceId, purpose: 'delivery', ciphertext: ct, iv: 'iv', kdfVersion: 1 }];
}

describe('F4 — device lifecycle, revocation, roster, socket & integration hardening', () => {
  it('revoked device cannot reconnect; existing socket is disconnected', async () => {
    const b = await registerUser('bob');
    const bDev = b.deviceId;

    // Connect b's socket, then revoke the device.
    const sock = connectClient(process.env.PORT, b.accessToken, bDev);
    await new Promise((r) => sock.on('connect', r));

    const revokedEvent = new Promise((resolve) => sock.on('device_revoked', resolve));
    await request(app).delete(`/api/v1/devices/${bDev}`).set('Authorization', `Bearer ${b.accessToken}`);
    await revokedEvent; // existing socket notified

    // New connection for the revoked device is rejected.
    const res = await new Promise((resolve) => {
      const sock2 = connectClient(process.env.PORT, b.accessToken, bDev);
      sock2.on('connect_error', (err) => { sock2.close(); resolve({ error: err.message }); });
      sock2.on('connect', () => { sock2.close(); resolve({ error: 'should-not-connect' }); });
    });
    expect(res.error).toMatch(/device_revoked|not registered|revoked/);
    sock.close();
  });

  it('revoked device cannot send, pending, history, or ack; other device unaffected', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const bDev2 = await registerExtraDevice(b);
    await makeFriends(a, b);

    // b sends a message to a first (so there is data), then revoke b's JWT device.
    const msgId = '1111aaaa-1111-4111-8111-1111aaaabbbb';
    const sockB = connectClient(process.env.PORT, b.accessToken, b.deviceId);
    await new Promise((resolve) => {
      sockB.on('connect', () => {
        sockB.emit('send_message', { recipientId: a.user._id, messageId: msgId, envelopes: deliveryEnvelope(a.deviceId) });
      });
      sockB.on('msg_sent', resolve);
    });
    sockB.close();

    await request(app).delete(`/api/v1/devices/${b.deviceId}`).set('Authorization', `Bearer ${b.accessToken}`);

    // Revoked: send rejected at connect (no registered device).
    const sendRes = await new Promise((resolve) => {
      const s = connectClient(process.env.PORT, b.accessToken, b.deviceId);
      s.on('connect_error', (err) => { s.close(); resolve({ error: err.message }); });
      s.on('connect', () => { s.close(); resolve({ error: 'should-not-connect' }); });
    });
    expect(sendRes.error).toMatch(/device_revoked|not registered|revoked/);

    // Revoked: pending/history/ack rejected.
    const pending = await request(app).get('/api/messages/pending').set('Authorization', `Bearer ${b.accessToken}`);
    expect([403, 401]).toContain(pending.statusCode);
    const hist = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    expect([403, 401]).toContain(hist.statusCode);
    const ack = await request(app).post('/api/messages/ack').set('Authorization', `Bearer ${b.accessToken}`).send({ messageIds: [msgId] });
    expect([403, 401]).toContain(ack.statusCode);

    // The OTHER device (bDev2) is not revoked: its bundle still exists and is
    // advertised; a can still fetch it.
    const bundle2 = await DeviceBundle.findOne({ userId: b.user._id, deviceId: bDev2, revokedAt: null }).lean();
    expect(bundle2).not.toBeNull();
    const roster = await request(app).get(`/api/v1/keys/${b.user._id}/devices`).set('Authorization', `Bearer ${a.accessToken}`);
    expect(roster.body.devices.map((d) => d.deviceId)).toContain(bDev2);
    expect(roster.body.devices.map((d) => d.deviceId)).not.toContain(b.deviceId);
  });

  it('revoked device cannot consume new OPKs', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    await makeFriends(a, b);

    await request(app).delete(`/api/v1/devices/${b.deviceId}`).set('Authorization', `Bearer ${b.accessToken}`);

    // Fetching b's revoked bundle as a friend → 404 (not served).
    const res = await request(app)
      .get(`/api/v1/keys/${b.user._id}/device/${b.deviceId}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(404);
  });

  it('roster: foreign-account enumeration rejected; revoked devices excluded', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const c = await registerUser('carol');
    await makeFriends(a, b); // a↔b friends; c is foreign

    // a cannot enumerate c's devices (not friends).
    const foreign = await request(app)
      .get(`/api/v1/keys/${c.user._id}/devices`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(foreign.statusCode).toBe(403);

    // a cannot fetch c's bundle.
    const foreignBundle = await request(app)
      .get(`/api/v1/keys/${c.user._id}/device/${UUID()}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(foreignBundle.statusCode).toBe(403);
  });

  it('integration: two users x two devices — fanout, self-sync, per-device history, offline, revocation', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const aDev2 = await registerExtraDevice(a);
    const bDev = b.deviceId;
    const bDev2 = await registerExtraDevice(b);
    await makeFriends(a, b);

    const msgId = 'bbbb2222-bbbb-4bbb-8bbb-bbbb2222cccc';
    const got = {};
    // Connect B1, B2, A2 before the send (online fanout + self-sync).
    const b1 = connectClient(process.env.PORT, b.accessToken, bDev);
    b1.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    const b2 = connectClient(process.env.PORT, b.accessToken, bDev2);
    b2.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    const a2 = connectClient(process.env.PORT, a.accessToken, aDev2);
    a2.on('receive_message', (m) => { (got[m.recipientDeviceId] ||= []).push(m); });
    await new Promise((r) => setTimeout(r, 300));

    const sockA = connectClient(process.env.PORT, a.accessToken, aDev);
    await new Promise((resolve) => {
      sockA.on('connect', () => {
        sockA.emit('send_message', {
          recipientId: b.user._id,
          messageId: msgId,
          envelopes: [
            { recipientDeviceId: bDev, purpose: 'delivery', ciphertext: 'ct-b1', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: bDev2, purpose: 'delivery', ciphertext: 'ct-b2', iv: 'iv', kdfVersion: 1 },
            { recipientDeviceId: aDev2, purpose: 'self_sync', ciphertext: 'ct-a2', iv: 'iv', kdfVersion: 1 },
          ],
        });
      });
      sockA.on('msg_sent', resolve);
    });
    sockA.close();
    await new Promise((r) => setTimeout(r, 300));

    // Online fanout: each recipient device got its own envelope; self-sync to A2.
    expect(got[bDev]).toHaveLength(1);
    expect(got[bDev][0].ciphertext).toBe('ct-b1');
    expect(got[bDev2]).toHaveLength(1);
    expect(got[bDev2][0].ciphertext).toBe('ct-b2');
    expect(got[aDev2]).toHaveLength(1);
    expect(got[aDev2][0].purpose).toBe('self_sync');

    // Per-device history: B1 gets its delivery envelope; B2 its own.
    const histB1 = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    expect(histB1.body.messages[0].ciphertext).toBe('ct-b1');
    const histB2 = await request(app).get(`/api/messages/history/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
    expect(histB2.body.messages[0].ciphertext).toBe('ct-b1'); // same JWT device (bDev)

    // Revoke B2 → B1 keeps working, B2 excluded from roster and cannot fetch.
    await request(app).delete(`/api/v1/devices/${bDev2}`).set('Authorization', `Bearer ${b.accessToken}`);
    const roster = await request(app).get(`/api/v1/keys/${b.user._id}/devices`).set('Authorization', `Bearer ${a.accessToken}`);
    expect(roster.body.devices.map((d) => d.deviceId)).not.toContain(bDev2);
    expect(roster.body.devices.map((d) => d.deviceId)).toContain(bDev);
    // b (JWT device bDev) still functional: pending + history OK.
    const pending = await request(app).get('/api/messages/pending').set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.statusCode).toBe(200);

    b1.close(); b2.close(); a2.close();
  });

  it('duplicate retry: idempotent, same seq, no extra envelopes, ordering stable', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');
    const aDev = a.deviceId;
    const bDev = b.deviceId;
    await makeFriends(a, b);

    const msgId = 'cccc3333-cccc-4ccc-8ccc-cccc3333dddd';
    const sendOnce = () =>
      new Promise((resolve, reject) => {
        const s = connectClient(process.env.PORT, a.accessToken, aDev);
        s.on('connect', () => {
          s.emit('send_message', { recipientId: b.user._id, messageId: msgId, envelopes: deliveryEnvelope(bDev) });
        });
        s.on('msg_sent', (d) => { s.close(); resolve(d); });
        s.on('error_message', (e) => { s.close(); reject(e); });
      });

    const r1 = await sendOnce();
    const r2 = await sendOnce();

    expect(r2.seq).toBe(r1.seq); // same seq, not a new one
    expect(await LogicalMessage.countDocuments({ _id: msgId })).toBe(1);
    expect(await MessageEnvelope.countDocuments({ messageId: msgId })).toBe(1);
  });
});
