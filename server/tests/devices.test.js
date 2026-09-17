const request = require('supertest');
const mongoose = require('mongoose');
const DeviceBundle = require('../src/models/DeviceBundle');
const Session = require('../src/models/Session');
const crypto = require('crypto');
const { app, server } = require('../src/index');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();
  process.env.MONGO_URI = uri;
  await mongoose.disconnect();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });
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

async function registerUser(username, deviceId) {
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
    deviceId,
  });
  return { user: res.body.user, accessToken: res.body.accessToken, refreshToken: res.body.refreshToken };
}

// Valid 32-byte base64 keys and a 64-byte signature
const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');
const UUID = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  const v = c === 'x' ? r : (r & 0x3) | 0x8;
  return v.toString(16);
});

function makeDevice(overrides = {}) {
  return {
    deviceId: UUID(),
    identityKey: KEY_32,
    signingKey: KEY_32,
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }, { keyId: 2, publicKey: KEY_32 }],
    ...overrides,
  };
}

describe('Device API (Phase 1) — /api/v1/devices', () => {
  it('registers a device and returns a one-time device token', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();

    const res = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(body);

    expect(res.statusCode).toBe(201);
    expect(res.body).toHaveProperty('deviceId', body.deviceId);
    expect(res.body).toHaveProperty('deviceToken');
    expect(res.body.deviceToken.length).toBeGreaterThan(32);
    expect(res.body.availableOneTimeKeys).toBe(2);

    // Stored with the deviceTokenHash (server never sees the raw token again)
    const stored = await DeviceBundle.findOne({ userId: u.user._id, deviceId: body.deviceId }).lean();
    expect(stored.identityKey).toBe(body.identityKey);
    expect(stored.oneTimePreKeys.filter((k) => !k.used)).toHaveLength(2);
    const tokenHash = crypto.createHash('sha256').update(res.body.deviceToken).digest('hex');
    const session = await Session.findOne({ userId: u.user._id, deviceId: body.deviceId, deviceTokenHash: tokenHash });
    expect(session).not.toBeNull();
  });

  it('rejects a non-UUID deviceId', async () => {
    const u = await registerUser('devuser', UUID());
    const res = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeDevice({ deviceId: 'not-a-uuid' }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/UUIDv4/);
  });

  it('rejects an invalid key bundle', async () => {
    const u = await registerUser('devuser', UUID());
    const res = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeDevice({ identityKey: Buffer.alloc(16, 1).toString('base64') }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/32-byte/);
  });

  it('rejects duplicate device registration (409)', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();

    await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(body);

    const res = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(body);

    expect(res.statusCode).toBe(409);
  });

  it('lists devices without leaking key material', async () => {
    const u = await registerUser('devuser', UUID());
    const devA = makeDevice();
    await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${u.accessToken}`).send(devA);
    const devB = makeDevice();
    await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${u.accessToken}`).send(devB);

    const res = await request(app)
      .get('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`);

    expect(res.statusCode).toBe(200);
    expect(res.body.devices).toHaveLength(2);
    for (const d of res.body.devices) {
      expect(d).not.toHaveProperty('identityKey');
      expect(d).not.toHaveProperty('signingKey');
      expect(d).toHaveProperty('deviceId');
    }
  });

  it('PATCH refills one-time pre-keys with the device token', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();
    const reg = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(body);
    const deviceToken = reg.body.deviceToken;

    const res = await request(app)
      .patch(`/api/v1/devices/${body.deviceId}`)
      .set('Authorization', `Bearer ${u.accessToken}`)
      .set('x-device-token', deviceToken)
      .send({ oneTimePreKeys: [{ keyId: 3, publicKey: KEY_32 }] });

    expect(res.statusCode).toBe(200);

    const stored = await DeviceBundle.findOne({ userId: u.user._id, deviceId: body.deviceId }).lean();
    expect(stored.oneTimePreKeys).toHaveLength(3);
    expect(stored.oneTimePreKeys.map((k) => k.keyId)).toContain(3);
  });

  it('PATCH rejects a duplicate keyId on refill', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();
    const reg = await request(app)
      .post('/api/v1/devices')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(body);

    const res = await request(app)
      .patch(`/api/v1/devices/${body.deviceId}`)
      .set('Authorization', `Bearer ${u.accessToken}`)
      .set('x-device-token', reg.body.deviceToken)
      .send({ oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }] }); // keyId 1 already exists

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/already exist/);
  });

  it('PATCH requires a valid device token', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();
    await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${u.accessToken}`).send(body);

    const res = await request(app)
      .patch(`/api/v1/devices/${body.deviceId}`)
      .set('Authorization', `Bearer ${u.accessToken}`)
      .set('x-device-token', 'wrong-token')
      .send({ oneTimePreKeys: [{ keyId: 3, publicKey: KEY_32 }] });

    expect(res.statusCode).toBe(403);
  });

  it('DELETE revokes a device', async () => {
    const u = await registerUser('devuser', UUID());
    const body = makeDevice();
    await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${u.accessToken}`).send(body);

    const res = await request(app)
      .delete(`/api/v1/devices/${body.deviceId}`)
      .set('Authorization', `Bearer ${u.accessToken}`);

    expect(res.statusCode).toBe(200);

    const stored = await DeviceBundle.findOne({ userId: u.user._id, deviceId: body.deviceId }).lean();
    expect(stored.revokedAt).toBeInstanceOf(Date);
  });

  it('DELETE a non-existent device is a 404', async () => {
    const u = await registerUser('devuser', UUID());
    const res = await request(app)
      .delete(`/api/v1/devices/${UUID()}`)
      .set('Authorization', `Bearer ${u.accessToken}`);
    expect(res.statusCode).toBe(404);
  });
});
